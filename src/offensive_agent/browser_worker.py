from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
from urllib.parse import urlsplit

from offensive_agent.adapters.url_target import require_http_url


SESSION_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
LOCAL_SCHEMES = {"about", "blob", "data"}


def same_host(url: str, allowed_host: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return bool(parsed.hostname and parsed.hostname.lower() == allowed_host.lower())


def http_request_allowed(url: str, allowed_host: str) -> bool:
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        return False
    return scheme in LOCAL_SCHEMES or (
        scheme in {"http", "https"} and same_host(url, allowed_host)
    )


def web_socket_allowed(url: str, allowed_host: str) -> bool:
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        return False
    return scheme in {"ws", "wss"} and same_host(url, allowed_host)


def truncate_utf8(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def load_storage_state(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, None
    if path.is_symlink():
        raise ValueError("browser state file must not be a symbolic link")
    raw = path.read_bytes()
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError("browser state must be a JSON object")
    return decoded, hashlib.sha256(raw).hexdigest()


def save_storage_state(path: Path, state: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    payload = json.dumps(
        state,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
    )
    temporary_path = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as state_file:
            state_file.write(payload)
            state_file.flush()
            os.fsync(state_file.fileno())
        os.replace(temporary_path, path)
        os.chmod(path, 0o600)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
    return hashlib.sha256(payload).hexdigest()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aired-browser-worker")
    parser.add_argument("--url", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=15)
    parser.add_argument("--settle-ms", type=int, default=1000)
    parser.add_argument(
        "--wait-until",
        choices=("domcontentloaded", "load"),
        default="domcontentloaded",
    )
    return parser


def run_browser(args: argparse.Namespace) -> dict[str, Any]:
    parsed_target = require_http_url(args.url)
    if not SESSION_PATTERN.fullmatch(args.session):
        raise ValueError("invalid browser session name")
    if not 1 <= args.timeout_seconds <= 30:
        raise ValueError("browser timeout must be between 1 and 30 seconds")
    if not 0 <= args.settle_ms <= 5000:
        raise ValueError("browser settle_ms must be between 0 and 5000")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as error:
        raise RuntimeError("Playwright is not installed") from error

    state_file = Path(args.state_file)
    existing_state, loaded_state_sha256 = load_storage_state(state_file)
    allowed_host = str(parsed_target.hostname).lower()
    responses: list[dict[str, Any]] = []
    blocked_requests: list[str] = []
    navigation_error: str | None = None

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, channel="chromium")
        context_options: dict[str, Any] = {
            "accept_downloads": False,
            "ignore_https_errors": True,
            "service_workers": "block",
        }
        if existing_state is not None:
            context_options["storage_state"] = existing_state
        context = browser.new_context(**context_options)
        context.set_default_timeout(args.timeout_seconds * 1000)
        context.set_default_navigation_timeout(args.timeout_seconds * 1000)

        def route_handler(route: Any) -> None:
            request_url = route.request.url
            if http_request_allowed(request_url, allowed_host):
                route.continue_()
                return
            if len(blocked_requests) < 100:
                blocked_requests.append(request_url)
            route.abort("blockedbyclient")

        def web_socket_handler(web_socket: Any) -> None:
            if web_socket_allowed(web_socket.url, allowed_host):
                web_socket.connect_to_server()
                return
            if len(blocked_requests) < 100:
                blocked_requests.append(web_socket.url)
            web_socket.close(code=1008, reason="outside browser host scope")

        context.route("**/*", route_handler)
        context.route_web_socket("**/*", web_socket_handler)
        page = context.new_page()
        page.on("dialog", lambda dialog: dialog.dismiss())

        def response_handler(response: Any) -> None:
            if len(responses) >= 200:
                return
            responses.append(
                {
                    "url": response.url,
                    "status": response.status,
                    "method": response.request.method,
                    "resource_type": response.request.resource_type,
                }
            )

        page.on("response", response_handler)
        status_code: int | None = None
        try:
            response = page.goto(
                args.url,
                wait_until=args.wait_until,
                timeout=args.timeout_seconds * 1000,
            )
            if response is not None:
                status_code = response.status
            if args.settle_ms:
                page.wait_for_timeout(args.settle_ms)
        except Exception as error:
            navigation_error = f"{type(error).__name__}: {error}"[:500]

        title = ""
        visible_text = ""
        dom = ""
        links: list[dict[str, str]] = []
        forms: list[dict[str, Any]] = []
        try:
            title = page.title()[:500]
        except Exception:
            pass
        try:
            visible_text = truncate_utf8(page.locator("body").inner_text(), 20_000)
        except Exception:
            pass
        try:
            dom = truncate_utf8(page.content(), 512 * 1024)
        except Exception:
            pass
        try:
            links = page.locator("a[href]").evaluate_all(
                """elements => elements.slice(0, 200).map(element => ({
                    url: element.href,
                    text: (element.innerText || element.textContent || '').trim().slice(0, 300)
                }))"""
            )
        except Exception:
            pass
        try:
            forms = page.locator("form").evaluate_all(
                """forms => forms.slice(0, 50).map((form, index) => ({
                    index,
                    action: form.action,
                    method: (form.method || 'get').toUpperCase(),
                    id: form.id || null,
                    name: form.getAttribute('name'),
                    fields: Array.from(form.elements).slice(0, 100).map(field => ({
                        name: field.getAttribute('name'),
                        type: field.getAttribute('type') || field.tagName.toLowerCase(),
                        required: Boolean(field.required),
                        autocomplete: field.getAttribute('autocomplete')
                    }))
                }))"""
            )
        except Exception:
            pass

        storage_state = context.storage_state(indexed_db=True)
        saved_state_sha256 = save_storage_state(state_file, storage_state)
        final_url = page.url
        browser_version = browser.version
        context.close()
        browser.close()

    dom_bytes = len(dom.encode("utf-8"))
    return {
        "schema": "aired.browser.v1",
        "session": args.session,
        "requested_url": args.url,
        "final_url": final_url,
        "status_code": status_code,
        "title": title,
        "visible_text": visible_text,
        "dom": dom,
        "dom_sha256": hashlib.sha256(dom.encode()).hexdigest(),
        "dom_bytes": dom_bytes,
        "links": links,
        "forms": forms,
        "responses": responses,
        "blocked_requests": blocked_requests,
        "navigation_error": navigation_error,
        "state": {
            "loaded_sha256": loaded_state_sha256,
            "saved_sha256": saved_state_sha256,
            "cookie_count": len(storage_state.get("cookies", [])),
            "origin_count": len(storage_state.get("origins", [])),
        },
        "browser_version": browser_version,
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_browser(args)
    except Exception as error:
        print(f"browser worker error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
