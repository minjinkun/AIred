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
ALLOWED_OPERATIONS = {"navigate", "submit_form"}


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


def parse_form_fields(raw: str) -> dict[str, str]:
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError("form fields must be a JSON object") from error
    if not isinstance(decoded, dict):
        raise ValueError("form fields must be a JSON object")
    if len(decoded) > 20:
        raise ValueError("at most 20 form fields may be submitted")
    fields: dict[str, str] = {}
    for name, value in decoded.items():
        if not isinstance(name, str) or not name or len(name) > 100:
            raise ValueError("form field names must be 1 to 100 characters")
        if not isinstance(value, str) or len(value) > 500:
            raise ValueError("form field values must be strings up to 500 characters")
        fields[name] = value
    return fields


def validate_observed_fields(
    fields: dict[str, str], observed_names: set[str]
) -> None:
    unknown = sorted(set(fields) - observed_names)
    if unknown:
        raise ValueError(f"form fields were not observed: {', '.join(unknown)}")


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
    parser.add_argument(
        "--operation", choices=("navigate", "submit_form"), default="navigate"
    )
    parser.add_argument("--form-index", type=int)
    parser.add_argument("--fields-json", default="{}")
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
    fields = parse_form_fields(args.fields_json)
    if args.operation not in ALLOWED_OPERATIONS:
        raise ValueError("unsupported browser operation")
    if args.operation == "navigate":
        if args.form_index is not None or fields:
            raise ValueError("navigate does not accept form_index or fields")
    elif args.form_index is None or not 0 <= args.form_index < 50:
        raise ValueError("submit_form requires form_index between 0 and 49")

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
    operation_error: str | None = None
    submitted_field_names: list[str] = []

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

        if args.operation == "submit_form" and navigation_error is None:
            try:
                form_locator = page.locator("form").nth(args.form_index)
                if args.form_index >= page.locator("form").count():
                    raise ValueError("observed form index is no longer present")
                controls = form_locator.locator("[name]").all()
                control_data = [
                    control.evaluate(
                        """element => ({
                            name: element.getAttribute('name'),
                            tag: element.tagName.toLowerCase(),
                            type: (element.getAttribute('type') || '').toLowerCase()
                        })"""
                    )
                    for control in controls
                ]
                observed_names = {
                    str(item.get("name"))
                    for item in control_data
                    if isinstance(item, dict) and item.get("name")
                }
                validate_observed_fields(fields, observed_names)

                for name, value in fields.items():
                    matching = [
                        (control, metadata)
                        for control, metadata in zip(controls, control_data, strict=True)
                        if isinstance(metadata, dict) and metadata.get("name") == name
                    ]
                    control, metadata = matching[0]
                    tag = str(metadata.get("tag", ""))
                    field_type = str(metadata.get("type", ""))
                    if tag == "select":
                        control.select_option(value)
                    elif field_type == "checkbox":
                        if value.strip().lower() in {"1", "true", "yes", "on"}:
                            control.check()
                        elif value.strip().lower() in {"0", "false", "no", "off"}:
                            control.uncheck()
                        else:
                            raise ValueError(
                                f"checkbox field {name} requires a boolean value"
                            )
                    elif field_type == "radio":
                        radio = next(
                            (
                                candidate
                                for candidate, _ in matching
                                if candidate.input_value() == value
                            ),
                            None,
                        )
                        if radio is None:
                            raise ValueError(f"radio option was not observed for {name}")
                        radio.check()
                    elif field_type in {"file", "button", "submit", "reset", "image"}:
                        raise ValueError(f"unsupported form control type for {name}")
                    else:
                        control.fill(value)
                    submitted_field_names.append(name)

                form_locator.evaluate("form => form.requestSubmit()")
                if args.settle_ms:
                    page.wait_for_timeout(args.settle_ms)
            except Exception as error:
                submitted_field_names = []
                operation_error = f"{type(error).__name__}: {error}"[:500]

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
        "operation": args.operation,
        "form_index": args.form_index,
        "submitted_field_names": submitted_field_names,
        "operation_error": operation_error,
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
