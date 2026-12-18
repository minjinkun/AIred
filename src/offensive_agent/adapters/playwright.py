from __future__ import annotations

import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter, ToolExecutionContext
from offensive_agent.adapters.url_target import endpoint_facts, require_http_url
from offensive_agent.models import Action, ObservationEvent, Relation


ALLOWED_SESSIONS = {"anonymous", "session_a", "session_b"}
MISSION_PATTERN = re.compile(r"^mission_[0-9a-f]{32}$")


class PlaywrightAdapter(ToolAdapter):
    capability = "browse_http"
    tool_name = "playwright"
    binary = sys.executable
    description = (
        "Open an observed HTTP URL in an isolated browser session, collect rendered "
        "links/forms/network metadata, or submit a previously observed form by index "
        "and field name."
    )
    parameter_schema = {
        "operation": {
            "type": "string",
            "enum": ["navigate", "submit_form"],
        },
        "session": {
            "type": "string",
            "enum": ["anonymous", "session_a", "session_b"],
        },
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 30},
        "settle_ms": {"type": "integer", "minimum": 0, "maximum": 5000},
        "wait_until": {
            "type": "string",
            "enum": ["domcontentloaded", "load"],
        },
        "form_index": {"type": "integer", "minimum": 0, "maximum": 49},
        "fields": {
            "type": "object",
            "maxProperties": 20,
            "additionalProperties": {"type": "string", "maxLength": 500},
        },
    }

    def __init__(self, session_root: str | Path = "var/browser-sessions") -> None:
        self.session_root = Path(session_root).resolve()
        self._browser_path: Path | None = None
        self._availability: bool | None = None
        self._availability_reason: str | None = None
        self._provenance: dict[str, str | None] | None = None

    def available(self) -> bool:
        if self._availability is not None:
            return self._availability
        if find_spec("playwright") is None:
            self._availability = False
            self._availability_reason = "Playwright Python package is not installed"
            return False
        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as playwright:
                browser_path = Path(playwright.chromium.executable_path)
                self._browser_path = browser_path
                if not browser_path.is_file():
                    self._availability = False
                    self._availability_reason = (
                        "Playwright Chromium is not installed; run the browser installer"
                    )
                    return False
                browser = playwright.chromium.launch(
                    headless=True,
                    channel="chromium",
                )
                browser.close()
            self._availability = True
        except Exception as error:
            self._availability = False
            lines = [line.strip() for line in str(error).splitlines() if line.strip()]
            diagnostic = next(
                (
                    line
                    for line in lines
                    if "error while loading shared libraries" in line
                ),
                lines[0] if lines else "",
            )
            self._availability_reason = (
                f"Chromium cannot start: {diagnostic[:300]}"
                if diagnostic
                else "Chromium cannot start because runtime dependencies are missing"
            )
        return self._availability

    def availability_reason(self) -> str | None:
        self.available()
        return self._availability_reason

    def version_command(self) -> Sequence[str]:
        return (
            self.binary,
            "-c",
            "import importlib.metadata; print(importlib.metadata.version('playwright'))",
        )

    def provenance(self) -> dict[str, str | None]:
        if self._provenance is not None:
            return dict(self._provenance)
        result = super().provenance()
        result["browser_path"] = None
        result["browser_sha256"] = None
        result["browser_version"] = None
        if self.available() and self._browser_path is not None:
            digest = hashlib.sha256()
            with self._browser_path.open("rb") as browser_file:
                for chunk in iter(lambda: browser_file.read(1024 * 1024), b""):
                    digest.update(chunk)
            result["browser_path"] = str(self._browser_path)
            result["browser_sha256"] = digest.hexdigest()
            try:
                completed = subprocess.run(
                    [str(self._browser_path), "--version"],
                    check=False,
                    capture_output=True,
                    timeout=10,
                )
                output = (completed.stdout or completed.stderr).decode(
                    "utf-8", errors="replace"
                )
                if output.strip():
                    result["browser_version"] = output.strip().splitlines()[0][:500]
            except (OSError, subprocess.SubprocessError):
                pass
        self._provenance = result
        return dict(result)

    def build_command(self, action: Action) -> Sequence[str]:
        return self._build_command(
            action,
            self.session_root / "_validation" / "state.json",
        )

    def build_execution_command(
        self,
        action: Action,
        context: ToolExecutionContext,
    ) -> Sequence[str]:
        if not MISSION_PATTERN.fullmatch(context.mission_id):
            raise ValueError("invalid mission ID for browser state")
        session, _, _, _, _, _, _ = self._validated_parameters(action)
        state_file = self.session_root / context.mission_id / f"{session}.json"
        return self._build_command(action, state_file)

    def _build_command(self, action: Action, state_file: Path) -> Sequence[str]:
        (
            session,
            timeout_seconds,
            settle_ms,
            wait_until,
            operation,
            form_index,
            fields,
        ) = self._validated_parameters(action)
        command = [
            self.binary,
            "-m",
            "offensive_agent.browser_worker",
            "--url",
            action.target,
            "--session",
            session,
            "--state-file",
            str(state_file),
            "--operation",
            operation,
            "--timeout-seconds",
            str(timeout_seconds),
            "--settle-ms",
            str(settle_ms),
            "--wait-until",
            wait_until,
        ]
        if operation == "submit_form":
            command.extend(
                [
                    "--form-index",
                    str(form_index),
                    "--fields-json",
                    json.dumps(fields, ensure_ascii=False, separators=(",", ":")),
                ]
            )
        return tuple(command)

    @staticmethod
    def _validated_parameters(
        action: Action,
    ) -> tuple[str, int, int, str, str, int | None, dict[str, str]]:
        require_http_url(action.target)
        operation = str(action.parameters.get("operation", "navigate"))
        session = str(action.parameters.get("session", "anonymous"))
        timeout_seconds = int(action.parameters.get("timeout_seconds", 15))
        settle_ms = int(action.parameters.get("settle_ms", 1000))
        wait_until = str(action.parameters.get("wait_until", "domcontentloaded"))
        if session not in ALLOWED_SESSIONS:
            raise ValueError(f"unsupported browser session: {session}")
        if not 1 <= timeout_seconds <= 30:
            raise ValueError("browser timeout_seconds must be between 1 and 30")
        if not 0 <= settle_ms <= 5000:
            raise ValueError("browser settle_ms must be between 0 and 5000")
        if wait_until not in {"domcontentloaded", "load"}:
            raise ValueError(f"unsupported browser wait condition: {wait_until}")
        if operation not in {"navigate", "submit_form"}:
            raise ValueError(f"unsupported browser operation: {operation}")
        raw_form_index = action.parameters.get("form_index")
        raw_fields = action.parameters.get("fields", {})
        if not isinstance(raw_fields, dict):
            raise ValueError("browser fields must be an object")
        if len(raw_fields) > 20:
            raise ValueError("at most 20 browser fields may be submitted")
        fields: dict[str, str] = {}
        for name, value in raw_fields.items():
            if not isinstance(name, str) or not name or len(name) > 100:
                raise ValueError("browser field names must be 1 to 100 characters")
            if not isinstance(value, str) or len(value) > 500:
                raise ValueError(
                    "browser field values must be strings up to 500 characters"
                )
            fields[name] = value
        if operation == "navigate":
            if raw_form_index is not None or fields:
                raise ValueError("navigate does not accept form_index or fields")
            form_index = None
        else:
            if isinstance(raw_form_index, bool) or not isinstance(raw_form_index, int):
                raise ValueError("submit_form requires an integer form_index")
            if not 0 <= raw_form_index < 50:
                raise ValueError("form_index must be between 0 and 49")
            form_index = raw_form_index
        return (
            session,
            timeout_seconds,
            settle_ms,
            wait_until,
            operation,
            form_index,
            fields,
        )

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        del stderr
        decoded = json.loads(stdout.decode("utf-8", errors="strict"))
        if not isinstance(decoded, dict) or decoded.get("schema") != "aired.browser.v1":
            raise ValueError("unexpected Playwright worker output schema")
        session = decoded.get("session")
        if session not in ALLOWED_SESSIONS:
            raise ValueError("invalid browser session in worker output")
        operation = decoded.get("operation", "navigate")
        if operation not in {"navigate", "submit_form"}:
            raise ValueError("invalid browser operation in worker output")

        requested_url = decoded.get("requested_url")
        final_url = decoded.get("final_url")
        if not isinstance(requested_url, str):
            raise ValueError("browser output is missing requested_url")
        require_http_url(requested_url)

        state = decoded.get("state") if isinstance(decoded.get("state"), dict) else {}
        session_key = f"browser-session:{session}"
        session_facts = {
            "name": session,
            "last_url": final_url,
            "title": decoded.get("title"),
            "status_code": decoded.get("status_code"),
            "navigation_error": decoded.get("navigation_error"),
            "cookie_count": state.get("cookie_count", 0),
            "storage_origin_count": state.get("origin_count", 0),
            "state_sha256": state.get("saved_sha256"),
            "loaded_state_sha256": state.get("loaded_sha256"),
            "browser_version": decoded.get("browser_version"),
            "blocked_request_count": len(decoded.get("blocked_requests", [])),
            "response_count": len(decoded.get("responses", [])),
            "last_operation": operation,
            "form_index": decoded.get("form_index"),
            "submitted_field_names": decoded.get("submitted_field_names", []),
            "operation_error": decoded.get("operation_error"),
        }
        events = [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="browser_session",
                asset_key=session_key,
                facts=session_facts,
                evidence_id=evidence_id,
            )
        ]

        endpoint_data: dict[str, dict[str, Any]] = {}
        endpoint_relations: dict[str, list[Relation]] = {}

        def add_endpoint(
            url: object,
            facts: dict[str, Any],
            relation: Relation | None = None,
        ) -> None:
            if not isinstance(url, str) or not url:
                return
            try:
                normalized = endpoint_facts(url, **facts)
            except ValueError:
                return
            endpoint_data.setdefault(url, {}).update(normalized)
            if relation is not None:
                endpoint_relations.setdefault(url, []).append(relation)

        requested_key = f"endpoint:{requested_url}"
        add_endpoint(requested_url, {"browser_requested": True})
        final_is_http = False
        if isinstance(final_url, str):
            try:
                require_http_url(final_url)
                final_is_http = True
            except ValueError:
                pass
        if final_is_http:
            final_key = f"endpoint:{final_url}"
            add_endpoint(
                final_url,
                {
                    "browser_rendered": True,
                    "status_code": decoded.get("status_code"),
                    "title": decoded.get("title"),
                    "visible_text_excerpt": str(decoded.get("visible_text", ""))[:2000],
                    "dom_sha256": decoded.get("dom_sha256"),
                    "dom_bytes": decoded.get("dom_bytes"),
                    "navigation_error": decoded.get("navigation_error"),
                },
                Relation(session_key, "visited", final_key),
            )
            if final_url != requested_url:
                endpoint_relations.setdefault(final_url, []).append(
                    Relation(requested_key, "redirected_to", final_key)
                )
        else:
            final_key = requested_key
            endpoint_relations.setdefault(requested_url, []).append(
                Relation(session_key, "visited", requested_key)
            )

        links = decoded.get("links") if isinstance(decoded.get("links"), list) else []
        for link in links[:200]:
            if not isinstance(link, dict):
                continue
            url = link.get("url")
            target_key = f"endpoint:{url}"
            add_endpoint(
                url,
                {"browser_link_text": str(link.get("text", ""))[:300]},
                Relation(final_key, "links_to", target_key),
            )

        responses = (
            decoded.get("responses")
            if isinstance(decoded.get("responses"), list)
            else []
        )
        for response in responses[:200]:
            if not isinstance(response, dict):
                continue
            url = response.get("url")
            target_key = f"endpoint:{url}"
            add_endpoint(
                url,
                {
                    "browser_response_status": response.get("status"),
                    "browser_request_method": response.get("method"),
                    "browser_resource_type": response.get("resource_type"),
                },
                Relation(final_key, "requested_resource", target_key),
            )

        for url, facts in endpoint_data.items():
            relations = tuple(dict.fromkeys(endpoint_relations.get(url, [])))
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="endpoint",
                    asset_key=f"endpoint:{url}",
                    facts=facts,
                    evidence_id=evidence_id,
                    relations=relations,
                )
            )

        forms = decoded.get("forms") if isinstance(decoded.get("forms"), list) else []
        for form in forms[:50]:
            if not isinstance(form, dict):
                continue
            identity = json.dumps(
                [final_url, form.get("index"), form.get("action"), form.get("method")],
                ensure_ascii=False,
                separators=(",", ":"),
            )
            form_key = f"form:{hashlib.sha256(identity.encode()).hexdigest()[:20]}"
            fields = form.get("fields") if isinstance(form.get("fields"), list) else []
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="form",
                    asset_key=form_key,
                    facts={
                        "source_url": final_url,
                        "index": form.get("index"),
                        "url": form.get("action"),
                        "method": form.get("method"),
                        "id": form.get("id"),
                        "name": form.get("name"),
                        "fields": fields[:100],
                        "session": session,
                    },
                    evidence_id=evidence_id,
                    relations=(Relation(final_key, "contains", form_key),),
                )
            )
        return events
