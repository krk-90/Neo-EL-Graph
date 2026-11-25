"""Persistent JSON Lines worker for existing Neo-EL-Graph workflows."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.nvd_api_agent import NVDApiAgent  # noqa: E402
from agent.orchestrator.chat import handle_chat_message  # noqa: E402
from agent.orchestrator.graph import run_security_assessment  # noqa: E402


def _log(level: str, event: str, **fields: Any) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "event": event,
        **fields,
    }
    sys.stderr.write(json.dumps(record, default=str) + "\n")
    sys.stderr.flush()


def dispatch(message: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    request_id = message.get("id")
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("A non-empty string request id is required.")

    operation = message.get("type")
    payload = message.get("payload", {})
    if not isinstance(payload, dict):
        raise ValueError("Request payload must be a JSON object.")

    if operation == "ping":
        return {"pong": True, "echo": payload.get("echo")}, False
    if operation == "shutdown":
        return {"shutdown": True}, True
    if operation == "assessment":
        return run_security_assessment(**payload), False
    if operation == "chat":
        message = payload.get("message")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("A non-empty chat message is required.")
        return (
            handle_chat_message(
                message,
                payload.get("authorized_targets"),
                payload.get("context"),
            ),
            False,
        )
    if operation == "nvd_lookup":
        query = payload.get("query")
        if not isinstance(query, str):
            raise ValueError("NVD lookup query must be a string.")
        result = NVDApiAgent().ask(
            query,
            limit=payload.get("limit", 10),
            severity=payload.get("severity"),
        )
        return {
            "query": result.query,
            "cve_ids": list(result.cve_ids),
            "vulnerabilities": list(result.vulnerabilities),
        }, False
    raise ValueError(f"Unsupported worker request type: {operation!r}.")


def _write_response(response: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(response, default=str) + "\n")
    sys.stdout.flush()


def main() -> None:
    _log("info", "worker_ready")
    _write_response({"type": "ready"})
    for line in sys.stdin:
        if not line.strip():
            continue
        request_id = None
        should_stop = False
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("Each request must be a JSON object.")
            request_id = message.get("id")
            result, should_stop = dispatch(message)
            response = {"id": request_id, "ok": True, "result": result}
        except Exception as exc:
            _log(
                "error",
                "request_failed",
                request_id=request_id,
                error_type=type(exc).__name__,
                message=str(exc),
            )
            response = {
                "id": request_id,
                "ok": False,
                "error": {"type": type(exc).__name__, "message": str(exc)},
            }
        _write_response(response)
        if should_stop:
            break
    _log("info", "worker_stopped")


if __name__ == "__main__":
    main()
