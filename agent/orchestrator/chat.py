"""Intent routing and short-lived conversational state for the chat interface."""

from __future__ import annotations

import re
from typing import Any

from agent.nvd_api_agent import NVDApiAgent
from agent.orchestrator.graph import run_security_assessment
from agent.orchestrator.nodes import classify_node

NVD_INTENT = re.compile(r"\b(?:nvd|cve|vulnerabilit(?:y|ies))\b", re.IGNORECASE)
ASSESSMENT_INTENT = re.compile(
    r"\b(?:assess(?:ment)?|check|inspect|audit|analy[sz]e|test|evaluate)\b",
    re.IGNORECASE,
)
FOLLOW_UP_INTENT = re.compile(
    r"\b(?:explain|why|more details|tell me more|what does .+ mean|"
    r"what should i do|next steps|recommendation|remediation)\b",
    re.IGNORECASE,
)
CIDR_PATTERN = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\w.])"
)
IP_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w./])")
HOST_PATTERN = re.compile(
    r"(?<![@\w-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}\.?(?![\w-])"
)
LOCALHOST_PATTERN = re.compile(r"\blocalhost\b", re.IGNORECASE)
BARE_HOST_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
BARE_HOST_EXCLUSIONS = {
    "cancel",
    "check",
    "cve",
    "dns",
    "host",
    "nvd",
    "ping",
    "port",
    "ports",
    "scan",
    "server",
    "target",
    "test",
    "tls",
}
PORT_PATTERN = re.compile(r"\bports?\b\s*(?:[:=]\s*)?([\d,\s]+)", re.IGNORECASE)
PENDING_KEYS = {"request", "target", "target_range", "ports", "awaiting"}
CONTEXT_KEYS = {"pending", "last_target", "last_target_range", "last_report"}


def _validate_context(context: Any) -> dict[str, Any]:
    if context is None:
        return {}
    if not isinstance(context, dict) or set(context) - CONTEXT_KEYS:
        raise ValueError("Invalid chat context.")

    clean: dict[str, Any] = {}
    for key in ("last_target", "last_target_range"):
        value = context.get(key)
        if value is not None:
            if not isinstance(value, str) or len(value) > 253:
                raise ValueError("Invalid chat context target.")
            clean[key] = value

    pending = context.get("pending")
    if pending is not None:
        if not isinstance(pending, dict) or set(pending) - PENDING_KEYS:
            raise ValueError("Invalid pending chat request.")
        request = pending.get("request")
        awaiting = pending.get("awaiting")
        ports = pending.get("ports", [])
        if (
            not isinstance(request, str)
            or not request.strip()
            or len(request) > 2000
            or not isinstance(awaiting, str)
            or awaiting not in {"target", "target_range"}
            or not isinstance(ports, list)
            or len(ports) > 64
            or any(
                type(port) is not int or port < 1 or port > 65535
                for port in ports
            )
        ):
            raise ValueError("Invalid pending chat request.")
        target = pending.get("target")
        target_range = pending.get("target_range")
        if target is not None and (
            not isinstance(target, str) or len(target) > 253
        ):
            raise ValueError("Invalid pending chat target.")
        if target_range is not None and (
            not isinstance(target_range, str) or len(target_range) > 253
        ):
            raise ValueError("Invalid pending chat range.")
        clean["pending"] = {
            "request": request,
            "target": target,
            "target_range": target_range,
            "ports": ports,
            "awaiting": awaiting,
        }

    last_report = context.get("last_report")
    if last_report is not None:
        if (
            not isinstance(last_report, dict)
            or set(last_report) - {"route", "summary", "findings"}
            or not isinstance(last_report.get("route"), str)
            or last_report.get("route") not in {"network_assessment", "nvd_lookup"}
            or not isinstance(last_report.get("summary"), str)
            or len(last_report["summary"]) > 2000
            or not isinstance(last_report.get("findings", []), list)
            or len(last_report.get("findings", [])) > 5
        ):
            raise ValueError("Invalid previous report context.")
        findings = []
        for finding in last_report.get("findings", []):
            if (
                not isinstance(finding, dict)
                or set(finding) - {"title", "detail"}
                or not isinstance(finding.get("title", ""), str)
                or not isinstance(finding.get("detail", ""), str)
            ):
                raise ValueError("Invalid previous report context.")
            findings.append(
                {
                    "title": finding.get("title", "")[:300],
                    "detail": finding.get("detail", "")[:1000],
                }
            )
        clean["last_report"] = {
            "route": last_report["route"],
            "summary": last_report["summary"],
            "findings": findings,
        }
    return clean


def _base_context(context: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in context.items()
        if key in {"last_target", "last_target_range", "last_report"}
    }


def _find_targets(
    message: str,
    allow_bare_hostname: bool = False,
) -> list[tuple[str, str]]:
    targets = [
        ("target_range", match.group(0))
        for match in CIDR_PATTERN.finditer(message)
    ]
    targets.extend(
        ("target", match.group(0))
        for match in IP_PATTERN.finditer(message)
    )
    targets.extend(
        ("target", match.group(0).rstrip("."))
        for match in HOST_PATTERN.finditer(message)
    )
    targets.extend(
        ("target", match.group(0))
        for match in LOCALHOST_PATTERN.finditer(message)
    )
    bare_hostname = message.strip().rstrip(".")
    if (
        allow_bare_hostname
        and not targets
        and bare_hostname.lower() not in BARE_HOST_EXCLUSIONS
        and not NVD_INTENT.search(bare_hostname)
        and BARE_HOST_PATTERN.fullmatch(bare_hostname)
    ):
        targets.append(("target", bare_hostname))
    unique = []
    seen = set()
    for kind, value in targets:
        key = (kind, value.lower())
        if key not in seen:
            unique.append((kind, value))
            seen.add(key)
    return unique


def _find_ports(message: str) -> list[int]:
    match = PORT_PATTERN.search(message)
    if not match:
        return []
    ports = [int(value) for value in re.findall(r"\d+", match.group(1))]
    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Ports must be between 1 and 65535.")
    return ports


def _network_plan(
    request: str,
    target: str | None,
    target_range: str | None,
    ports: list[int],
    context: dict[str, Any],
) -> dict[str, Any]:
    classification = classify_node(
        {"request": request, "target": target, "target_range": target_range}
    )
    agents = classification["selected_agents"]
    awaiting = None
    if "network_discovery" in agents and not target_range:
        awaiting = "target_range"
    elif any(agent != "network_discovery" for agent in agents) and not target:
        awaiting = "target"

    if awaiting:
        pending = {
            "request": request,
            "target": target,
            "target_range": target_range,
            "ports": ports,
            "awaiting": awaiting,
        }
        next_context = _base_context(context)
        next_context["pending"] = pending
        if awaiting == "target_range":
            reply = (
                "Which authorized CIDR range should I use for network discovery? "
                "Reply with a range or say 'cancel'."
            )
        else:
            reply = "Which authorized host should I check? Reply with a hostname/IP or say 'cancel'."
        return {
            "route": "network_assessment",
            "agents": agents,
            "needs_input": True,
            "reply": reply,
            "context": next_context,
        }

    next_context = {
        key: value
        for key, value in _base_context(context).items()
        if key != "last_report"
    }
    next_context.pop("last_target", None)
    next_context.pop("last_target_range", None)
    if target:
        next_context["last_target"] = target
    if target_range:
        next_context["last_target_range"] = target_range
    return {
        "route": "network_assessment",
        "agents": agents,
        "target": target,
        "target_range": target_range,
        "ports": ports,
        "request": request,
        "context": next_context,
    }


def _follow_up(message: str, context: dict[str, Any]) -> dict[str, Any] | None:
    report = context.get("last_report")
    if not report or not FOLLOW_UP_INTENT.search(message):
        return None

    details = [report["summary"]]
    details.extend(
        f"{finding['title']}: {finding['detail']}"
        for finding in report.get("findings", [])
        if finding.get("detail")
    )
    return {
        "route": "follow_up",
        "reply": "\n".join(details),
        "context": _base_context(context),
    }


def plan_chat_message(
    message: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    conversation = _validate_context(context)
    text = message.strip()
    if text.lower() in {"cancel", "start over", "new chat"}:
        return {
            "route": "conversation",
            "reply": "Okay, I cleared the pending request. What would you like to do?",
            "context": {},
        }

    follow_up = _follow_up(text, conversation)
    if follow_up:
        return follow_up

    pending = conversation.get("pending")
    targets = _find_targets(text, allow_bare_hostname=bool(conversation.get("pending")))
    if pending and not (NVD_INTENT.search(text) and not targets):
        if len(targets) > 1:
            next_context = _base_context(conversation)
            next_context["pending"] = pending
            return {
                "route": "network_assessment",
                "agents": classify_node({"request": pending["request"]})[
                    "selected_agents"
                ],
                "needs_input": True,
                "reply": "Please send one authorized host or range at a time.",
                "context": next_context,
            }
        target = pending.get("target")
        target_range = pending.get("target_range")
        if targets:
            kind, value = targets[0]
            if pending["awaiting"] == "target_range" and kind != "target_range":
                next_context = _base_context(conversation)
                next_context["pending"] = pending
                return {
                    "route": "network_assessment",
                    "agents": classify_node({"request": pending["request"]})[
                        "selected_agents"
                    ],
                    "needs_input": True,
                    "reply": "Please reply with an authorized CIDR range, such as 192.0.2.0/24, or say 'cancel'.",
                    "context": next_context,
                }
            if kind == "target_range":
                target_range = value
            else:
                target = value
        else:
            next_context = _base_context(conversation)
            next_context["pending"] = pending
            prompt = (
                "Please reply with an IP range in CIDR format, such as 192.0.2.0/24."
                if pending["awaiting"] == "target_range"
                else "Please reply with one authorized hostname or IP address, or say 'cancel'."
            )
            return {
                "route": "network_assessment",
                "agents": classify_node({"request": pending["request"]})[
                    "selected_agents"
                ],
                "needs_input": True,
                "reply": prompt,
                "context": next_context,
            }

        ports = pending["ports"] or _find_ports(text)
        return _network_plan(
            pending["request"],
            target,
            target_range,
            ports,
            conversation,
        )

    if len(targets) > 1:
        return {
            "route": "clarification",
            "reply": "Please include one target or target range per assessment.",
            "context": _base_context(conversation),
        }

    target = None
    target_range = None
    if targets:
        kind, value = targets[0]
        if kind == "target_range":
            target_range = value
        else:
            target = value

    classification = classify_node(
        {
            "request": text,
            "target": target,
            "target_range": target_range,
        }
    )
    explicit_network_intent = classification["classification"] != "assessment"

    if explicit_network_intent or ASSESSMENT_INTENT.search(text):
        if not target and not target_range:
            target = conversation.get("last_target")
            target_range = conversation.get("last_target_range")
        return _network_plan(
            text,
            target,
            target_range,
            _find_ports(text),
            conversation,
        )

    if NVD_INTENT.search(text):
        return {
            "route": "nvd_lookup",
            "agents": ["nvd_api_agent"],
            "context": _base_context(conversation),
        }

    if target or target_range:
        return {
            "route": "clarification",
            "reply": "What would you like me to check on that target?",
            "context": _base_context(conversation),
        }

    return {
        "route": "clarification",
        "reply": (
            "I can look up a CVE or vulnerability in NVD, or check an authorized "
            "host for DNS, ports, TLS, or network diagnostics. What would you like?"
        ),
        "context": _base_context(conversation),
    }


def _make_last_report(
    route: str,
    report: dict[str, Any],
) -> dict[str, Any]:
    if route == "network_assessment":
        assessment = report.get("assessment", {})
        findings = [
            {
                "title": f"{item.get('severity', 'Finding')} finding",
                "detail": item.get("observation", ""),
            }
            for item in assessment.get("findings", [])[:5]
        ]
        return {
            "route": route,
            "summary": assessment.get("summary", "Assessment completed."),
            "findings": findings,
        }
    vulnerabilities = report.get("vulnerabilities", [])
    findings = [
        {
            "title": f"{item.get('cve_id', 'CVE')} ({item.get('cvss', {}).get('severity', 'unknown severity')})",
            "detail": item.get("description", ""),
        }
        for item in vulnerabilities[:5]
    ]
    return {
        "route": route,
        "summary": f"NVD lookup returned {len(vulnerabilities)} result(s) for {report.get('query', 'the query')}.",
        "findings": findings,
    }


def handle_chat_message(
    message: str,
    authorized_targets: list[str] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    plan = plan_chat_message(message, context)
    route = plan["route"]

    if route in {"clarification", "conversation", "follow_up"} or plan.get(
        "needs_input"
    ):
        return plan

    if route == "nvd_lookup":
        result = NVDApiAgent().ask(message, limit=5)
        vulnerabilities = list(result.vulnerabilities)
        report = {
            "query": result.query,
            "cve_ids": list(result.cve_ids),
            "vulnerabilities": vulnerabilities,
        }
        context_out = plan.get("context", {})
        context_out["last_report"] = _make_last_report(route, report)
        return {
            "route": route,
            "agents": plan["agents"],
            "reply": f"NVD lookup returned {len(vulnerabilities)} result(s).",
            "report": report,
            "context": context_out,
        }

    scope = authorized_targets or []
    if not scope:
        return {
            "route": route,
            "agents": plan["agents"],
            "reply": (
                "Network assessments are disabled. Configure AUTHORIZED_TARGETS "
                "in the server .env file, then restart the app."
            ),
            "context": plan.get("context", {}),
        }

    result = run_security_assessment(
        request=plan["request"],
        target=plan.get("target"),
        target_range=plan.get("target_range"),
        authorized_targets=scope,
        ports=plan.get("ports"),
    )
    report = {key: value for key, value in result.items() if key != "authorized_targets"}
    context_out = plan.get("context", {})
    context_out["last_report"] = _make_last_report(route, report)
    return {
        "route": route,
        "agents": plan["agents"],
        "reply": result["assessment"]["summary"],
        "report": report,
        "context": context_out,
    }
