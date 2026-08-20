from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Iterable

from .models import ComponentFinding, IncidentEvent, RawEvidence


ERROR_PATTERNS = [
    (r"traceback|exception|stack trace", "Application Runtime Exception", "application", "HIGH"),
    (r"\b5\d\d\b|internal server error", "HTTP 5xx Failure", "application", "HIGH"),
    (r"connection refused|connection reset|timeout|timed out", "Service Connectivity Failure", "infrastructure", "HIGH"),
    (r"access denied|authentication failed|invalid password", "Authentication Failure", "database", "HIGH"),
    (r"deadlock|lock wait timeout", "Database Lock/Deadlock", "database", "HIGH"),
    (r"slow query|query_time|long query", "Slow Database Query", "database", "MEDIUM"),
    (r"prometheus.*(down|failed|unhealthy)|target.*down", "Prometheus Collection Failure", "observability", "HIGH"),
    (r"loki.*(down|failed|unhealthy)|log collection.*failed", "Loki Collection Failure", "observability", "HIGH"),
    (r"importerror|modulenotfounderror|syntaxerror", "Worker Code/Import Failure", "runtime", "CRITICAL"),
]


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        text = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def _component_from(item: RawEvidence) -> str | None:
    if item.component:
        return item.component
    keys = ("service", "service_name", "component", "app", "application", "container", "pod", "deployment", "module", "logger")
    for key in keys:
        value = item.labels.get(key)
        if value:
            return str(value)
    text = item.message
    match = re.search(r"\b([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*[-_](?:service|api|worker|gateway|consumer|producer))\b", text, re.I)
    if match:
        return match.group(1)
    match = re.search(r"\b([A-Za-z0-9]+(?:\s+[A-Za-z0-9]+){0,2}\s+(?:Service|API|Worker|Gateway))\b", text, re.I)
    return match.group(1).strip() if match else None


def detect_component(event: IncidentEvent, evidence: Iterable[RawEvidence]) -> ComponentFinding:
    items = list(evidence)
    incident_dt = _parse_dt(event.incident_timestamp)
    candidates: list[tuple[int, int, int, ComponentFinding]] = []

    for idx, item in enumerate(items):
        text = item.message.lower()
        component = _component_from(item) or event.component or "Unknown"
        for pattern, incident_type, category, severity in ERROR_PATTERNS:
            if re.search(pattern, text, re.I):
                dt = _parse_dt(item.timestamp)
                distance = abs((dt - incident_dt).total_seconds()) if dt and incident_dt else 999999.0
                severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(severity, 4)
                concrete_rank = 0 if any(x in text for x in ("exception", "traceback", "error", "failed", "failure")) else 1
                finding = ComponentFinding(
                    component=component,
                    incident_type=incident_type,
                    category=category,
                    severity=severity,
                    confidence="HIGH" if dt and incident_dt and distance <= 30 else "MEDIUM" if dt and incident_dt and distance <= 120 else "LOW",
                    evidence_ids=[idx],
                    explanation=f"Evidence matched {incident_type} and points to component {component}.",
                )
                candidates.append((severity_rank, concrete_rank, int(distance), finding))
                break

    if not candidates:
        return ComponentFinding(
            component=event.component or "Unknown",
            incident_type="No Current Incident Detected",
            severity="NONE",
            confidence="LOW",
            explanation="No concrete failure pattern was found in the supplied evidence.",
        )

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    return candidates[0][3]

