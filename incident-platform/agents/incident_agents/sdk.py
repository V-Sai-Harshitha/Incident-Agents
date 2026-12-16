from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
import uuid

from .models import IncidentEvent, RawEvidence


INCIDENT_CATEGORIES = {
    "frontend": "Frontend",
    "backend": "Backend",
    "temporal": "Temporal",
    "monitoring": "Monitoring",
    "cloud": "Cloud",
    "github": "GitHub",
    "database": "Database",
}


def incident_category(
    source: str | None,
    event_type: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> str:
    metadata = metadata or {}
    explicit = metadata.get("category") or metadata.get("root_category")
    if explicit:
        normalized = str(explicit).strip().lower()
        return INCIDENT_CATEGORIES.get(normalized, str(explicit).strip().title())

    text = f"{source or ''} {event_type or ''}".lower()
    if any(value in text for value in ("mysql", "postgres", "database", "sql")):
        return "Database"
    if "github" in text:
        return "GitHub"
    if any(value in text for value in ("aws", "cloud", "kubernetes", "pod", "deployment")):
        return "Cloud"
    if any(value in text for value in ("loki", "prometheus", "monitoring", "metric", "alert")):
        return "Monitoring"
    for key, category in INCIDENT_CATEGORIES.items():
        if key in text:
            return category
    return "Backend"


def make_incident_id(
    category: str,
    timestamp: str | datetime | None = None,
    unique_id: str | None = None,
) -> str:
    if timestamp is None:
        incident_time = datetime.now(timezone.utc)
    elif isinstance(timestamp, datetime):
        incident_time = timestamp
    else:
        try:
            incident_time = datetime.fromisoformat(
                timestamp.strip().replace("Z", "+00:00")
            )
        except ValueError:
            incident_time = datetime.now(timezone.utc)
    if incident_time.tzinfo is None:
        incident_time = incident_time.replace(tzinfo=timezone.utc)
    incident_time = incident_time.astimezone(timezone.utc)
    safe_category = re.sub(r"[^A-Za-z0-9]+", "-", category).strip("-") or "Backend"
    suffix = unique_id or uuid.uuid4().hex[:8]
    return f"INC-{safe_category}-{incident_time:%Y-%m-%d}-{suffix}"


def make_event(
    incident_id: str,
    event_type: str,
    source: str,
    message: str,
    component: str | None = None,
    severity: str = "UNKNOWN",
    incident_timestamp: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> IncidentEvent:
    timestamp = incident_timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return IncidentEvent(
        incident_id=incident_id,
        incident_timestamp=timestamp,
        source=source,
        event_type=event_type,
        component=component,
        severity=severity,
        message=message,
        metadata=metadata or {},
    )


def exception_evidence(exc: BaseException, component: str, timestamp: str | None = None) -> RawEvidence:
    return RawEvidence(
        source="application",
        timestamp=timestamp,
        message=f"{type(exc).__name__}: {exc}",
        component=component,
        kind="traceback",
        labels={"exception_type": type(exc).__name__},
    )
