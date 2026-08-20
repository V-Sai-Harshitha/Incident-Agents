from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .models import IncidentEvent, RawEvidence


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
