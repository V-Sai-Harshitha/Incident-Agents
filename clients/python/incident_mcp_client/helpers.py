"""Helpers for building incident payloads and verifying platform webhooks."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import time
import traceback as traceback_module
from typing import Any
import uuid


def current_trace_id() -> str | None:
    """Trace ID of the active OpenTelemetry span, when OpenTelemetry is installed."""
    try:
        from opentelemetry import trace
    except ImportError:
        return None
    context = trace.get_current_span().get_span_context()
    if not getattr(context, "is_valid", False):
        return None
    return format(context.trace_id, "032x")


def exception_to_incident(
    exc: BaseException,
    *,
    incident_id_prefix: str,
    component: str,
    source: str | None = None,
    severity: str = "HIGH",
    endpoint: str | None = None,
    request_id: str | None = None,
    trace_id: str | None = None,
    health_check_url: str | None = None,
    metadata: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build ``analyze_incident`` / ``submit_incident_analysis`` arguments from an exception.

    The innermost traceback frame provides the file, line, and function. The
    active OpenTelemetry trace ID is attached automatically when available.
    """
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    timestamp = moment.isoformat().replace("+00:00", "Z")
    frames = traceback_module.extract_tb(exc.__traceback__) if exc.__traceback__ else []
    frame = frames[-1] if frames else None
    error = {
        "type": type(exc).__name__,
        "message": str(exc),
        "file": frame.filename if frame else None,
        "line": frame.lineno if frame else None,
        "function": frame.name if frame else None,
        "code": frame.line if frame else None,
        "endpoint": endpoint,
        "layer": "application",
    }
    error = {key: value for key, value in error.items() if value is not None}
    resolved_trace_id = trace_id or current_trace_id()
    request_context = {
        key: value
        for key, value in {"request_id": request_id, "trace_id": resolved_trace_id}.items()
        if value
    }
    event_metadata: dict[str, Any] = {**(metadata or {}), "error": error}
    if request_context:
        event_metadata["request_context"] = request_context
    if resolved_trace_id:
        event_metadata["trace_id"] = resolved_trace_id
    if health_check_url:
        event_metadata["health_check_url"] = health_check_url
    formatted = "".join(traceback_module.format_exception(type(exc), exc, exc.__traceback__))
    return {
        "event": {
            "incident_id": f"{incident_id_prefix}{moment:%Y-%m-%d}-{uuid.uuid4().hex[:8]}",
            "incident_timestamp": timestamp,
            "source": source or component,
            "event_type": "backend_exception",
            "component": component,
            "severity": severity,
            "message": f"{type(exc).__name__}: {exc}",
            "metadata": event_metadata,
        },
        "evidence": {
            "items": [
                {
                    "source": "application",
                    "timestamp": timestamp,
                    "message": formatted,
                    "component": component,
                    "kind": "traceback",
                    "metadata": {"error": error},
                }
            ]
        },
    }


def error_to_incident(
    message: str,
    *,
    incident_id_prefix: str,
    component: str,
    source: str | None = None,
    severity: str = "HIGH",
    error_type: str | None = None,
    logs: list[str] | None = None,
    context: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build ``analyze_incident`` / ``submit_incident_analysis`` arguments without an exception.

    For applications that only have an error message — no traceback, no
    observability tooling. Optional log lines and context are attached so the
    platform can analyze whatever the application knows. No Loki, Prometheus,
    GitHub, tracing, or database monitoring is required.
    """
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    timestamp = moment.isoformat().replace("+00:00", "Z")
    metadata: dict[str, Any] = dict(context or {})
    if error_type:
        metadata["error"] = {"type": error_type, "message": message}
    if logs:
        metadata["logs"] = [str(line)[:4000] for line in logs[:20]]
    return {
        "event": {
            "incident_id": f"{incident_id_prefix}{moment:%Y-%m-%d}-{uuid.uuid4().hex[:8]}",
            "incident_timestamp": timestamp,
            "source": source or component,
            "event_type": error_type or "application_error",
            "component": component,
            "severity": severity,
            "message": message[:2000],
            "metadata": metadata,
        },
    }


def verify_webhook_signature(
    secret: str,
    body: bytes,
    timestamp: str,
    signature: str,
    *,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Check ``X-Incident-Signature`` for a webhook delivered by the platform."""
    try:
        sent = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs((time.time() if now is None else now) - sent) > max_age_seconds:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature or "")
