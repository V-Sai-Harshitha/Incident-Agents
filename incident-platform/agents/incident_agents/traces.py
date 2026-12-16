"""OpenTelemetry trace evidence.

Converts OTLP/JSON traces (the format produced by OpenTelemetry SDK exporters
and returned by trace backends such as Grafana Tempo) into ``RawEvidence``.

Traces reach the platform in two ways:

- An application includes an OTLP/JSON document in
  ``IncidentEvent.metadata["otlp_traces"]``.
- ``TRACE_QUERY_URL`` points at a trace backend; the platform fetches the trace
  for ``metadata["trace_id"]`` (or ``metadata["request_context"]["trace_id"]``).
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Iterable

import requests

from incident_agents.models import IncidentEvent, RawEvidence

_STATUS_ERROR = {2, "STATUS_CODE_ERROR", "ERROR"}
_MAX_NON_ERROR_SPANS = 20
_ENDPOINT_ATTRIBUTES = ("http.route", "url.path", "http.target", "rpc.method", "db.operation")


def _attribute_value(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in value:
            return value[key]
    if "arrayValue" in value:
        return [_attribute_value(item) for item in value["arrayValue"].get("values", [])]
    return None


def _attributes(items: Iterable[dict[str, Any]] | None) -> dict[str, Any]:
    return {
        str(item.get("key")): _attribute_value(item.get("value"))
        for item in items or []
        if isinstance(item, dict) and item.get("key")
    }


def _identifier(value: Any) -> str:
    """OTLP/JSON uses hex IDs; some exporters emit base64. Normalize to hex."""
    text = str(value or "")
    if not text:
        return ""
    if all(char in "0123456789abcdefABCDEF" for char in text):
        return text.lower()
    try:
        return base64.b64decode(text).hex()
    except (ValueError, TypeError):
        return text


def _timestamp(nanos: Any) -> str | None:
    try:
        value = int(nanos)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    moment = datetime.fromtimestamp(value / 1_000_000_000, tz=timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")


def _is_error(span: dict[str, Any]) -> bool:
    status = span.get("status") or {}
    return status.get("code") in _STATUS_ERROR


def _exception(span: dict[str, Any]) -> dict[str, Any] | None:
    for event in span.get("events") or []:
        if event.get("name") != "exception":
            continue
        attributes = _attributes(event.get("attributes"))
        return {
            "type": attributes.get("exception.type"),
            "message": attributes.get("exception.message"),
            "stacktrace": attributes.get("exception.stacktrace"),
        }
    return None


def _resource_spans(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    # OTLP/JSON uses "resourceSpans"; older Tempo responses use "batches".
    return list(payload.get("resourceSpans") or payload.get("batches") or [])


def otlp_to_evidence(payload: dict[str, Any], *, max_items: int = 100) -> list[RawEvidence]:
    """Convert an OTLP/JSON trace document to evidence.

    All error spans are kept. Non-error spans are limited to the slowest
    ``_MAX_NON_ERROR_SPANS`` to keep the evidence focused.
    """
    errors: list[RawEvidence] = []
    others: list[tuple[int, RawEvidence]] = []
    for resource_span in _resource_spans(payload):
        resource = _attributes((resource_span.get("resource") or {}).get("attributes"))
        service = resource.get("service.name")
        scopes = resource_span.get("scopeSpans") or resource_span.get("instrumentationLibrarySpans") or []
        for scope in scopes:
            for span in scope.get("spans") or []:
                attributes = _attributes(span.get("attributes"))
                try:
                    duration_ns = int(span.get("endTimeUnixNano") or 0) - int(span.get("startTimeUnixNano") or 0)
                except (TypeError, ValueError):
                    duration_ns = 0
                duration_ms = round(max(duration_ns, 0) / 1_000_000, 3)
                is_error = _is_error(span)
                exception = _exception(span)
                status_message = (span.get("status") or {}).get("message")
                endpoint = next(
                    (attributes[key] for key in _ENDPOINT_ATTRIBUTES if attributes.get(key)),
                    None,
                )
                message = f"{service or 'unknown-service'}: {span.get('name') or 'span'} ({duration_ms} ms)"
                if is_error:
                    detail = (exception or {}).get("message") or status_message or "error"
                    message += f" failed: {detail}"
                metadata: dict[str, Any] = {
                    "trace_id": _identifier(span.get("traceId")),
                    "span_id": _identifier(span.get("spanId")),
                    "parent_span_id": _identifier(span.get("parentSpanId")),
                    "span_name": span.get("name"),
                    "duration_ms": duration_ms,
                    "attributes": attributes,
                    "resource": resource,
                }
                if endpoint:
                    metadata["endpoint"] = endpoint
                if exception and (exception.get("type") or exception.get("message")):
                    metadata["error"] = {
                        "type": exception.get("type"),
                        "message": exception.get("message"),
                        "endpoint": endpoint,
                        "layer": "application",
                    }
                    if exception.get("stacktrace"):
                        metadata["stacktrace"] = exception["stacktrace"]
                item = RawEvidence(
                    source="trace",
                    timestamp=_timestamp(span.get("startTimeUnixNano")),
                    message=message,
                    component=service,
                    kind="span_error" if is_error else "span",
                    labels={"service": service} if service else {},
                    metadata=metadata,
                    value=duration_ms,
                )
                if is_error:
                    errors.append(item)
                else:
                    others.append((duration_ns, item))
    others.sort(key=lambda row: row[0], reverse=True)
    selected = errors + [item for _, item in others[:_MAX_NON_ERROR_SPANS]]
    return selected[:max_items]


def trace_id_for(event: IncidentEvent) -> str | None:
    metadata = event.metadata or {}
    context = metadata.get("request_context") if isinstance(metadata.get("request_context"), dict) else {}
    value = metadata.get("trace_id") or context.get("trace_id")
    return str(value).strip() or None if value else None


class TraceQueryAdapter:
    """Fetch an OTLP/JSON trace by ID from a trace backend.

    ``url`` may contain ``{trace_id}``; otherwise the ID is appended as a path
    segment (for example ``http://tempo:3200/api/traces``).
    """

    def __init__(self, url: str, timeout: float = 10) -> None:
        self.url = url
        self.timeout = timeout

    def fetch(self, trace_id: str) -> dict[str, Any]:
        safe_id = "".join(char for char in trace_id if char.isalnum())
        if not safe_id:
            raise ValueError("Invalid trace_id")
        target = (
            self.url.replace("{trace_id}", safe_id)
            if "{trace_id}" in self.url
            else f"{self.url.rstrip('/')}/{safe_id}"
        )
        response = requests.get(target, headers={"Accept": "application/json"}, timeout=self.timeout)
        response.raise_for_status()
        payload = response.json()
        return payload.get("trace", payload) if isinstance(payload, dict) else {}
