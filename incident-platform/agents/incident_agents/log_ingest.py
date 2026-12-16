"""Application log ingestion into the platform's Loki.

``POST /v1/logs`` (authenticated with the application's MCP token) accepts::

    {"logs": [{"timestamp": "2026-01-15T10:00:00Z", "level": "error",
               "message": "...", "trace_id": "...", "request_id": "...",
               "labels": {"service": "api", "environment": "prod"},
               "attributes": {...}}]}

Stored streams always carry ``application=<authenticated id>`` and
``source="app"``; applications cannot write into another application's stream.
Only a few low-cardinality labels are kept as Loki labels; everything else is
stored in the JSON log line.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import time
from typing import Any

import requests

MAX_ENTRIES = 500
MAX_MESSAGE_CHARS = 16000
_ALLOWED_LABELS = ("service", "environment", "level")
_LEVELS = {"trace", "debug", "info", "warning", "warn", "error", "critical", "fatal"}


class LogIngestError(ValueError):
    pass


def _nanoseconds(value: Any) -> str:
    if value in (None, ""):
        return str(time.time_ns())
    try:
        moment = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise LogIngestError(f"Invalid timestamp: {value}") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return str(int(moment.timestamp() * 1_000_000_000))


def _label_value(value: Any) -> str:
    return str(value or "").strip()[:100]


def build_push_payload(application_id: str, body: Any) -> tuple[dict[str, Any], int]:
    """Validate an ingestion request and convert it to a Loki push payload."""
    if not isinstance(body, dict) or not isinstance(body.get("logs"), list):
        raise LogIngestError('Body must be {"logs": [...]}')
    entries = body["logs"]
    if not entries:
        raise LogIngestError("No log entries supplied")
    if len(entries) > MAX_ENTRIES:
        raise LogIngestError(f"At most {MAX_ENTRIES} log entries per request")

    streams: dict[tuple[tuple[str, str], ...], list[list[str]]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not str(entry.get("message") or "").strip():
            raise LogIngestError("Every log entry needs a message")
        level = str(entry.get("level") or "info").strip().lower()
        if level not in _LEVELS:
            level = "info"
        supplied = entry.get("labels") if isinstance(entry.get("labels"), dict) else {}
        labels = {
            key: _label_value(supplied.get(key))
            for key in _ALLOWED_LABELS
            if key != "level" and _label_value(supplied.get(key))
        }
        labels.update({"application": application_id, "source": "app", "level": level})
        line = {
            "message": str(entry["message"])[:MAX_MESSAGE_CHARS],
            "level": level,
            **{
                key: entry[key]
                for key in ("trace_id", "request_id", "correlation_id", "logger", "error")
                if entry.get(key) not in (None, "")
            },
        }
        attributes = entry.get("attributes")
        if isinstance(attributes, dict) and attributes:
            line["attributes"] = attributes
        extra_labels = {key: value for key, value in supplied.items() if key not in _ALLOWED_LABELS}
        if extra_labels:
            line["labels"] = extra_labels
        key = tuple(sorted(labels.items()))
        streams.setdefault(key, []).append(
            [_nanoseconds(entry.get("timestamp")), json.dumps(line, default=str, separators=(",", ":"))]
        )
    payload = {
        "streams": [
            {"stream": dict(key), "values": sorted(values, key=lambda value: value[0])}
            for key, values in streams.items()
        ]
    }
    return payload, len(entries)


def push_to_loki(payload: dict[str, Any], loki_url: str | None = None, timeout: float = 10) -> None:
    url = (loki_url or os.getenv("LOKI_URL", "http://localhost:3100")).rstrip("/")
    response = requests.post(f"{url}/loki/api/v1/push", json=payload, timeout=timeout)
    response.raise_for_status()
