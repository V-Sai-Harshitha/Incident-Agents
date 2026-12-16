"""Signed webhook notifications sent to applications when their reports change.

Configure per application in the JSON registry (``MCP_APPLICATIONS_FILE`` or
``MCP_APPLICATIONS_JSON``)::

    {"id": "service-a", "tokens": ["..."],
     "webhook_url": "https://service-a/hooks/incidents",
     "webhook_secret": "...",
     "webhook_statuses": ["PENDING_APPROVAL", "RESOLVED"],   # optional filter
     "webhook_min_severity": "HIGH"}                          # optional filter

Each request carries:

- ``X-Incident-Event: incident.report.updated``
- ``X-Incident-Timestamp``: Unix seconds
- ``X-Incident-Signature: sha256=<hex>``: HMAC-SHA256 of ``"<timestamp>.<body>"``
  using ``webhook_secret``

The body contains identifiers, status, and classification only (no stack
traces, root cause, or source); applications fetch the full report with
``get_incident_report``. ``reason`` is ``report_updated`` or
``duplicate_occurrence`` (the same failure happened again).

Delivery is retried on network errors, HTTP 429, and 5xx responses
(``WEBHOOK_MAX_ATTEMPTS``, default 3, with exponential backoff).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from typing import Any
from urllib.parse import urlparse

import requests

from incident_agents.app_identity import ApplicationIdentity, find_application
from incident_agents.metrics import WEBHOOKS
from incident_agents.models import IncidentReport
from incident_agents.report_store import status_phase

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"NONE": 0, "UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def sign(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def webhook_body(report: IncidentReport, reason: str = "report_updated") -> dict[str, Any]:
    return {
        "event": "incident.report.updated",
        "reason": reason,
        "incident_id": report.incident_id,
        "application_id": report.application_id,
        "status": report.status,
        "phase": status_phase(report.status),
        "severity": report.severity,
        "category": report.category,
        "incident_type": report.incident_type,
        "component": report.component,
        "error_type": report.error_type,
        "generated_at": report.generated_at,
        "workflow_id": report.workflow_id,
        "fingerprint": report.fingerprint,
        "occurrence_count": report.occurrence_count,
    }


def wants(application: ApplicationIdentity, report: IncidentReport) -> bool:
    """Apply the application's optional status/phase and minimum-severity filters."""
    if application.webhook_statuses:
        allowed = {value.upper() for value in application.webhook_statuses}
        if (report.status or "").upper() not in allowed and status_phase(report.status).upper() not in allowed:
            return False
    if application.webhook_min_severity:
        minimum = SEVERITY_RANK.get(application.webhook_min_severity.upper(), 0)
        if SEVERITY_RANK.get((report.severity or "").upper(), 0) < minimum:
            return False
    return True


def _max_attempts() -> int:
    try:
        return max(1, int(os.getenv("WEBHOOK_MAX_ATTEMPTS", "3")))
    except ValueError:
        return 3


def notify_report(
    report: IncidentReport,
    timeout: float = 5.0,
    *,
    reason: str = "report_updated",
    backoff_seconds: float = 1.0,
) -> bool:
    """Deliver a webhook. Failures are logged and never break the pipeline."""
    application = find_application(report.application_id)
    if application is None or not application.webhook_url:
        return False
    if urlparse(application.webhook_url).scheme not in {"http", "https"}:
        logger.warning("Ignoring webhook with unsupported scheme for %s", application.id)
        return False
    if not wants(application, report):
        WEBHOOKS.labels(outcome="filtered").inc()
        return False
    body = json.dumps(webhook_body(report, reason), separators=(",", ":"), default=str).encode("utf-8")
    attempts = _max_attempts()
    for attempt in range(1, attempts + 1):
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "X-Incident-Event": "incident.report.updated",
            "X-Incident-Timestamp": timestamp,
            "X-Incident-Delivery-Attempt": str(attempt),
        }
        if application.webhook_secret:
            headers["X-Incident-Signature"] = sign(application.webhook_secret, timestamp, body)
        retryable = True
        try:
            response = requests.post(
                application.webhook_url,
                data=body,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
            if response.status_code < 300:
                WEBHOOKS.labels(outcome="delivered").inc()
                return True
            retryable = response.status_code == 429 or response.status_code >= 500
        except requests.RequestException:
            pass
        if not retryable or attempt == attempts:
            break
        time.sleep(backoff_seconds * (2 ** (attempt - 1)))
    WEBHOOKS.labels(outcome="failed").inc()
    logger.warning(
        "Incident webhook delivery failed",
        extra={"incident_id": report.incident_id, "application_id": application.id},
    )
    return False


def notify_report_in_background(report: IncidentReport, *, reason: str = "report_updated") -> None:
    """Deliver without blocking the caller (used on the MCP request path)."""
    thread = threading.Thread(
        target=notify_report,
        args=(report.model_copy(deep=True),),
        kwargs={"reason": reason},
        name=f"webhook-{report.incident_id}",
        daemon=True,
    )
    thread.start()
