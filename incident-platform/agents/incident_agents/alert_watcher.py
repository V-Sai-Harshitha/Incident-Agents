"""Turn firing Prometheus alerts into incidents.

Prometheus evaluates the rules in ``monitoring/prometheus/alerts.yml``. The
worker polls ``/api/v1/alerts`` every ``PROMETHEUS_ALERT_POLL_SECONDS``
(default 30; 0 disables) and starts one incident per firing alert instance.
No Alertmanager is required.

Ownership: an alert with an ``application`` label that matches a registered
application belongs to that application (using its incident ID prefix);
every other alert belongs to the platform operator (``INC-Alert-``).

The incident ID is derived from the alert's labels and ``activeAt``, so an alert
that keeps firing produces one incident, and a later re-fire produces a new one.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from typing import Any, Awaitable, Callable

import requests

from incident_agents.app_identity import find_application
from incident_agents.config import AgentConfig
from incident_agents.metrics import ALERT_INCIDENTS, COLLECTOR_ERRORS
from incident_agents.report_store import get_report_payload

logger = logging.getLogger(__name__)

_SEVERITY = {"critical": "CRITICAL", "page": "CRITICAL", "high": "HIGH", "error": "HIGH", "warning": "MEDIUM", "info": "LOW"}


def fetch_firing_alerts(prometheus_url: str, timeout: float = 10) -> list[dict[str, Any]]:
    response = requests.get(f"{prometheus_url.rstrip('/')}/api/v1/alerts", timeout=timeout)
    response.raise_for_status()
    alerts = (response.json().get("data") or {}).get("alerts") or []
    return [alert for alert in alerts if alert.get("state") == "firing"]


def alert_to_incident(alert: dict[str, Any]) -> dict[str, Any]:
    labels = {str(key): str(value) for key, value in (alert.get("labels") or {}).items()}
    annotations = {str(key): str(value) for key, value in (alert.get("annotations") or {}).items()}
    alertname = labels.get("alertname", "PrometheusAlert")
    active_at = str(alert.get("activeAt") or "")
    owner = find_application(labels.get("application"))
    application_id = owner.id if owner else "platform-operator"
    prefix = (owner.incident_id_prefix if owner and owner.incident_id_prefix else "INC-Alert-")
    digest = hashlib.sha256(
        json.dumps({"labels": labels, "activeAt": active_at}, sort_keys=True).encode("utf-8")
    ).hexdigest()[:10]
    safe_name = re.sub(r"[^A-Za-z0-9]+", "", alertname)[:40] or "Alert"
    incident_id = f"{prefix}{active_at[:10] or 'alert'}-{safe_name}-{digest}"
    component = labels.get("service") or labels.get("component") or labels.get("job") or labels.get("instance") or "monitoring"
    summary = annotations.get("summary") or alertname
    description = annotations.get("description") or ""
    message = f"Prometheus alert {alertname} is firing: {summary}"
    if description:
        message += f". {description}"
    metadata: dict[str, Any] = {
        "application_id": application_id,
        "category": labels.get("category") or "Monitoring",
        "alert": {"labels": labels, "annotations": annotations, "active_at": active_at, "value": alert.get("value")},
        "error": {
            "type": f"PrometheusAlert:{alertname}",
            "message": summary,
            "layer": labels.get("category", "monitoring").lower(),
        },
    }
    if annotations.get("runbook_url"):
        metadata["runbook_url"] = annotations["runbook_url"]
    return {
        "event": {
            "incident_id": incident_id,
            "incident_timestamp": active_at or None,
            "source": "prometheus",
            "event_type": "prometheus_alert",
            "component": component,
            "severity": _SEVERITY.get(labels.get("severity", "").lower(), "HIGH"),
            "message": message,
            "metadata": metadata,
        },
        "evidence": {
            "items": [
                {
                    "source": "prometheus",
                    "timestamp": active_at or None,
                    "message": message,
                    "component": component,
                    "kind": "alert",
                    "labels": labels,
                    "metadata": {"annotations": annotations, "value": alert.get("value"), "active_at": active_at},
                    "value": alert.get("value"),
                }
            ],
            "source_health": {"prometheus": "alert"},
        },
    }


async def poll_once(
    config: AgentConfig,
    submit: Callable[[dict[str, Any]], Awaitable[Any]],
    seen: set[str],
) -> list[str]:
    """Start incidents for newly firing alerts. Returns the incident IDs started."""
    try:
        alerts = await asyncio.to_thread(fetch_firing_alerts, config.prometheus_url)
    except Exception:
        COLLECTOR_ERRORS.labels(collector="prometheus_alerts").inc()
        logger.warning("Could not read Prometheus alerts", exc_info=True)
        return []
    started: list[str] = []
    for alert in alerts:
        incident = alert_to_incident(alert)
        incident_id = incident["event"]["incident_id"]
        if not incident["event"]["incident_timestamp"]:
            continue
        if incident_id in seen:
            continue
        if await asyncio.to_thread(get_report_payload, incident_id, config) is not None:
            seen.add(incident_id)
            continue
        try:
            await submit(incident)
        except Exception as exc:
            if "already" not in str(exc).lower():
                logger.warning("Could not start incident for alert %s", incident_id, exc_info=True)
                continue
        seen.add(incident_id)
        started.append(incident_id)
        ALERT_INCIDENTS.labels(alertname=incident["event"]["metadata"]["alert"]["labels"].get("alertname", "unknown")).inc()
    return started


async def run_alert_watcher(submit: Callable[[dict[str, Any]], Awaitable[Any]]) -> None:
    interval = int(os.getenv("PROMETHEUS_ALERT_POLL_SECONDS", "30"))
    if interval <= 0:
        return
    seen: set[str] = set()
    while True:
        await poll_once(AgentConfig(), submit, seen)
        if len(seen) > 10_000:
            seen.clear()
        await asyncio.sleep(interval)
