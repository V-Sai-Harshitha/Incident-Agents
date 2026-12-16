"""Prometheus metrics for the MCP server and Temporal worker.

Metrics are no-ops when ``prometheus_client`` is not installed.
"""

from __future__ import annotations

import os
from typing import Any

try:
    from prometheus_client import Counter, Histogram, start_http_server
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
except ImportError:  # pragma: no cover - optional dependency
    Counter = Histogram = None  # type: ignore[assignment]
    start_http_server = generate_latest = None  # type: ignore[assignment]
    CONTENT_TYPE_LATEST = "text/plain"


class _Noop:
    def labels(self, *args: Any, **kwargs: Any) -> "_Noop":
        return self

    def inc(self, amount: float = 1) -> None:
        return None

    def observe(self, amount: float) -> None:
        return None


def _counter(name: str, documentation: str, labels: tuple[str, ...]) -> Any:
    return Counter(name, documentation, labels) if Counter else _Noop()


def _histogram(name: str, documentation: str, labels: tuple[str, ...], buckets: tuple[float, ...]) -> Any:
    return Histogram(name, documentation, labels, buckets=buckets) if Histogram else _Noop()


PIPELINE_DURATION = _histogram(
    "incident_pipeline_duration_seconds",
    "Time to run the four-agent analysis pipeline",
    ("outcome",),
    (1, 2, 5, 10, 20, 30, 60, 120, 300, 600),
)
REPORTS = _counter(
    "incident_reports_total",
    "Incident reports produced, by status",
    ("status",),
)
RAC_ANALYSIS = _counter(
    "incident_rac_analysis_total",
    "Root-cause analyses by method: llm, fallback (LLM failed), or deterministic (LLM disabled)",
    ("method",),
)
COLLECTOR_ERRORS = _counter(
    "incident_evidence_collector_errors_total",
    "Evidence collector failures, by collector",
    ("collector",),
)
MCP_REQUESTS = _counter(
    "incident_mcp_requests_total",
    "MCP HTTP requests by application and outcome",
    ("application", "outcome"),
)
DEDUPLICATED = _counter(
    "incident_deduplicated_total",
    "Incidents merged into a recent incident with the same fingerprint",
    ("application",),
)
WEBHOOKS = _counter(
    "incident_webhook_deliveries_total",
    "Webhook deliveries by outcome",
    ("outcome",),
)
GITHUB_EVENTS = _counter(
    "incident_github_webhook_events_total",
    "GitHub webhook deliveries by event and outcome (incident, ignored, rejected)",
    ("event", "outcome"),
)
LOGS_INGESTED = _counter(
    "incident_logs_ingested_total",
    "Application log entries accepted through /v1/logs",
    ("application",),
)
ALERT_INCIDENTS = _counter(
    "incident_prometheus_alert_incidents_total",
    "Incidents started from firing Prometheus alerts",
    ("alertname",),
)
RECOVERY_ACTIONS = _counter(
    "incident_recovery_actions_total",
    "Approved recovery actions run by an execution adapter",
    ("action_type", "status"),
)


def record_collector_errors(items: list[Any]) -> None:
    for item in items:
        if getattr(item, "kind", None) == "collector_error":
            collector = str((getattr(item, "metadata", None) or {}).get("collector") or item.source)
            COLLECTOR_ERRORS.labels(collector=collector).inc()


def start_worker_metrics_server() -> int | None:
    """Expose worker metrics on WORKER_METRICS_PORT (default 9464; 0 disables)."""
    port = int(os.getenv("WORKER_METRICS_PORT", "9464"))
    if not port or start_http_server is None:
        return None
    start_http_server(port)
    return port


def latest() -> tuple[bytes, str]:
    if generate_latest is None:
        return b"", CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST
