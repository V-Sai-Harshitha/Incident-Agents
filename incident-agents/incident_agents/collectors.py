from __future__ import annotations

from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from typing import Any

from .adapters.loki import LokiAdapter
from .adapters.prometheus import PrometheusAdapter
from .config import AgentConfig
from .models import EvidenceBundle, RawEvidence


@dataclass
class AppObservabilityConfig:
    loki_queries: list[str] = field(default_factory=list)
    prometheus_queries: list[str] = field(default_factory=list)
    source_health: dict[str, str] = field(default_factory=dict)


class EvidenceCollector:
    def __init__(self, config: AgentConfig | None = None, loki: LokiAdapter | None = None, prometheus: PrometheusAdapter | None = None):
        self.config = config or AgentConfig()
        self.loki = loki or LokiAdapter()
        self.prometheus = prometheus or PrometheusAdapter()

    def collect(self, incident_timestamp: str, app: AppObservabilityConfig) -> EvidenceBundle:
        anchor = datetime.fromisoformat(incident_timestamp.replace("Z", "+00:00"))
        if anchor.tzinfo is None:
            anchor = anchor.replace(tzinfo=timezone.utc)
        start = anchor - timedelta(seconds=self.config.lookback_seconds)
        end = anchor + timedelta(seconds=self.config.lookahead_seconds)
        items: list[RawEvidence] = []

        for query in app.loki_queries:
            try:
                items.extend(self.loki.query(query, start, end, self.config.max_evidence))
            except Exception as exc:
                app.source_health[f"loki:{query}"] = f"FAILED: {exc}"

        for query in app.prometheus_queries:
            try:
                items.extend(self.prometheus.query(query))
            except Exception as exc:
                app.source_health[f"prometheus:{query}"] = f"FAILED: {exc}"

        return EvidenceBundle(
            items=items[: self.config.max_evidence],
            source_health=app.source_health,
            window_start=start.isoformat().replace("+00:00", "Z"),
            window_end=end.isoformat().replace("+00:00", "Z"),
        )
