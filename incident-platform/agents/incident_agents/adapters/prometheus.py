
from __future__ import annotations

import os

import requests

from incident_agents.models import RawEvidence


class PrometheusAdapter:

    def __init__(
        self,
        url: str | None = None,
        timeout: float = 10,
    ):
        self.url = (
            url
            or os.getenv(
                "PROMETHEUS_URL",
                "http://prometheus:9090",
            )
        ).rstrip("/")

        self.timeout = timeout

    # ========================================================
    # QUERY
    # ========================================================

    def query(
        self,
        promql: str,
    ) -> list[RawEvidence]:

        response = requests.get(
            f"{self.url}/api/v1/query",
            params={
                "query": promql
            },
            timeout=self.timeout,
        )

        response.raise_for_status()

        payload = response.json()

        result: list[RawEvidence] = []

        for row in (
            payload
            .get("data", {})
            .get("result", [])
        ):

            labels = dict(
                row.get(
                    "metric",
                    {},
                )
            )

            value = row.get(
                "value",
                [None, None],
            )

            metric_value = (
                value[1]
                if len(value) > 1
                else None
            )

            result.append(
                RawEvidence(
                    source="prometheus",
                    timestamp=None,
                    message=(
                        f"{promql} = "
                        f"{metric_value}"
                    ),
                    component=(
                        labels.get("service")
                        or labels.get("job")
                        or labels.get("instance")
                    ),
                    kind="metric",
                    labels=labels,
                    metadata={
                        "query": promql,
                        "metric": labels,
                    },
                    value=metric_value,
                )
            )

        return result