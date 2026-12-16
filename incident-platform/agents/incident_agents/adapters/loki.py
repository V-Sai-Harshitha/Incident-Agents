
from __future__ import annotations

from datetime import datetime, timezone
import json
import os

import requests

from incident_agents.models import RawEvidence


class LokiAdapter:

    def __init__(
        self,
        url: str | None = None,
        timeout: float = 20,
    ):
        self.url = (
            url
            or os.getenv(
                "LOKI_URL",
                "http://localhost:3100",
            )
        ).rstrip("/")

        self.timeout = timeout

    # ========================================================
    # QUERY
    # ========================================================

    def query(
        self,
        logql: str,
        start: datetime,
        end: datetime,
        limit: int = 200,
    ) -> list[RawEvidence]:

        if start.tzinfo is None:
            start = start.replace(
                tzinfo=timezone.utc
            )

        if end.tzinfo is None:
            end = end.replace(
                tzinfo=timezone.utc
            )

        start = start.astimezone(
            timezone.utc
        )

        end = end.astimezone(
            timezone.utc
        )

        response = requests.get(
            f"{self.url}/loki/api/v1/query_range",
            params={
                "query": logql,
                "start": int(
                    start.timestamp()
                    * 1_000_000_000
                ),
                "end": int(
                    end.timestamp()
                    * 1_000_000_000
                ),
                "limit": limit,
                "direction": "backward",
            },
            timeout=self.timeout,
        )

        response.raise_for_status()

        payload = response.json()

        result: list[RawEvidence] = []

        for stream in (
            payload
            .get("data", {})
            .get("result", [])
        ):

            labels = dict(
                stream.get(
                    "stream",
                    {},
                )
            )

            for value in stream.get(
                "values",
                [],
            ):

                if (
                    not value
                    or len(value) < 2
                ):
                    continue

                timestamp_ns = int(
                    value[0]
                )

                message = str(
                    value[1]
                )

                timestamp = (
                    datetime.fromtimestamp(
                        timestamp_ns
                        / 1_000_000_000,
                        tz=timezone.utc,
                    )
                    .isoformat()
                    .replace(
                        "+00:00",
                        "Z",
                    )
                )

                component = (
                    labels.get("service")
                    or labels.get("application")
                    or labels.get("app")
                    or labels.get("component")
                    or labels.get("container")
                )

                metadata = (
                    self._extract_structured_metadata(
                        message
                    )
                )

                result.append(
                    RawEvidence(
                        source="loki",
                        timestamp=timestamp,
                        message=message,
                        component=component,
                        kind=(
                            metadata.get(
                                "kind",
                                "log",
                            )
                        ),
                        labels=labels,
                        metadata=metadata,
                    )
                )

        return result

    # ========================================================
    # STRUCTURED LOG SUPPORT
    # ========================================================

    @staticmethod
    def _extract_structured_metadata(
        message: str,
    ) -> dict:

        if not message:
            return {}

        text = message.strip()

        if not (
            text.startswith("{")
            and text.endswith("}")
        ):
            return {}

        try:

            payload = json.loads(
                text
            )

        except (
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):

            return {}

        if not isinstance(
            payload,
            dict,
        ):
            return {}

        return payload