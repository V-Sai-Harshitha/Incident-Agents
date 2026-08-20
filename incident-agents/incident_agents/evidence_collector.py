from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .adapters.loki import LokiAdapter
from .adapters.prometheus import PrometheusAdapter
from .config import AgentConfig
from .models import RawEvidence


class EvidenceCollector:

    def __init__(
        self,
        config: AgentConfig | None = None,
    ):
        self.config = config or AgentConfig()

        self.loki = LokiAdapter(
            url=self.config.loki_url
        )

        self.prometheus = PrometheusAdapter(
            url=self.config.prometheus_url
        )

    # ========================================================
    # COLLECT ALL EVIDENCE
    # ========================================================

    def collect(
        self,
        incident_timestamp: datetime,
        logql: str = '{job=~".+"}',
        promql_queries: list[str] | None = None,
    ) -> list[RawEvidence]:

        if incident_timestamp.tzinfo is None:
            incident_timestamp = (
                incident_timestamp.replace(
                    tzinfo=timezone.utc
                )
            )

        incident_timestamp = (
            incident_timestamp.astimezone(
                timezone.utc
            )
        )

        start = (
            incident_timestamp
            - timedelta(
                seconds=self.config.lookback_seconds
            )
        )

        end = (
            incident_timestamp
            + timedelta(
                seconds=self.config.lookahead_seconds
            )
        )

        evidence: list[RawEvidence] = []

        # ====================================================
        # LOKI
        # ====================================================

        try:

            loki_evidence = self.loki.query(
                logql=logql,
                start=start,
                end=end,
                limit=self.config.loki_limit,
            )

            for item in loki_evidence:

                self._enrich_error_metadata(
                    item
                )

            evidence.extend(
                loki_evidence
            )

        except Exception as exc:

            evidence.append(
                RawEvidence(
                    source="loki",
                    timestamp=incident_timestamp.isoformat(),
                    message=str(exc),
                    component="loki",
                    kind="collector_error",
                    metadata={
                        "collector": "loki",
                        "collector_error": str(exc),
                    },
                )
            )

        # ====================================================
        # PROMETHEUS
        # ====================================================

        for promql in (
            promql_queries or []
        ):

            try:

                prometheus_evidence = (
                    self.prometheus.query(
                        promql
                    )
                )

                evidence.extend(
                    prometheus_evidence
                )

            except Exception as exc:

                evidence.append(
                    RawEvidence(
                        source="prometheus",
                        timestamp=(
                            incident_timestamp
                            .isoformat()
                        ),
                        message=str(exc),
                        component="prometheus",
                        kind="collector_error",
                        metadata={
                            "collector": "prometheus",
                            "collector_error": str(exc),
                            "query": promql,
                        },
                    )
                )

        evidence.sort(
            key=self._timestamp_sort_key
        )


        return evidence[
            : self.config.max_evidence
        ]

    # ========================================================
    # ERROR EXTRACTION
    # ========================================================

    def _enrich_error_metadata(
        self,
        evidence: RawEvidence,
    ) -> None:


        message = evidence.message

        if not message:
            return


        log_data = self._parse_json_message(
            message
        )

        traceback_text = ""

        if isinstance(
            log_data,
            dict,
        ):

            exc_info = log_data.get(
                "exc_info"
            )

            if exc_info:
                traceback_text = str(
                    exc_info
                )

            elif log_data.get(
                "exception"
            ):

                traceback_text = str(
                    log_data.get(
                        "exception"
                    )
                )

            elif log_data.get(
                "traceback"
            ):

                traceback_text = str(
                    log_data.get(
                        "traceback"
                    )
                )


        if not traceback_text:

            traceback_text = message

        error = self._parse_exception(
            traceback_text
        )

        if not error:
            return

        metadata = dict(
            evidence.metadata or {}
        )

        metadata["error"] = error

        if isinstance(
            log_data,
            dict,
        ):

            metadata.setdefault(
                "log_record",
                log_data,
            )

        evidence.metadata = metadata


        if evidence.kind in {
            "",
            "unknown",
            "log",
        }:

            evidence.kind = "traceback"

    # ========================================================
    # JSON PARSER
    # ========================================================

    @staticmethod
    def _parse_json_message(
        message: str,
    ) -> dict[str, Any] | None:

        text = message.strip()

        if not (
            text.startswith("{")
            and text.endswith("}")
        ):
            return None

        try:

            value = json.loads(
                text
            )

            if isinstance(
                value,
                dict,
            ):

                return value

        except (
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):

            pass

        return None

    # ========================================================
    # EXCEPTION PARSER
    # ========================================================

    @staticmethod
    def _parse_exception(
        traceback_text: str,
    ) -> dict[str, Any] | None:

        if not traceback_text:
            return None
        text = (
            traceback_text
            .replace(
                "\\n",
                "\n",
            )
            .replace(
                "\\r",
                "",
            )
        )

        # ====================================================
        # FILE / LINE / FUNCTION
        # ====================================================

        error_file = None
        error_line = None
        error_function = None
        error_code = None

        frame_pattern = re.compile(
            r'File\s+["\'](?P<file>[^"\']+)["\']'
            r',\s*line\s+(?P<line>\d+)'
            r'(?:,\s*in\s+(?P<function>[^\n]+))?',
            re.IGNORECASE,
        )

        frames = list(
            frame_pattern.finditer(
                text
            )
        )

        if frames:

            frame = frames[-1]

            error_file = frame.group(
                "file"
            )

            line_text = frame.group(
                "line"
            )

            error_line = (
                int(line_text)
                if line_text
                else None
            )

            function = frame.group(
                "function"
            )

            if function:

                error_function = (
                    function.strip()
                )

        if frames:

            last_frame_end = (
                frames[-1].end()
            )

            remaining = text[
                last_frame_end:
            ]

            lines = [
                line.strip()
                for line in remaining.splitlines()
            ]


            for line in lines:

                if not line:
                    continue

                if (
                    re.match(
                        r"^[A-Za-z_][\w.]*Error:",
                        line,
                    )
                    or
                    re.match(
                        r"^[A-Za-z_][\w.]*Exception:",
                        line,
                    )
                ):
                    continue

                if line.startswith(
                    "Traceback"
                ):
                    continue

                error_code = line

                break



        exception_pattern = re.compile(
            r"(?m)^\s*"
            r"(?P<type>"
            r"[A-Za-z_][\w.]*(?:Error|Exception)"
            r")"
            r"\s*:\s*"
            r"(?P<message>.+?)"
            r"\s*$"
        )

        matches = list(
            exception_pattern.finditer(
                text
            )
        )

        if not matches:

            return None

        exception_match = matches[-1]

        error_type = (
            exception_match.group(
                "type"
            ).strip()
        )

        error_message = (
            exception_match.group(
                "message"
            ).strip()
        )

        # ====================================================
        # RETURN NORMALIZED ERROR
        # ====================================================

        return {
            "type": error_type,

            "message": error_message,

            "file": error_file,

            "line": error_line,

            "function": error_function,

            "code": error_code,

            "layer": "application",

            "endpoint": None,
        }

    # ========================================================
    # TIMESTAMP
    # ========================================================

    @staticmethod
    def _timestamp_sort_key(
        evidence: RawEvidence,
    ) -> datetime:

        if not evidence.timestamp:

            return datetime.min.replace(
                tzinfo=timezone.utc
            )

        try:

            value = (
                evidence.timestamp
                .replace(
                    "Z",
                    "+00:00",
                )
            )

            timestamp = datetime.fromisoformat(
                value
            )

            if timestamp.tzinfo is None:

                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            return timestamp.astimezone(
                timezone.utc
            )

        except (
            TypeError,
            ValueError,
        ):

            return datetime.min.replace(
                tzinfo=timezone.utc
            )