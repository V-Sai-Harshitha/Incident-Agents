from __future__ import annotations

from datetime import datetime, timezone
import math

from .config import AgentConfig
from .models import (
    ComponentFinding,
    EvidenceBundle,
    EvidenceFinding,
    IncidentEvent,
    RawEvidence,
)


# ============================================================
# DATETIME HELPER
# ============================================================

def _dt(
    value: str | None,
) -> datetime | None:

    if not value:
        return None

    try:

        text = (
            value
            .strip()
            .replace(
                "Z",
                "+00:00",
            )
        )

        parsed = datetime.fromisoformat(
            text
        )

        if parsed.tzinfo is None:

            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed.astimezone(
            timezone.utc
        )

    except (
        ValueError,
        TypeError,
    ):

        return None


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def _request_context(
    value: RawEvidence | IncidentEvent,
) -> dict[str, str]:
    metadata = getattr(value, "metadata", None) or {}
    if not isinstance(metadata, dict):
        metadata = {}
    labels = getattr(value, "labels", None) or {}
    if not isinstance(labels, dict):
        labels = {}
    context = metadata.get("request_context") or {}
    if not isinstance(context, dict):
        context = {}
    result: dict[str, str] = {}
    for key in (
        "correlation_id",
        "request_id",
        "trace_id",
        "workflow_id",
        "run_id",
        "event_id",
    ):
        v = (
            context.get(key)
            or metadata.get(key)
            or labels.get(key)
        )
        if v:
            result[key] = str(v)
    return result


def _matching_context(
    a: dict[str, str],
    b: dict[str, str],
) -> bool:
    for key, value in a.items():
        if value and b.get(key) == value:
            return True
    return False


def _is_cross_layer_correlated(
    item: RawEvidence,
    event: IncidentEvent,
    primary_items: list[RawEvidence],
) -> bool:
    if item.source.lower() not in {
        "frontend",
        "frontend-telemetry",
    }:
        return False

    item_context = _request_context(item)
    if item_context:
        event_context = _request_context(event)
        if _matching_context(item_context, event_context):
            return True
        for primary in primary_items:
            primary_context = _request_context(primary)
            if _matching_context(item_context, primary_context):
                return True

    return False


# ============================================================
# EVIDENCE AGENT
# ============================================================

class EvidenceAgent:

    def __init__(
        self,
        config: AgentConfig | None = None,
    ):

        self.config = (
            config
            or AgentConfig()
        )

    # ========================================================
    # RUN
    # ========================================================

    def run(
        self,
        event: IncidentEvent,
        bundle: EvidenceBundle,
        component: ComponentFinding,
    ) -> EvidenceFinding:

        anchor = _dt(
            event.incident_timestamp
        )

        rows: list[
            tuple[
                float,
                int,
                RawEvidence,
            ]
        ] = []

        stale: list[
            RawEvidence
        ] = []

        unrelated: list[
            RawEvidence
        ] = []

        collector_failures: list[
            RawEvidence
        ] = []

        # ====================================================
        # CLASSIFY RAW EVIDENCE BY TIMESTAMP
        # ====================================================

        for idx, item in enumerate(
            bundle.items
        ):

            if item.kind == "collector_error":
                collector_failures.append(item)
                unrelated.append(item)
                continue

            timestamp = _dt(
                item.timestamp
            )

            if (
                timestamp
                and anchor
            ):

                distance = abs(
                    (
                        timestamp
                        - anchor
                    ).total_seconds()
                )

            else:

                distance = float(
                    "inf"
                )

            if (
                timestamp
                and anchor
                and distance
                > self.config.correlation_seconds
            ):

                stale.append(
                    item
                )

                continue

            rows.append(
                (
                    distance,
                    idx,
                    item,
                )
            )

        rows.sort(
            key=lambda row: row[0]
        )

        # ====================================================
        # COMPONENT AGENT PRIMARY EVIDENCE
        # ====================================================

        primary_ids = set(
            component.evidence_ids
        )

        primary: list[
            RawEvidence
        ] = []

        supporting: list[
            RawEvidence
        ] = []

        distances: dict[
            int,
            float,
        ] = {}

        # ====================================================
        # CORRELATE EVIDENCE
        # ====================================================

        primary_items = [
            item
            for _, idx, item in rows
            if idx in primary_ids
        ]

        for (
            distance,
            idx,
            item,
        ) in rows:

            if math.isfinite(distance):
                distances[
                    idx
                ] = distance

            evidence_component = (
                item.component
                or item.labels.get(
                    "service"
                )
                or item.labels.get(
                    "component"
                )
                or item.labels.get(
                    "app"
                )
            )

            same_component = (
                not component.component
                or component.component
                == "Unknown"
                or evidence_component
                == component.component
            )

         
            if idx in primary_ids:

                primary.append(
                    item
                )

                continue

            if same_component:

                supporting.append(
                    item
                )

                continue

            if _is_cross_layer_correlated(
                item=item,
                event=event,
                primary_items=primary_items,
            ):

                supporting.append(
                    item
                )

                continue

            unrelated.append(
                item
            )

        # ====================================================
        # VALIDATION
        # ====================================================

        if primary:

            validation = "VALIDATED"

        elif supporting:

            validation = "CORRELATED"

        else:

            validation = "INSUFFICIENT"

        # ====================================================
        # MISSING EVIDENCE
        # ====================================================

        missing: list[str] = []

        for item in collector_failures:
            collector = str(
                (item.metadata or {}).get("collector")
                or item.source
                or "unknown"
            )
            missing.append(f"{collector} evidence source is unavailable.")

        if not primary:
            missing.append(
                "No primary evidence was identified."
            )

        if not supporting:
            missing.append(
                "No supporting evidence was identified."
            )

        max_evidence = (
            self.config.max_evidence
        )

        primary = primary[
            :max_evidence
        ]

        supporting = supporting[
            :max_evidence
        ]

        stale = stale[
            :max_evidence
        ]

        unrelated = unrelated[
            :max_evidence
        ]

        explanation = (
            f"Validated "
            f"{len(primary)} primary, "
            f"{len(supporting)} supporting, "
            f"{len(stale)} stale, and "
            f"{len(unrelated)} unrelated "
            f"evidence items within "
            f"±{self.config.correlation_seconds}s "
            f"of the incident timestamp."
        )

        # ====================================================
        # RESULT
        # ====================================================

        return EvidenceFinding(

            primary=primary,

            supporting=supporting,

            stale=stale,

            unrelated=unrelated,

            correlation_seconds=distances,

            validation=validation,

            missing=missing,

            explanation=explanation,
        )