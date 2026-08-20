from __future__ import annotations

from datetime import datetime, timezone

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

        # ====================================================
        # CLASSIFY RAW EVIDENCE BY TIMESTAMP
        # ====================================================

        for idx, item in enumerate(
            bundle.items
        ):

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

        for (
            distance,
            idx,
            item,
        ) in rows:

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

            if item.kind in {
                "metric",
                "health",
                "traceback",
            }:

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