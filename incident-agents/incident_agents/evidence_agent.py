from __future__ import annotations

from datetime import datetime, timezone

from .models import (
    EvidenceFinding,
    IncidentEvent,
    RawEvidence,
)


class EvidenceAgent:

    def __init__(
        self,
        max_primary: int = 20,
        max_supporting: int = 50,
    ):
        self.max_primary = max_primary
        self.max_supporting = max_supporting

    def run(
        self,
        event: IncidentEvent,
        evidence: list[RawEvidence],
    ) -> EvidenceFinding:

        if not evidence:
            return EvidenceFinding(
                primary=[],
                supporting=[],
                missing=[
                    "No observability evidence was collected."
                ],
                explanation=(
                    "No evidence was available from "
                    "the configured observability sources."
                ),
            )

        event_time = self._parse_timestamp(
            event.incident_timestamp
        )

        # ----------------------------------------------------
        # Score all evidence
        # ----------------------------------------------------

        scored: list[
            tuple[float, RawEvidence]
        ] = []

        for item in evidence:

            score = self._score(
                event=event,
                event_time=event_time,
                evidence=item,
            )

            scored.append(
                (score, item)
            )

        scored.sort(
            key=lambda value: value[0],
            reverse=True,
        )

        # ====================================================
        # PRIMARYY EVIDENCE
        # ====================================================

        primary: list[RawEvidence] = []

        for score, item in scored:

            if score <= 0:
                continue

            primary.append(item)

            if len(primary) >= self.max_primary:
                break

        # ====================================================
        # SUPPORTING
        # ====================================================

        primary_ids = {
            id(item)
            for item in primary
        }

        supporting: list[RawEvidence] = []

        for score, item in scored:

            if id(item) in primary_ids:
                continue

            if score <= 0:
                continue

            supporting.append(item)

            if len(supporting) >= self.max_supporting:
                break

        # ====================================================
        # MISSING EVIDENCE
        # ====================================================

        missing: list[str] = []

        if not primary:
            missing.append(
                "No evidence was sufficiently correlated "
                "with the incident."
            )

        # ====================================================
        # EXPLANATION
        # ====================================================

        explanation = (
            f"Collected {len(evidence)} evidence item(s). "
            f"Selected {len(primary)} primary evidence item(s) "
            f"and {len(supporting)} supporting evidence item(s)."
        )

        return EvidenceFinding(
            primary=primary,
            supporting=supporting,
            missing=missing,
            explanation=explanation,
        )

    # ========================================================
    # RELEVANCE SCORE
    # ========================================================

    def _score(
        self,
        *,
        event: IncidentEvent,
        event_time: datetime | None,
        evidence: RawEvidence,
    ) -> float:

        score = 0.0

        event_component = (
            event.component or ""
        ).strip().lower()

        evidence_component = (
            evidence.component or ""
        ).strip().lower()

        labels = evidence.labels or {}

        label_component = (
            labels.get("application")
            or labels.get("service")
            or labels.get("component")
            or ""
        ).strip().lower()

        if (
            event_component
            and evidence_component
            and event_component == evidence_component
        ):
            score += 50

        elif (
            event_component
            and label_component
            and event_component == label_component
        ):
            score += 50

        # ====================================================
        # EVIDENCE TIMESTAMP
        # ====================================================

        evidence_time = self._parse_timestamp(
            evidence.timestamp
        )

        difference = None

        if (
            event_time is not None
            and evidence_time is not None
        ):

            difference = abs(
                (
                    event_time
                    - evidence_time
                ).total_seconds()
            )

            if difference <= 30:
                score += 40

            elif difference <= 120:
                score += 35

            elif difference <= 300:
                score += 30

            elif difference <= 600:
                score += 20

            elif difference <= 1800:
                score += 10
        # ====================================================
        # SOURCE
        # ====================================================

        if evidence.source:
            score += 5

        # ====================================================
        # MESSAGE
        # ====================================================

        if evidence.message:
            score += 5

        # ====================================================
        # ERROR/TRACE EVIDENCE
        # ====================================================

        metadata = evidence.metadata or {}

        error = metadata.get("error")

        if error:
            score += 50

        if evidence.kind in {
            "traceback",
            "error",
            "exception",
        }:
            score += 40

        # ====================================================
        # ERROR LOG LEVEL
        # ====================================================

        level = (
            metadata.get("levelname")
            or metadata.get("level")
            or ""
        ).strip().upper()

        if level in {
            "ERROR",
            "CRITICAL",
            "FATAL",
        }:
            score += 30


        message = (
            evidence.message or ""
        ).lower()

        error_keywords = (
            "error",
            "exception",
            "traceback",
            "failed",
            "failure",
            "programmingerror",
            "operationalerror",
            "sqlalchemy",
            "pymysql",
        )

        if any(
            keyword in message
            for keyword in error_keywords
        ):
            score += 15

    
        if (
            error
            and difference is not None
            and difference <= 1800
        ):
            score += 20

        return score

    # ========================================================
    # TIMESTAMP PARSER
    # ========================================================

    @staticmethod
    def _parse_timestamp(
        value: str | None,
    ) -> datetime | None:

        if not value:
            return None

        try:

            value = value.strip()

            if value.endswith("Z"):
                value = (
                    value[:-1]
                    + "+00:00"
                )

            result = datetime.fromisoformat(
                value
            )

            if result.tzinfo is None:
                result = result.replace(
                    tzinfo=timezone.utc
                )

            return result.astimezone(
                timezone.utc
            )

        except (
            TypeError,
            ValueError,
        ):
            return None