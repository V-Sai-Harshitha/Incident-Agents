from datetime import datetime, timezone

import asyncio

from incident_agents.models import (
    IncidentEvent,
    EvidenceBundle,
)

from incident_agents.pipeline import IncidentPipeline


async def main():

    event = IncidentEvent(
        incident_id="e2e-github-002",
        incident_timestamp="2026-08-10T08:45:00Z",

        source="test",

        event_type="application_error",

        component="order-service",

        severity="HIGH",

        message=(
            "Order service experienced "
            "elevated errors after a recent deployment."
        ),
    )

    evidence = EvidenceBundle(
        items=[],
        source_health={},
    )

    print()
    print("=" * 70)
    print("STARTING INCIDENT PIPELINE")
    print("=" * 70)

    pipeline = IncidentPipeline()

    print()
    print("GitHub adapter:", pipeline.github_adapter)

    report = await pipeline.run(
        event,
        evidence,
        save=True,
    )

    print()
    print("=" * 70)
    print("FINAL REPORT")
    print("=" * 70)

    print("Incident ID:", report.incident_id)
    print("Status:", report.status)
    print("Type:", report.incident_type)
    print("Component:", report.component)
    print("Severity:", report.severity)
    print("Confidence:", report.confidence)

    print()
    print("Root Cause:")
    print(report.root_cause)

    print()
    print("Summary:")
    print(report.summary)

    print()
    print("Supporting Findings:")

    for finding in report.supporting_findings:
        print("-", finding)

    print()
    print("=" * 70)
    print("SOURCE HEALTH")
    print("=" * 70)

    print(evidence.source_health)


if __name__ == "__main__":
    asyncio.run(main())