from datetime import datetime, timezone

import asyncio

from incident_agents.config import AgentConfig
from incident_agents.models import (
    IncidentEvent,
    EvidenceBundle,
)
from incident_agents.pipeline import IncidentPipeline


async def main():

    print("=" * 70)
    print("GITHUB END-TO-END PIPELINE TEST")
    print("=" * 70)

    config = AgentConfig()

    print("\nGitHub enabled:", config.github_enabled)
    print("Repository:", config.github_repository)
    print("Lookback:", config.github_lookback_minutes)

    event = IncidentEvent(
        incident_id="github-e2e-test-001",
        timestamp=datetime.now(timezone.utc),
        source="manual-test",
        event_type="application_error",
        component="order-service",
        severity="HIGH",
        message="Testing incident analysis with GitHub evidence",
    )

    evidence = EvidenceBundle(
        items=[],
        source_health={},
    )

    pipeline = IncidentPipeline(config)

    print("\nRunning pipeline...")

    report = await pipeline.run(
        event,
        evidence,
        save=True,
    )

    print("\n" + "=" * 70)
    print("REPORT GENERATED")
    print("=" * 70)

    print("Incident:", report.incident_id)
    print("Status:", report.status)
    print("Type:", report.type)
    print("Component:", report.component)
    print("Severity:", report.severity)
    print("Confidence:", report.confidence)

    print("\nRoot Cause:")
    print(report.root_cause)

    print("\nSummary:")
    print(report.summary)

    print("\nSupporting Findings:")
    for finding in report.supporting_findings:
        print("-", finding)

    print("\nEvidence Source Health:")
    print(evidence.source_health)

    print("\n" + "=" * 70)
    print("TEST COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    asyncio.run(main())