import asyncio

from incident_agents.models import (
    IncidentEvent,
    RawEvidence,
    EvidenceBundle,
)
from incident_agents.pipeline import IncidentPipeline


async def main():

    event = IncidentEvent(
        incident_id="test-pipeline-001",
        incident_timestamp="2026-08-17T10:00:05Z",
        source="test",
        event_type="application_error",
        component="order-service",
        severity="HIGH",
        message="Payment processing failed",
        metadata={},
    )

    evidence = EvidenceBundle(
        items=[
            RawEvidence(
                source="loki",
                timestamp="2026-08-17T10:00:05Z",
                message=(
                    "ERROR order-service "
                    "Traceback: payment processing exception"
                ),
                component="order-service",
                kind="log",
                labels={
                    "service": "order-service",
                },
            ),
            RawEvidence(
                source="loki",
                timestamp="2026-08-17T10:00:08Z",
                message=(
                    "ERROR order-service "
                    "HTTP 500 payment failed"
                ),
                component="order-service",
                kind="log",
                labels={
                    "service": "order-service",
                },
            ),
        ],
        source_health={
            "loki": "SUCCESS",
            "prometheus": "SUCCESS",
        },
        window_start="2026-08-17T09:50:05Z",
        window_end="2026-08-17T10:00:35Z",
    )

    pipeline = IncidentPipeline()

    report = await pipeline.run(
        event=event,
        evidence=evidence,
        save=False,
    )

    print("\n" + "=" * 70)
    print("PIPELINE RESULT")
    print("=" * 70)

    print("Status:", report.status)
    print("Incident:", report.incident_type)
    print("Component:", report.component)
    print("Severity:", report.severity)
    print("Confidence:", report.confidence)
    print("Root Cause:", report.root_cause)
    print("Summary:", report.summary)


if __name__ == "__main__":
    asyncio.run(main())