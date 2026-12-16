import asyncio

from incident_agents.rac import RACAgent

from incident_agents.models import (
    IncidentEvent,
    ComponentFinding,
    EvidenceFinding,
    RawEvidence,
)


incident = IncidentEvent(
    incident_id="INC-RAC-001",
    incident_timestamp="2026-08-17T10:00:00Z",
    source="test",
    event_type="application_error",
    component="order-service",
    severity="HIGH",
    message="Payment processing failed",
)


component = ComponentFinding(
    component="order-service",
    incident_type="Application Runtime Exception",
    category="application",
    severity="HIGH",
    confidence="HIGH",
    evidence_ids=[0],
    explanation=(
        "Evidence matched Application Runtime Exception "
        "and points to component order-service."
    ),
)


primary = RawEvidence(
    source="loki",
    timestamp="2026-08-17T10:00:05Z",
    message=(
        "2026-08-17T10:00:05Z ERROR order-service "
        "Traceback: payment processing exception"
    ),
    component="order-service",
    kind="log",
    labels={
        "service": "order-service"
    },
)


supporting = RawEvidence(
    source="loki",
    timestamp="2026-08-17T10:00:08Z",
    message=(
        "2026-08-17T10:00:08Z ERROR order-service "
        "HTTP 500 payment failed"
    ),
    component="order-service",
    kind="log",
    labels={
        "service": "order-service"
    },
)


evidence = EvidenceFinding(
    primary=[primary],
    supporting=[supporting],
    stale=[],
    correlation_seconds={
        0: 5.0,
        1: 8.0,
    },
    validation="VALIDATED",
    explanation=(
        "Validated 1 primary and 1 supporting evidence "
        "items within ±120s of the incident timestamp."
    ),
)


async def main():

    print()
    print("=" * 60)
    print("RAC AGENT TEST")
    print("=" * 60)

    agent = RACAgent()

    result = await agent.run(
        event=incident,
        component=component,
        evidence=evidence,
    )

    print()
    print("RESULT:")
    print(result)

    print()
    print("INCIDENT TYPE:")
    print(result.incident_type)

    print()
    print("COMPONENT:")
    print(result.component)

    print()
    print("SEVERITY:")
    print(result.severity)

    print()
    print("CONFIDENCE:")
    print(result.confidence)

    print()
    print("ROOT CAUSE:")
    print(result.root_cause)

    print()
    print("SUMMARY:")
    print(result.summary)

    print()
    print("TECHNICAL EXPLANATION:")
    print(result.technical_explanation)

    print()
    print("BUSINESS IMPACT:")
    print(result.business_impact)

    print()
    print("RECOVERY ACTIONS:")
    for action in result.recovery_actions:
        print(f"  - {action}")

    print()
    print("VERIFICATION ACTIONS:")
    for action in result.verification_actions:
        print(f"  - {action}")

    print()
    print("PREVENTIVE ACTIONS:")
    for action in result.preventive_actions:
        print(f"  - {action}")

    print()
    print("MISSING EVIDENCE:")
    for item in result.missing_evidence:
        print(f"  - {item}")

    # ---------------------------------------------------------
    # ASSERTIONS
    # ---------------------------------------------------------

    assert result.component == "order-service"

    assert result.incident_type == (
        "Application Runtime Exception"
    )

    assert result.severity == "HIGH"

    assert result.confidence in (
        "HIGH",
        "MEDIUM",
        "LOW",
    )

    assert result.root_cause

    assert result.summary

    assert result.technical_explanation

    print()
    print("=" * 60)
    print("TEST PASSED")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())