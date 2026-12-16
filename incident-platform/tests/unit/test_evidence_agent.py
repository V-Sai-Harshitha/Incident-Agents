from incident_agents.evidence import EvidenceAgent

from incident_agents.models import (
    IncidentEvent,
    ComponentFinding,
    EvidenceBundle,
    RawEvidence,
)


incident = IncidentEvent(
    incident_id="INC-EVIDENCE-001",

    incident_timestamp=(
        "2026-08-17T10:00:00Z"
    ),

    source="test",

    event_type="application_error",

    component="order-service",

    severity="HIGH",

    message="Payment processing failed",
)


component_finding = ComponentFinding(
    component="order-service",

    incident_type=(
        "Application Runtime Exception"
    ),

    category="application",

    severity="HIGH",

    confidence="HIGH",

    evidence_ids=[0],

    explanation=(
        "Evidence matched Application Runtime "
        "Exception and points to component "
        "order-service."
    ),
)


evidence = [

    # ---------------------------------------------------------
    # PRIMARY
    # ---------------------------------------------------------

    RawEvidence(
        source="loki",

        timestamp=(
            "2026-08-17T10:00:05Z"
        ),

        message=(
            "2026-08-17T10:00:05Z "
            "ERROR order-service "
            "Traceback: payment processing exception"
        ),

        component="order-service",

        kind="log",

        labels={
            "service": "order-service"
        },
    ),

    # ---------------------------------------------------------
    # SUPPORTING
    # ---------------------------------------------------------

    RawEvidence(
        source="loki",

        timestamp=(
            "2026-08-17T10:00:08Z"
        ),

        message=(
            "2026-08-17T10:00:08Z "
            "ERROR order-service "
            "HTTP 500 payment failed"
        ),

        component="order-service",

        kind="log",

        labels={
            "service": "order-service"
        },
    ),

    # ---------------------------------------------------------
    # CROSS-COMPONENT RELATED EVIDENCE
    # ---------------------------------------------------------

    RawEvidence(
        source="loki",

        timestamp=(
            "2026-08-17T09:59:58Z"
        ),

        message=(
            "2026-08-17T09:59:58Z "
            "ERROR mysql connection refused"
        ),

        component="mysql",

        kind="health",

        labels={
            "service": "mysql"
        },
    ),

    # ---------------------------------------------------------
    # STALE
    # 5 minutes before incident
    # ---------------------------------------------------------

    RawEvidence(
        source="loki",

        timestamp=(
            "2026-08-17T09:55:00Z"
        ),

        message=(
            "2026-08-17T09:55:00Z "
            "ERROR order-service "
            "old payment failure"
        ),

        component="order-service",

        kind="log",

        labels={
            "service": "order-service"
        },
    ),
]


bundle = EvidenceBundle(
    items=evidence,

    window_start=(
        "2026-08-17T09:50:00Z"
    ),

    window_end=(
        "2026-08-17T10:00:30Z"
    ),
)


agent = EvidenceAgent()


result = agent.run(
    event=incident,

    bundle=bundle,

    component=component_finding,
)


print()
print("=" * 60)
print("EVIDENCE AGENT TEST")
print("=" * 60)

print()
print("VALIDATION:")
print(result.validation)

print()
print("EXPLANATION:")
print(result.explanation)

print()
print("PRIMARY EVIDENCE:")

for item in result.primary:

    print(
        f"  {item.timestamp} | "
        f"{item.component} | "
        f"{item.message}"
    )


print()
print("SUPPORTING EVIDENCE:")

for item in result.supporting:

    print(
        f"  {item.timestamp} | "
        f"{item.component} | "
        f"{item.message}"
    )


print()
print("STALE EVIDENCE:")

for item in result.stale:

    print(
        f"  {item.timestamp} | "
        f"{item.component} | "
        f"{item.message}"
    )


print()
print("UNRELATED EVIDENCE:")

for item in result.unrelated:

    print(
        f"  {item.timestamp} | "
        f"{item.component} | "
        f"{item.message}"
    )


print()
print("CORRELATION SECONDS:")

print(
    result.correlation_seconds
)


print()
print("=" * 60)


# =============================================================
# ASSERTIONS
# =============================================================

assert result.validation == "VALIDATED"


# -------------------------------------------------------------
# PRIMARY
# -------------------------------------------------------------

assert len(result.primary) == 1

assert (
    result.primary[0].component
    == "order-service"
)


# -------------------------------------------------------------
# SUPPORTING
# -------------------------------------------------------------

assert len(result.supporting) == 1

supporting_components = {
    item.component
    for item in result.supporting
}

assert (
    "order-service"
    in supporting_components
)

assert (
    "mysql"
    not in supporting_components
)


# -------------------------------------------------------------
# STALE
# -------------------------------------------------------------

assert len(result.stale) == 1

assert (
    result.stale[0].component
    == "order-service"
)


# -------------------------------------------------------------
# UNRELATED
# -------------------------------------------------------------

assert len(result.unrelated) == 1


# -------------------------------------------------------------
# CORRELATION
# -------------------------------------------------------------

assert (
    result.correlation_seconds[0]
    == 5.0
)

assert (
    result.correlation_seconds[1]
    == 8.0
)

assert (
    result.correlation_seconds[2]
    == 2.0
)


print()
print("TEST PASSED")