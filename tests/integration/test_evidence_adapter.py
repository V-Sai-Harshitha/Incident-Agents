from app.services.evidence_agent_adapter import (
    run_evidence_agent,
)

from app.services.component_agent_adapter import (
    ComponentDetectionCompatibility,
)


incident_event = {
    "incident_id": "INC-EVIDENCE-ADAPTER-001",

    "incident_timestamp": (
        "2026-08-17T10:00:00Z"
    ),

    "source": "test",

    "event_type": "application_error",

    "component": "order-service",

    "severity": "HIGH",

    "message": "Payment processing failed",

    "metadata": {},
}


logs = {

    "incident_timestamp": (
        "2026-08-17T10:00:00Z"
    ),

    "reported_window_start": (
        "2026-08-17T09:50:00Z"
    ),

    "reported_window_end": (
        "2026-08-17T10:00:30Z"
    ),

    "application_structured_logs": [

        {
            "timestamp": (
                "2026-08-17T10:00:05Z"
            ),

            "line": (
                "2026-08-17T10:00:05Z "
                "ERROR order-service "
                "Traceback: payment processing exception"
            ),

            "labels": {
                "service": "order-service"
            },
        },

        {
            "timestamp": (
                "2026-08-17T10:00:08Z"
            ),

            "line": (
                "2026-08-17T10:00:08Z "
                "ERROR order-service "
                "HTTP 500 payment failed"
            ),

            "labels": {
                "service": "order-service"
            },
        },

        {
            "timestamp": (
                "2026-08-17T09:55:00Z"
            ),

            "line": (
                "2026-08-17T09:55:00Z "
                "ERROR order-service "
                "old payment failure"
            ),

            "labels": {
                "service": "order-service"
            },
        },
    ],

    "mysql_error_logs": [
        "2026-08-17T09:59:58Z "
        "ERROR mysql connection refused"
    ],

    "mysql_slow_logs": [],

    "mysql_general_logs": [],

    "observability": {

        "loki": {
            "status": "SUCCESS",
            "errors": {},
        }
    },
}


metrics = {

    "observability": {

        "prometheus": {
            "status": "SUCCESS",
            "errors": {},
        }
    }
}


component_detection = (
    ComponentDetectionCompatibility(
        component="order-service",

        incident=(
            "Application Runtime Exception"
        ),

        severity="HIGH",

        confidence="HIGH",

        evidence=[
            "2026-08-17T10:00:05Z "
            "ERROR order-service "
            "Traceback: payment processing exception"
        ],
    )
)


result = run_evidence_agent(

    incident_event=incident_event,

    logs=logs,

    component_detection=(
        component_detection
    ),

    metrics=metrics,
)


print()
print("=" * 60)
print("EVIDENCE AGENT ADAPTER TEST")
print("=" * 60)

print(
    "Result type:",
    type(result),
)

print(
    "Validation:",
    result.validation,
)

print(
    "Primary:",
    len(result.primary),
)

print(
    "Supporting:",
    len(result.supporting),
)

print(
    "Stale:",
    len(result.stale),
)

print(
    "Unrelated:",
    len(result.unrelated),
)


assert result.validation == "VALIDATED"

assert len(result.primary) == 1

assert len(result.supporting) == 1

assert len(result.stale) == 1

assert result.primary[0].component == (
    "order-service"
)

assert result.stale[0].component == (
    "order-service"
)

print()
print("TEST PASSED")