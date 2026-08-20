from app.services.component_agent_adapter import (
    run_component_agent,
)


incident_event = {
    "incident_id": "INC-ADAPTER-001",
    "incident_timestamp": "2026-08-17T10:00:00Z",
    "source": "application",
    "event_type": "application_error",
    "component": "order-service",
    "severity": "HIGH",
    "message": "Order service failure",
}


logs = {
    "incident_timestamp": "2026-08-17T10:00:00Z",

    "application_structured_logs": [
        {
            "timestamp": "2026-08-17T10:00:05Z",
            "line": (
                "2026-08-17T10:00:05Z "
                "ERROR order-service "
                "Traceback: payment processing exception"
            ),
            "labels": {
                "service": "order-service",
            },
        }
    ],

    "mysql_error_logs": [],

    "mysql_slow_logs": [],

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


result = run_component_agent(
    incident_event=incident_event,
    logs=logs,
    metrics=metrics,
)


print(
    "\n============================================================"
)
print(
    "APPLICATION -> NEW COMPONENT AGENT"
)
print(
    "============================================================"
)

print(
    "Result type:",
    type(result),
)

print(
    "component:",
    result.component,
)

print(
    "incident:",
    result.incident,
)

print(
    "incident_type:",
    result.incident_type,
)

print(
    "category:",
    result.category,
)

print(
    "severity:",
    result.severity,
)

print(
    "confidence:",
    result.confidence,
)

print(
    "evidence:",
    result.evidence,
)

print(
    "evidence_ids:",
    result.evidence_ids,
)

print(
    "explanation:",
    result.explanation,
)

assert result.component == "order-service"
assert result.incident_type == "Application Runtime Exception"
assert result.category == "application"
assert result.severity == "HIGH"
assert result.confidence == "HIGH"
assert len(result.evidence_ids) > 0

print(
    "\nTEST PASSED"
)