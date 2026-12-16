import asyncio

from incident_agents.temporal.activities import run_incident_pipeline


incident_event = {
    "incident_id": "INC-ACTIVITY-001",
    "incident_timestamp": "2026-08-17T10:00:00Z",
    "source": "test",
    "event_type": "application_error",
    "component": "order-service",
    "severity": "HIGH",
    "message": "Payment processing failed",
    "metadata": {},
}


logs = {
    "incident_timestamp": "2026-08-17T10:00:00Z",

    "reported_window_start":
        "2026-08-17T09:50:00Z",

    "reported_window_end":
        "2026-08-17T10:00:30Z",

    "application_logs": [
        "2026-08-17T10:00:05Z ERROR order-service Traceback: payment processing exception"
    ],

    "application_structured_logs": [
        {
            "timestamp": "2026-08-17T10:00:05Z",
            "line":
                "2026-08-17T10:00:05Z ERROR order-service Traceback: payment processing exception",
            "labels": {
                "service": "order-service"
            }
        }
    ],

    "mysql_error_logs": [],

    "mysql_slow_logs": [],

    "observability": {
        "loki": {
            "status": "SUCCESS",
            "errors": {}
        }
    }
}


metrics = {
    "application_metrics": {},
    "mysql_metrics": {},

    "observability": {
        "prometheus": {
            "status": "SUCCESS",
            "errors": {}
        }
    }
}


async def main():

    print("\n======================================")
    print(" TESTING ANALYZE INCIDENT")
    print("======================================\n")

    evidence = {
        "items": [
            {
                "source": "loki",
                "timestamp": entry.get("timestamp"),
                "message": entry.get("line", ""),
                "component": entry.get("labels", {}).get("service"),
                "kind": "traceback",
                "labels": entry.get("labels", {}),
            }
            for entry in logs.get("application_structured_logs", [])
        ]
    }
    result = await run_incident_pipeline(
        {
            "event": incident_event,
            "evidence": evidence,
        }
    )

    print("\n======================================")
    print(" RESULT")
    print("======================================")

    print("Status    :", result["status"])
    print("Incident  :", result["incident_type"])
    print("Component :", result["component"])
    print("Severity  :", result["severity"])
    print("Evidence  :", result["evidence"])

    print("\nReport generated successfully.")


if __name__ == "__main__":
    asyncio.run(main())