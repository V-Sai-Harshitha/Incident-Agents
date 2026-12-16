from __future__ import annotations

import os
import socket
from datetime import datetime, timezone

from temporalio.client import Client

from incident_agents.sdk import incident_category, make_incident_id
from incident_agents.temporal.workflow import IncidentWorkflow


# ============================================================
# TEMPORAL CONFIGURATION HELPERS
# ============================================================

def get_temporal_endpoint() -> str:
    return os.getenv(
        "TEMPORAL_ENDPOINT",
        "localhost:7233",
    )


def get_temporal_namespace() -> str:
    return os.getenv(
        "TEMPORAL_NAMESPACE",
        "default",
    )


def get_task_queue() -> str:
    return os.getenv(
        "TEMPORAL_TASK_QUEUE",
        "incident-task-queue",
    )


# ============================================================
# TRIGGER INCIDENT
# ============================================================

async def trigger_incident(
    *,
    source: str,
    event_type: str,
    component: str | None,
    message: str,
    severity: str,
    metadata: dict | None = None,
) -> dict:

    print("\n" + "=" * 70)
    print("TRIGGER INCIDENT")
    print("=" * 70)
    
    temporal_endpoint = get_temporal_endpoint()
    temporal_namespace = get_temporal_namespace()
    task_queue = get_task_queue()

    print(
        "Application hostname:",
        socket.gethostname(),
    )

    print(
        "Temporal endpoint:",
        temporal_endpoint,
    )

    print(
        "Temporal namespace:",
        temporal_namespace,
    )

    print(
        "Temporal task queue:",
        task_queue,
    )

    # ========================================================
    # INCIDENT TIMESTAMP
    # ========================================================

    incident_timestamp = datetime.now(
        timezone.utc
    )

    # ========================================================
    # INCIDENT ID
    # ========================================================

    incident_id = make_incident_id(
        incident_category(source, event_type, metadata or {}),
        incident_timestamp,
    )

    timestamp = (
        incident_timestamp
        .isoformat()
        .replace("+00:00", "Z")
    )

    print(
        "Incident ID:",
        incident_id,
    )

    print(
        "Incident timestamp:",
        timestamp,
    )

    # ========================================================
    # EVENT
    # ========================================================

    event = {
        "incident_id": incident_id,
        "incident_timestamp": timestamp,
        "source": source,
        "event_type": event_type,
        "component": component,
        "message": message,
        "severity": severity,
        "metadata": metadata or {},
    }

    # ========================================================
    # INITIAL EVIDENCE
    # ========================================================

    evidence = {
        "items": [],
        "source_health": {},
        "window_start": None,
        "window_end": None,
    }

    # ========================================================
    # TEMPORAL PAYLOAD
    # ========================================================

    payload = {
        "event": event,
        "evidence": evidence,
    }

    print(
        "Payload keys:",
        list(payload.keys()),
    )

    print(
        "Event keys:",
        list(event.keys()),
    )

    print(
        "Initial evidence count:",
        len(evidence["items"]),
    )

    # ========================================================
    # CONNECT TO TEMPORAL
    # ========================================================

    print(
        "\nConnecting to Temporal..."
    )

    try:

        client = await Client.connect(
            temporal_endpoint,
            namespace=temporal_namespace,
        )

    except Exception as exc:

        print("\n" + "!" * 70)
        print("TEMPORAL CONNECTION FAILED")
        print("Endpoint:", temporal_endpoint)
        print("Namespace:", temporal_namespace)
        print("Exception:", repr(exc))
        print("!" * 70)

        raise

    print(
        "Connected to Temporal successfully."
    )

    # ========================================================
    # WORKFLOW ID
    # ========================================================

    workflow_id = (
        f"incident-workflow-{incident_id}"
    )

    print(
        "Workflow ID:",
        workflow_id,
    )

    # ========================================================
    # START WORKFLOW
    # ========================================================

    print(
        "Starting IncidentWorkflow..."
    )

    try:

        handle = await client.start_workflow(
            IncidentWorkflow.run,
            payload,
            id=workflow_id,
            task_queue=task_queue,
        )

    except Exception as exc:

        print("\n" + "!" * 70)
        print("TEMPORAL WORKFLOW START FAILED")
        print("Workflow ID:", workflow_id)
        print("Task queue:", task_queue)
        print("Exception:", repr(exc))
        print("!" * 70)

        raise

    print(
        "Workflow started successfully."
    )

    print(
        "Workflow ID:",
        handle.id,
    )

    print(
        "Run ID:",
        handle.result_run_id,
    )

    print("=" * 70 + "\n")

    return {
        "incident_id": incident_id,
        "incident_timestamp": timestamp,
        "workflow_id": handle.id,
        "workflow_run_id": handle.result_run_id,
    }