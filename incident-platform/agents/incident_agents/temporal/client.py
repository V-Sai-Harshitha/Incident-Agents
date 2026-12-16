from __future__ import annotations

import os

from temporalio.client import Client
from temporalio.common import WorkflowIDReusePolicy

from incident_agents.temporal.workflow import IncidentApprovalWorkflow, IncidentWorkflow


# ============================================================
# GET TEMPORAL CONFIGURATION
# ============================================================

def _get_temporal_endpoint() -> str:

    return os.getenv(
        "TEMPORAL_ENDPOINT",
        "localhost:7233",
    )


def _get_temporal_namespace() -> str:

    return os.getenv(
        "TEMPORAL_NAMESPACE",
        "default",
    )


def _get_temporal_task_queue() -> str:

    return os.getenv(
        "TEMPORAL_TASK_QUEUE",
        "incident-task-queue",
    )


async def execute_incident_workflow(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise TypeError("Incident payload must be a dictionary")
    event = payload.get("event")
    if not isinstance(event, dict):
        raise TypeError("Incident payload 'event' must be a dictionary")
    incident_id = event.get("incident_id")
    if not incident_id:
        raise ValueError("Incident event missing 'incident_id'")
    payload.setdefault(
        "evidence",
        {
            "items": [],
            "source_health": {},
            "window_start": None,
            "window_end": None,
        },
    )
    payload.setdefault(
        "approval_timeout_minutes",
        int(os.getenv("APPROVAL_TIMEOUT_MINUTES", "30")),
    )
    client = await Client.connect(
        _get_temporal_endpoint(),
        namespace=_get_temporal_namespace(),
    )
    return await client.execute_workflow(
        IncidentWorkflow.run,
        payload,
        id=f"incident-workflow-{incident_id}",
        task_queue=_get_temporal_task_queue(),
        id_reuse_policy=WorkflowIDReusePolicy.ALLOW_DUPLICATE,
    )


# ============================================================
# SUBMIT INCIDENT
# ============================================================

async def submit_incident(
    payload: dict,
) -> str:

    print("\n" + "=" * 70)
    print("SUBMIT INCIDENT")
    print("=" * 70)

    # ========================================================
    # VALIDATE PAYLOAD
    # ========================================================

    if not isinstance(payload, dict):

        raise TypeError(
            "Incident payload must be a dictionary"
        )

    if "event" not in payload:

        raise ValueError(
            "Incident payload missing 'event'"
        )

    event = payload["event"]

    if not isinstance(event, dict):

        raise TypeError(
            "Incident payload 'event' must be a dictionary"
        )

    if "incident_id" not in event:

        raise ValueError(
            "Incident event missing 'incident_id'"
        )

    if "evidence" not in payload:

        payload["evidence"] = {
            "items": [],
            "source_health": {},
            "window_start": None,
            "window_end": None,
        }

    payload.setdefault(
        "approval_timeout_minutes",
        int(os.getenv("APPROVAL_TIMEOUT_MINUTES", "30")),
    )

    endpoint = _get_temporal_endpoint()

    namespace = _get_temporal_namespace()

    task_queue = _get_temporal_task_queue()

    incident_id = event["incident_id"]

    workflow_id = (
        f"incident-workflow-{incident_id}"
    )

    print(
        "Temporal endpoint:",
        endpoint,
    )

    print(
        "Temporal namespace:",
        namespace,
    )

    print(
        "Temporal task queue:",
        task_queue,
    )

    print(
        "Incident ID:",
        incident_id,
    )

    print(
        "Workflow ID:",
        workflow_id,
    )

    # ========================================================
    # CONNECT TO TEMPORAL
    # ========================================================

    print(
        "Connecting to Temporal..."
    )

    client = await Client.connect(
        endpoint,
        namespace=namespace,
    )

    print(
        "Connected to Temporal successfully"
    )

    # ========================================================
    # START WORKFLOW
    # ========================================================

    print(
        "Starting IncidentWorkflow..."
    )

    handle = await client.start_workflow(
        IncidentWorkflow.run,

        payload,

        id=workflow_id,

        task_queue=task_queue,
    )

    print(
        "Workflow started successfully:",
        handle.id,
    )

    print("=" * 70)
    print()

    return handle.id


async def signal_recovery_approval(workflow_id: str, decision: dict) -> None:
    client = await Client.connect(
        _get_temporal_endpoint(),
        namespace=_get_temporal_namespace(),
    )
    handle = client.get_workflow_handle(workflow_id)
    await handle.signal(IncidentApprovalWorkflow.recovery_approval, decision)


async def query_recovery_approval(workflow_id: str) -> dict:
    client = await Client.connect(
        _get_temporal_endpoint(),
        namespace=_get_temporal_namespace(),
    )
    handle = client.get_workflow_handle(workflow_id)
    return await handle.query(IncidentApprovalWorkflow.approval_state)