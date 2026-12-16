from datetime import datetime, timezone
import os

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from temporalio.client import Client

from incident_platform_api.api.auth import require_approver
from incident_agents.sdk import incident_category, make_incident_id
from incident_agents.temporal.workflow import IncidentWorkflow


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
    dependencies=[Depends(require_approver)],
)


TEMPORAL_ENDPOINT = os.getenv(
    "TEMPORAL_ENDPOINT",
    "temporal:7233",
)

TASK_QUEUE = os.getenv(
    "TEMPORAL_TASK_QUEUE",
    "incident-task-queue",
)


class IncidentEvent(BaseModel):

    incident_id: str | None = None

    incident_timestamp: datetime | None = None

    source: str = Field(
        ...,
        description="System that detected the incident",
    )

    event_type: str = Field(
        ...,
        description="Type of incident event",
    )

    component: str | None = Field(
        default=None,
        description="Component affected by the incident",
    )

    message: str = Field(
        ...,
        description="Actual incident message from the monitoring system",
    )

    severity: str | None = None

    metadata: dict = Field(
        default_factory=dict,
    )


# ============================================================
# Automatic Incident Trigger
# ============================================================

@router.post("/trigger")
async def trigger_incident(event: IncidentEvent):

    incident_timestamp = event.incident_timestamp

    if incident_timestamp is None:
        incident_timestamp = datetime.now(
            timezone.utc
        )

    incident_id = event.incident_id or make_incident_id(
        incident_category(event.source, event.event_type, event.metadata),
        incident_timestamp,
    )

    incident_event = {
        "incident_id": incident_id,

        "incident_timestamp": (
            incident_timestamp.isoformat()
        ),

        "source": event.source,

        "event_type": event.event_type,

        "component": event.component,

        "message": event.message,

        "severity": event.severity,

        "metadata": event.metadata,
    }

    # --------------------------------------------------------
    # Connect to Temporal
    # --------------------------------------------------------

    try:

        client = await Client.connect(
            TEMPORAL_ENDPOINT
        )

    except Exception as exc:

        raise HTTPException(
            status_code=503,
            detail={
                "message": "Unable to connect to Temporal",
                "error": str(exc),
            },
        )

    # --------------------------------------------------------
    # Temporal Workflow ID
    # --------------------------------------------------------

    workflow_id = (
        f"incident-workflow-{incident_id}"
    )

    try:

        handle = await client.start_workflow(

            IncidentWorkflow.run,

            incident_event,

            id=workflow_id,

            task_queue=TASK_QUEUE,
        )

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail={
                "message": "Unable to start incident workflow",
                "incident_id": incident_id,
                "error": str(exc),
            },
        )

    return {

        "status": "INCIDENT_ACCEPTED",

        "incident_id": incident_id,

        "incident_timestamp": (
            incident_timestamp.isoformat()
        ),

        "workflow_id": workflow_id,

        "workflow_run_id": handle.result_run_id,

        "source": event.source,

        "event_type": event.event_type,

        "message": event.message,
    }