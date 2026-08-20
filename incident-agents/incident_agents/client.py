from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from .collectors import AppObservabilityConfig, EvidenceCollector
from .config import AgentConfig
from .models import IncidentEvent


class IncidentAgentClient:

    def __init__(self, config: AgentConfig | None = None):
        self.config = config or AgentConfig()
        self.collector = EvidenceCollector(self.config)

    async def report(
    self,
    event: IncidentEvent,
    observability: AppObservabilityConfig,
    wait: bool = False,
) -> dict[str, Any]:

    print("\n========== INCIDENT AGENT CLIENT ==========")

    print("Incident ID:", event.incident_id)
    print("Incident timestamp:", event.incident_timestamp)

    print("Collecting evidence...")

    evidence = self.collector.collect(
        event.incident_timestamp,
        observability,
    )

    print(
        "Evidence collected:",
        len(evidence.items),
    )

    from temporalio.client import Client
    from .temporal.workflow import IncidentWorkflow

    endpoint = os.getenv(
        "TEMPORAL_ENDPOINT",
        "temporal:7233",
    )

    namespace = os.getenv(
        "TEMPORAL_NAMESPACE",
        "default",
    )

    task_queue = os.getenv(
        "TEMPORAL_TASK_QUEUE",
        "incident-task-queue",
    )

    print("Temporal endpoint:", endpoint)
    print("Temporal namespace:", namespace)
    print("Temporal task queue:", task_queue)

    print("Connecting to Temporal...")

    client = await Client.connect(
        endpoint,
        namespace=namespace,
    )

    print("Connected to Temporal")

    workflow_id = (
        f"incident-workflow-{event.incident_id}"
    )

    print(
        "Starting workflow:",
        workflow_id,
    )

    handle = await client.start_workflow(
        IncidentWorkflow.run,
        {
            "event": event.model_dump(),
            "evidence": evidence.model_dump(),
        },
        id=workflow_id,
        task_queue=task_queue,
    )

    print(
        "WORKFLOW STARTED:",
        handle.id,
    )

    result = {
        "accepted": True,
        "workflow_id": handle.id,
        "run_id": handle.result_run_id,
        "incident_id": event.incident_id,
    }

    if wait:
        print("Waiting for workflow result...")

        result["report"] = await handle.result()

        print("Workflow completed")

    print("===========================================\n")

    return result