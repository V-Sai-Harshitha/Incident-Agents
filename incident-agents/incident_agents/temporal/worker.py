from __future__ import annotations

import asyncio
import os
import socket

from temporalio.client import Client
from temporalio.worker import Worker

from incident_agents.temporal.activities import (
    run_incident_pipeline,
)
from incident_agents.temporal.workflow import (
    IncidentWorkflow,
)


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


def get_temporal_task_queue() -> str:
    return os.getenv(
        "TEMPORAL_TASK_QUEUE",
        "incident-task-queue",
    )


async def main() -> None:

    endpoint = get_temporal_endpoint()
    namespace = get_temporal_namespace()
    task_queue = get_temporal_task_queue()

    print("\n" + "=" * 70)
    print("INCIDENT AGENT TEMPORAL WORKER")
    print("=" * 70)

    print("Hostname:", socket.gethostname())
    print("Temporal endpoint:", endpoint)
    print("Temporal namespace:", namespace)
    print("Temporal task queue:", task_queue)

    # ====================================================
    # CONNECT TO TEMPORAL
    # ====================================================

    print("\nConnecting to Temporal...")

    try:
        client = await Client.connect(
            endpoint,
            namespace=namespace,
        )

    except Exception as exc:

        print("\n" + "!" * 70)
        print("FAILED TO CONNECT TO TEMPORAL")
        print("Endpoint:", endpoint)
        print("Exception:", repr(exc))
        print("!" * 70)

        raise

    print("Connected to Temporal successfully")

    # ====================================================
    # CREATE WORKER
    # ====================================================

    worker = Worker(
        client,
        task_queue=task_queue,
        workflows=[
            IncidentWorkflow,
        ],
        activities=[
            run_incident_pipeline,
        ],
    )

    print("\nWorker configuration:")
    print("  Workflow : IncidentWorkflow")
    print("  Activity : run_incident_pipeline")
    print("  Queue    :", task_queue)
    print("\nWorker is READY and listening...")
    print("=" * 70)

    # ====================================================
    # RUN THE WORKER
    # ====================================================

    await worker.run()


if __name__ == "__main__":
    asyncio.run(main())