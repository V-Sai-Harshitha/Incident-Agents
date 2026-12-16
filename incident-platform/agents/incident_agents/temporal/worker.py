from __future__ import annotations

import asyncio
import os
import socket

from temporalio.client import Client
from temporalio.worker import Worker

from incident_agents.metrics import start_worker_metrics_server
from incident_agents.report_store import import_json_reports
from incident_agents.temporal.activities import (
    execute_approved_recovery,
    persist_incident_report,
    run_incident_pipeline,
    verify_approved_recovery,
)
from incident_agents.temporal.workflow import (
    IncidentApprovalWorkflow,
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
    # REPORT STORE AND METRICS
    # ====================================================

    counts = import_json_reports()
    if counts["imported"] or counts["invalid"]:
        print(
            "Imported existing JSON reports into the database:",
            f"{counts['imported']} imported, {counts['skipped']} already present,",
            f"{counts['invalid']} invalid",
        )
    metrics_port = start_worker_metrics_server()
    if metrics_port:
        print("Worker metrics: port", metrics_port, "path /metrics")

    # ====================================================
    # CREATE WORKER
    # ====================================================

    worker = Worker(
        client,
        task_queue=task_queue,
        workflows=[
            IncidentWorkflow,
            IncidentApprovalWorkflow,
        ],
        activities=[
            run_incident_pipeline,
            persist_incident_report,
            execute_approved_recovery,
            verify_approved_recovery,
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

    from incident_agents.alert_watcher import run_alert_watcher
    from incident_agents.temporal.client import submit_incident

    watcher = asyncio.create_task(run_alert_watcher(submit_incident))
    try:
        await worker.run()
    finally:
        watcher.cancel()


if __name__ == "__main__":
    asyncio.run(main())