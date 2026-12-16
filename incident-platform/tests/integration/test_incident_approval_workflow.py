from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from temporalio import activity
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from incident_agents.approval import action_set_hash
from incident_agents.temporal.workflow import IncidentApprovalWorkflow, IncidentWorkflow


def report_payload(incident_id: str = "INC-WORKFLOW-001") -> dict:
    now = datetime.now(timezone.utc)
    actions = [
        {
            "action_id": "action-001",
            "title": "Manual recovery",
            "description": "Apply the evidence-based code correction.",
            "risk": "HIGH",
            "action_type": "MANUAL",
            "executable": False,
        }
    ]
    digest = action_set_hash(actions)
    workflow_id = f"incident-approval-{incident_id}"
    return {
        "incident_id": incident_id,
        "generated_at": now.isoformat(),
        "status": "PENDING_APPROVAL",
        "incident_type": "Application Runtime Exception",
        "category": "Backend",
        "component": "order-service",
        "severity": "HIGH",
        "confidence": "HIGH",
        "incident_timestamp": now.isoformat(),
        "recommended_actions": actions,
        "approved_actions": [],
        "executed_actions": [],
        "workflow_id": workflow_id,
        "approval": {
            "approval_id": f"approval-{incident_id}",
            "incident_id": incident_id,
            "workflow_id": workflow_id,
            "action_set_version": 1,
            "action_set_hash": digest,
            "status": "PENDING_APPROVAL",
            "requested_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=30)).isoformat(),
        },
    }


def activity_with_name(name, implementation):
    async def wrapped(payload: dict) -> dict:
        return await implementation(payload)

    return activity.defn(name=name)(wrapped)


async def persisted(report: dict) -> dict:
    return report


def decision(report: dict, value: str = "APPROVE") -> dict:
    approval = report["approval"]
    return {
        "approval_id": approval["approval_id"],
        "decision": value,
        "action_set_version": approval["action_set_version"],
        "action_set_hash": approval["action_set_hash"],
        "approved_action_ids": (
            [item["action_id"] for item in report["recommended_actions"]]
            if value == "APPROVE"
            else []
        ),
        "decided_by": "operator@example.com",
        "reason": "Manual handling" if value == "REJECT" else None,
    }


async def wait_until_pending(handle) -> None:
    for _ in range(100):
        try:
            state = await handle.query(IncidentApprovalWorkflow.approval_state)
            if state["status"] == "PENDING_APPROVAL":
                return
        except Exception:
            pass
        await asyncio.sleep(0.01)
    raise AssertionError("workflow did not reach PENDING_APPROVAL")


@pytest.mark.anyio
async def test_analysis_returns_pending_approval_and_never_executes_without_decision():
    executions: list[dict] = []
    base_report = report_payload("INC-PARENT-001")
    base_report.update(
        {
            "status": "SUCCESS",
            "recovery_actions": ["Apply the evidence-based manual correction."],
            "recommended_actions": [],
            "approval": None,
            "workflow_id": None,
        }
    )

    async def analyze(payload: dict) -> dict:
        return base_report

    async def execute(payload: dict) -> dict:
        executions.append(payload)
        return {}

    async def verify(payload: dict) -> dict:
        return {}

    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        async with Worker(
            env.client,
            task_queue=queue,
            workflows=[IncidentWorkflow, IncidentApprovalWorkflow],
            activities=[
                activity_with_name("run_incident_pipeline", analyze),
                activity_with_name("persist_incident_report", persisted),
                activity_with_name("execute_approved_recovery", execute),
                activity_with_name("verify_approved_recovery", verify),
            ],
        ):
            result = await env.client.execute_workflow(
                IncidentWorkflow.run,
                {
                    "event": {"incident_id": "INC-PARENT-001"},
                    "approval_timeout_minutes": 1,
                },
                id=f"parent-{uuid.uuid4().hex}",
                task_queue=queue,
            )
            assert result["status"] == "PENDING_APPROVAL"
            assert result["approval"]["action_set_hash"]
            assert result["executed_actions"] == []
            approval_handle = env.client.get_workflow_handle(result["workflow_id"])
            await wait_until_pending(approval_handle)
            await approval_handle.signal(
                IncidentApprovalWorkflow.recovery_approval,
                decision(result, "REJECT"),
            )
            await asyncio.sleep(0.2)

    assert executions == []


@pytest.mark.anyio
async def test_timeout_expires_without_execution():
    executions: list[dict] = []

    async def execute(payload: dict) -> dict:
        executions.append(payload)
        return {}

    async def verify(payload: dict) -> dict:
        return {}

    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        async with Worker(
            env.client,
            task_queue=queue,
            workflows=[IncidentApprovalWorkflow],
            activities=[
                activity_with_name("persist_incident_report", persisted),
                activity_with_name("execute_approved_recovery", execute),
                activity_with_name("verify_approved_recovery", verify),
            ],
        ):
            result = await env.client.execute_workflow(
                IncidentApprovalWorkflow.run,
                {"report": report_payload(), "approval_timeout_minutes": 1},
                id=f"timeout-{uuid.uuid4().hex}",
                task_queue=queue,
            )

    assert result["status"] == "EXPIRED"
    assert result["executed_actions"] == []
    assert executions == []


@pytest.mark.anyio
async def test_worker_restart_preserves_pending_and_duplicate_signal_executes_once():
    executions: list[dict] = []

    async def execute(payload: dict) -> dict:
        executions.append(payload)
        return {
            "status": "APPROVED_BUT_NOT_EXECUTABLE",
            "executed_actions": [],
            "execution_status": "NOT_EXECUTABLE",
            "message": "No adapter",
        }

    async def verify(payload: dict) -> dict:
        raise AssertionError("verification must not run")

    persist = activity_with_name("persist_incident_report", persisted)
    execute_activity = activity_with_name("execute_approved_recovery", execute)
    verify_activity = activity_with_name("verify_approved_recovery", verify)
    activities = [persist, execute_activity, verify_activity]
    report = report_payload("INC-RESTART-001")

    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        with env.auto_time_skipping_disabled():
            async with Worker(
                env.client,
                task_queue=queue,
                workflows=[IncidentApprovalWorkflow],
                activities=activities,
                max_cached_workflows=0,
            ):
                handle = await env.client.start_workflow(
                    IncidentApprovalWorkflow.run,
                    {"report": report, "approval_timeout_minutes": 30},
                    id=f"restart-{uuid.uuid4().hex}",
                    task_queue=queue,
                )
                await wait_until_pending(handle)
                await handle.signal(
                    IncidentApprovalWorkflow.recovery_approval,
                    decision(report),
                )
                await handle.signal(
                    IncidentApprovalWorkflow.recovery_approval,
                    decision(report),
                )
                result = await handle.result()

    assert result["status"] == "APPROVED_BUT_NOT_EXECUTABLE"
    assert result["approved_actions"] == ["action-001"]
    assert result["executed_actions"] == []
    assert len(executions) == 1


@pytest.mark.anyio
async def test_reject_and_changed_action_set_never_execute():
    executions: list[dict] = []

    async def execute(payload: dict) -> dict:
        executions.append(payload)
        return {}

    async def verify(payload: dict) -> dict:
        return {}

    report = report_payload("INC-REJECT-WORKFLOW-001")
    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        with env.auto_time_skipping_disabled():
            async with Worker(
                env.client,
                task_queue=queue,
                workflows=[IncidentApprovalWorkflow],
                activities=[
                    activity_with_name("persist_incident_report", persisted),
                    activity_with_name("execute_approved_recovery", execute),
                    activity_with_name("verify_approved_recovery", verify),
                ],
            ):
                handle = await env.client.start_workflow(
                    IncidentApprovalWorkflow.run,
                    {"report": report, "approval_timeout_minutes": 30},
                    id=f"reject-{uuid.uuid4().hex}",
                    task_queue=queue,
                )
                await wait_until_pending(handle)
                stale = decision(report)
                stale["action_set_hash"] = "0" * 64
                await handle.signal(IncidentApprovalWorkflow.recovery_approval, stale)
                state = await handle.query(IncidentApprovalWorkflow.approval_state)
                assert state["decision_received"] is False
                await handle.signal(
                    IncidentApprovalWorkflow.recovery_approval,
                    decision(report, "REJECT"),
                )
                result = await handle.result()

    assert result["status"] == "REJECTED"
    assert result["executed_actions"] == []
    assert executions == []


@pytest.mark.anyio
async def test_approved_execution_resolves_only_after_successful_verification():
    async def execute(payload: dict) -> dict:
        return {
            "status": "EXECUTION_SUCCEEDED",
            "executed_actions": [{"action_id": "action-001", "status": "SUCCESS"}],
            "execution_status": "SUCCESS",
            "message": "Executed",
        }

    async def verify(payload: dict) -> dict:
        return {
            "status": "SUCCESS",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "details": ["Controlled verification passed"],
        }

    report = report_payload("INC-RESOLVE-001")
    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        with env.auto_time_skipping_disabled():
            async with Worker(
                env.client,
                task_queue=queue,
                workflows=[IncidentApprovalWorkflow],
                activities=[
                    activity_with_name("persist_incident_report", persisted),
                    activity_with_name("execute_approved_recovery", execute),
                    activity_with_name("verify_approved_recovery", verify),
                ],
            ):
                handle = await env.client.start_workflow(
                    IncidentApprovalWorkflow.run,
                    {"report": report, "approval_timeout_minutes": 30},
                    id=f"resolve-{uuid.uuid4().hex}",
                    task_queue=queue,
                )
                await wait_until_pending(handle)
                await handle.signal(IncidentApprovalWorkflow.recovery_approval, decision(report))
                result = await handle.result()

    assert result["status"] == "RESOLVED"
    assert result["executed_actions"] == [
        {"action_id": "action-001", "status": "SUCCESS"}
    ]
    assert result["verification_result"]["status"] == "SUCCESS"


@pytest.mark.anyio
async def test_execution_and_verification_failures_do_not_resolve():
    async def execute_failure(payload: dict) -> dict:
        raise RuntimeError("controlled execution failure")

    async def verify_unused(payload: dict) -> dict:
        return {}

    report = report_payload("INC-EXEC-FAIL-001")
    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        with env.auto_time_skipping_disabled():
            async with Worker(
                env.client,
                task_queue=queue,
                workflows=[IncidentApprovalWorkflow],
                activities=[
                    activity_with_name("persist_incident_report", persisted),
                    activity_with_name("execute_approved_recovery", execute_failure),
                    activity_with_name("verify_approved_recovery", verify_unused),
                ],
            ):
                handle = await env.client.start_workflow(
                    IncidentApprovalWorkflow.run,
                    {"report": report, "approval_timeout_minutes": 30},
                    id=f"execution-failure-{uuid.uuid4().hex}",
                    task_queue=queue,
                )
                await wait_until_pending(handle)
                await handle.signal(IncidentApprovalWorkflow.recovery_approval, decision(report))
                result = await handle.result()
    assert result["status"] == "EXECUTION_FAILED"
    assert result["status"] != "RESOLVED"

    async def execute_success(payload: dict) -> dict:
        return {
            "status": "EXECUTION_SUCCEEDED",
            "executed_actions": [{"action_id": "action-001", "status": "SUCCESS"}],
            "execution_status": "SUCCESS",
            "message": "Executed",
        }

    async def verify_failure(payload: dict) -> dict:
        return {
            "status": "VERIFICATION_FAILED",
            "verified_at": None,
            "details": ["Health signal did not recover"],
        }

    report = report_payload("INC-VERIFY-FAIL-001")
    async with await WorkflowEnvironment.start_time_skipping() as env:
        queue = f"approval-{uuid.uuid4().hex}"
        with env.auto_time_skipping_disabled():
            async with Worker(
                env.client,
                task_queue=queue,
                workflows=[IncidentApprovalWorkflow],
                activities=[
                    activity_with_name("persist_incident_report", persisted),
                    activity_with_name("execute_approved_recovery", execute_success),
                    activity_with_name("verify_approved_recovery", verify_failure),
                ],
            ):
                handle = await env.client.start_workflow(
                    IncidentApprovalWorkflow.run,
                    {"report": report, "approval_timeout_minutes": 30},
                    id=f"verification-failure-{uuid.uuid4().hex}",
                    task_queue=queue,
                )
                await wait_until_pending(handle)
                await handle.signal(IncidentApprovalWorkflow.recovery_approval, decision(report))
                result = await handle.result()
    assert result["status"] == "VERIFICATION_FAILED"
    assert result["status"] != "RESOLVED"
