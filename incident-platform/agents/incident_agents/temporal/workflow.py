from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.workflow import ParentClosePolicy


with workflow.unsafe.imports_passed_through():
    from incident_agents.approval import action_set_hash, recommended_actions
    from incident_agents.temporal.activities import (
        execute_approved_recovery,
        persist_incident_report,
        run_incident_pipeline,
        verify_approved_recovery,
    )


ANALYSIS_RETRY_POLICY = RetryPolicy(
    initial_interval=timedelta(seconds=5),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(seconds=60),
    maximum_attempts=3,
)
PERSIST_RETRY_POLICY = RetryPolicy(maximum_attempts=3)
EXECUTION_RETRY_POLICY = RetryPolicy(maximum_attempts=1)


@workflow.defn
class IncidentWorkflow:
    @workflow.run
    async def run(self, payload: dict) -> dict:
        if "event" not in payload:
            payload = {"event": payload}
        result = await workflow.execute_activity(
            run_incident_pipeline,
            payload,
            start_to_close_timeout=timedelta(minutes=10),
            retry_policy=ANALYSIS_RETRY_POLICY,
        )
        if not workflow.patched("incident-human-approval-v1"):
            return result
        actions = recommended_actions(result)
        if not actions:
            return result

        incident_id = str(result["incident_id"])
        version = int(payload.get("action_set_version", 1))
        approval_workflow_id = f"incident-approval-{incident_id}-v{version}"
        action_hash = action_set_hash(actions)
        requested_at = workflow.now()
        timeout_minutes = max(1, int(payload.get("approval_timeout_minutes", 30)))
        expires_at = requested_at + timedelta(minutes=timeout_minutes)
        approval_id = f"approval-{incident_id}-v{version}-{action_hash[:12]}"
        result.update(
            {
                "status": "PENDING_APPROVAL",
                "recommended_actions": actions,
                "approved_actions": [],
                "executed_actions": [],
                "verification_result": None,
                "workflow_id": approval_workflow_id,
                "approval": {
                    "approval_id": approval_id,
                    "incident_id": incident_id,
                    "workflow_id": approval_workflow_id,
                    "action_set_version": version,
                    "action_set_hash": action_hash,
                    "status": "PENDING_APPROVAL",
                    "requested_at": requested_at.isoformat().replace("+00:00", "Z"),
                    "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
                    "decided_at": None,
                    "decided_by": None,
                    "rejection_reason": None,
                },
            }
        )
        await workflow.start_child_workflow(
            IncidentApprovalWorkflow.run,
            {
                "report": result,
                "approval_timeout_minutes": timeout_minutes,
            },
            id=approval_workflow_id,
            task_queue=workflow.info().task_queue,
            parent_close_policy=ParentClosePolicy.ABANDON,
            static_summary=f"Human approval for {incident_id}",
        )
        workflow.logger.info(
            "Recovery approval requested",
            extra={
                "incident_id": incident_id,
                "workflow_id": approval_workflow_id,
                "approval_id": approval_id,
                "action_count": len(actions),
            },
        )
        return result


@workflow.defn
class IncidentApprovalWorkflow:
    def __init__(self) -> None:
        self._decision: dict | None = None
        self._report: dict | None = None

    @workflow.signal
    def recovery_approval(self, decision: dict) -> None:
        if self._decision is not None or self._report is None:
            return
        approval = self._report.get("approval") or {}
        if (
            decision.get("approval_id") != approval.get("approval_id")
            or decision.get("action_set_version") != approval.get("action_set_version")
            or decision.get("action_set_hash") != approval.get("action_set_hash")
            or decision.get("decision") not in {"APPROVE", "REJECT"}
        ):
            return
        expected_ids = [
            action.get("action_id") for action in self._report.get("recommended_actions") or []
        ]
        if decision.get("decision") == "APPROVE" and decision.get("approved_action_ids") != expected_ids:
            return
        self._decision = dict(decision)

    @workflow.query
    def approval_state(self) -> dict:
        return {
            "status": (self._report or {}).get("status", "INITIALIZING"),
            "approval": (self._report or {}).get("approval"),
            "decision_received": self._decision is not None,
        }

    @workflow.run
    async def run(self, payload: dict) -> dict:
        self._report = dict(payload["report"])
        approval = dict(self._report["approval"])
        self._report = await self._persist(self._report)
        timeout = timedelta(minutes=max(1, int(payload.get("approval_timeout_minutes", 30))))
        try:
            await workflow.wait_condition(lambda: self._decision is not None, timeout=timeout)
        except asyncio.TimeoutError:
            workflow.logger.info(
                "Recovery approval expired",
                extra={
                    "incident_id": approval["incident_id"],
                    "workflow_id": approval["workflow_id"],
                    "approval_id": approval["approval_id"],
                },
            )
            approval["status"] = "EXPIRED"
            self._report.update(
                {
                    "status": "EXPIRED",
                    "approval": approval,
                    "approved_actions": [],
                    "executed_actions": [],
                    "verification_result": None,
                }
            )
            return await self._persist(self._report)

        decision = dict(self._decision or {})
        approval.update(
            {
                "status": "APPROVED" if decision["decision"] == "APPROVE" else "REJECTED",
                "decided_at": workflow.now().isoformat().replace("+00:00", "Z"),
                "decided_by": decision.get("decided_by"),
                "rejection_reason": decision.get("reason"),
            }
        )
        self._report["approval"] = approval
        workflow.logger.info(
            "Recovery approval decision received",
            extra={
                "incident_id": approval["incident_id"],
                "workflow_id": approval["workflow_id"],
                "approval_id": approval["approval_id"],
                "decision": approval["status"],
            },
        )
        if decision["decision"] == "REJECT":
            self._report.update(
                {
                    "status": "REJECTED",
                    "approved_actions": [],
                    "executed_actions": [],
                    "verification_result": None,
                }
            )
            return await self._persist(self._report)

        approved_ids = list(decision["approved_action_ids"])
        self._report.update(
            {
                "status": "APPROVED",
                "approved_actions": approved_ids,
                "executed_actions": [],
            }
        )
        self._report = await self._persist(self._report)
        self._report["status"] = "EXECUTING"
        self._report = await self._persist(self._report)
        workflow.logger.info(
            "Approved recovery execution started",
            extra={
                "incident_id": approval["incident_id"],
                "workflow_id": approval["workflow_id"],
                "approval_id": approval["approval_id"],
            },
        )
        try:
            execution = await workflow.execute_activity(
                execute_approved_recovery,
                {
                    "approval": approval,
                    "approval_id": approval["approval_id"],
                    "action_set_version": approval["action_set_version"],
                    "recommended_actions": self._report["recommended_actions"],
                    "approved_action_ids": approved_ids,
                },
                start_to_close_timeout=timedelta(minutes=5),
                retry_policy=EXECUTION_RETRY_POLICY,
            )
        except Exception as exc:
            workflow.logger.error(
                "Approved recovery execution failed",
                extra={
                    "incident_id": approval["incident_id"],
                    "workflow_id": approval["workflow_id"],
                    "approval_id": approval["approval_id"],
                },
            )
            self._report.update(
                {
                    "status": "EXECUTION_FAILED",
                    "executed_actions": [],
                    "verification_result": None,
                    "execution_error": str(exc),
                }
            )
            return await self._persist(self._report)

        workflow.logger.info(
            "Approved recovery execution completed",
            extra={
                "incident_id": approval["incident_id"],
                "workflow_id": approval["workflow_id"],
                "approval_id": approval["approval_id"],
                "execution_status": execution["execution_status"],
            },
        )
        self._report.update(
            {
                "status": execution["status"],
                "executed_actions": execution["executed_actions"],
                "execution_status": execution["execution_status"],
                "execution_message": execution["message"],
                "verification_result": None,
            }
        )
        if execution["status"] != "EXECUTION_SUCCEEDED":
            return await self._persist(self._report)

        self._report["status"] = "VERIFYING"
        self._report = await self._persist(self._report)
        workflow.logger.info(
            "Recovery verification started",
            extra={
                "incident_id": approval["incident_id"],
                "workflow_id": approval["workflow_id"],
                "approval_id": approval["approval_id"],
            },
        )
        try:
            verification = await workflow.execute_activity(
                verify_approved_recovery,
                {
                    "incident_id": self._report["incident_id"],
                    "approval_id": approval["approval_id"],
                    "execution_status": execution["execution_status"],
                    "executed_actions": execution["executed_actions"],
                },
                start_to_close_timeout=timedelta(minutes=5),
                retry_policy=EXECUTION_RETRY_POLICY,
            )
        except Exception as exc:
            verification = {
                "status": "VERIFICATION_FAILED",
                "verified_at": None,
                "details": [str(exc)],
            }
        workflow.logger.info(
            "Recovery verification completed",
            extra={
                "incident_id": approval["incident_id"],
                "workflow_id": approval["workflow_id"],
                "approval_id": approval["approval_id"],
                "verification_status": verification.get("status"),
            },
        )
        self._report["verification_result"] = verification
        self._report["status"] = (
            "RESOLVED"
            if verification.get("status") == "SUCCESS"
            else "VERIFICATION_FAILED"
        )
        return await self._persist(self._report)

    async def _persist(self, report: dict) -> dict:
        return await workflow.execute_activity(
            persist_incident_report,
            report,
            start_to_close_timeout=timedelta(minutes=1),
            retry_policy=PERSIST_RETRY_POLICY,
        )
