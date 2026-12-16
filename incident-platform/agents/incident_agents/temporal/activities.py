from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import time

from temporalio import activity
from temporalio.exceptions import ApplicationError

from incident_agents.approval import recommended_actions, validate_action_set
from incident_agents.component import detect_component
from incident_agents.config import AgentConfig
from incident_agents.evidence import EvidenceAgent
from incident_agents.collection_status import CollectionTracker
from incident_agents.evidence_collector import EvidenceCollector, application_logql, merge_baseline_evidence
from incident_agents.github_evidence import collect_commit_evidence, resolve_target as resolve_github_target
from incident_agents.execution import execute_actions, health_check_action, verify_actions
from incident_agents.metrics import (
    PIPELINE_DURATION,
    RECOVERY_ACTIONS,
    REPORTS,
    record_collector_errors,
)
from incident_agents.models import (
    CollectionStatus,
    EvidenceBundle,
    IncidentEvent,
    IncidentReport,
)
from incident_agents.notifications import notify_report
from incident_agents.pipeline import ReportAgent
from incident_agents.rac import RACAgent
from incident_agents.report_store import ReportOwnershipError


DEFAULT_LOGQL = '{job=~".+"}'


def _utc(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


async def _save_and_notify(report_agent: ReportAgent, report: IncidentReport) -> None:
    # File and database writes and webhook calls are blocking I/O; keep them off
    # the worker's event loop so other activities keep running.
    await asyncio.to_thread(report_agent.save, report)
    REPORTS.labels(status=report.status).inc()
    await asyncio.to_thread(notify_report, report)


# ============================================================
# INCIDENT ACTIVITY
# ============================================================

@activity.defn
async def run_incident_pipeline(
    payload: dict,
) -> dict:
    started = time.monotonic()
    try:
        if not isinstance(payload, dict):
            raise TypeError("Temporal activity payload must be a dictionary")
        if "event" not in payload:
            raise ValueError("Temporal payload is missing 'event'")

        event = IncidentEvent.model_validate(payload["event"])
        config = AgentConfig()
        collector = EvidenceCollector(config=config)

        # ====================================================
        # 1. EVIDENCE: supplied items win; otherwise query Loki and Prometheus
        # ====================================================

        tracker = CollectionTracker()
        evidence_payload = payload.get("evidence")
        supplied_items = []
        if isinstance(evidence_payload, dict):
            supplied_items = evidence_payload.get("items", []) or []

        if supplied_items:
            bundle = EvidenceBundle.model_validate(evidence_payload)
            tracker.record("supplied", "collected", item_count=len(supplied_items))
        else:
            incident_timestamp = _utc(event.incident_timestamp)
            promql_queries = payload.get("promql_queries", [])
            if not isinstance(promql_queries, list):
                promql_queries = []
            logql = payload.get("logql") or DEFAULT_LOGQL
            owner = str((event.metadata or {}).get("application_id") or "")
            if logql == DEFAULT_LOGQL and owner not in {"", "platform-operator", "local-dev"}:
                # Never read other applications' logs for an application's incident.
                logql = application_logql(event).split(" |=")[0]
            collected_items = await asyncio.to_thread(
                collector.collect,
                incident_timestamp=incident_timestamp,
                logql=logql,
                promql_queries=promql_queries,
                tracker=tracker,
            )
            bundle = EvidenceBundle(
                items=collected_items,
                source_health={
                    "loki": "queried",
                    "prometheus": "queried" if promql_queries else "not_requested",
                },
                window_start=_iso(incident_timestamp),
                window_end=_iso(incident_timestamp),
            )

        # The incident event itself is evidence: its error message, structured
        # error metadata, traceback, and submitted logs must reach the agents
        # even when nothing else is available.
        bundle.items = merge_baseline_evidence(event, bundle.items)
        supplemental = await asyncio.to_thread(
            collector.collect_supplemental_evidence,
            event,
            bundle.items,
            tracker,
        )
        existing_repository_items = {
            (item.kind, str((item.metadata or {}).get("path") or ""))
            for item in bundle.items
            if item.source == "repository"
        }
        bundle.items.extend(
            item
            for item in supplemental
            if item.source != "repository"
            or (item.kind, str((item.metadata or {}).get("path") or ""))
            not in existing_repository_items
        )
        github_items = await asyncio.to_thread(collect_commit_evidence, event, bundle.items, config)
        bundle.items.extend(github_items)
        if not config.github_enabled or resolve_github_target(str((event.metadata or {}).get("application_id") or ""), config) is None:
            tracker.record("github", "not_configured", detail="GITHUB_ENABLED is false or no repository is configured.")
        elif any(item.kind == "collector_error" and item.source == "github" for item in github_items):
            failure = next(item for item in github_items if item.kind == "collector_error")
            tracker.record("github", "failed", detail=failure.message)
        elif any(item.source == "github" and item.kind == "code_change" for item in github_items):
            tracker.record("github", "collected", item_count=sum(1 for item in github_items if item.kind == "code_change"))
        elif config.github_enabled:
            tracker.record("github", "collected", item_count=0)
        record_collector_errors(bundle.items)
        # Raw OTLP documents have been converted to evidence; keep them out of
        # prompts and stored reports.
        event.metadata.pop("otlp_traces", None)

        # ====================================================
        # 2-4. COMPONENT, EVIDENCE, RAC AGENTS
        # ====================================================

        component_finding = detect_component(event, bundle.items)
        evidence_finding = EvidenceAgent(config=config).run(
            event=event,
            bundle=bundle,
            component=component_finding,
        )
        rac_finding = await RACAgent(config=config).run(
            event=event,
            component=component_finding,
            evidence=evidence_finding,
            collection=tracker.as_list(),
        )

        # ====================================================
        # 5. REPORT AGENT
        # ====================================================

        report_agent = ReportAgent(config=config)
        report = report_agent.run(
            event=event,
            component=component_finding,
            evidence=evidence_finding,
            rac=rac_finding,
        )
        report.evidence_collection = [
            CollectionStatus.model_validate(entry) for entry in tracker.as_list()
        ]
        # Collection gaps belong in missing_evidence as well.
        for entry in tracker.as_list():
            if entry["status"] in {"unavailable", "failed"} and entry["source"] in {"loki", "prometheus", "trace", "github", "application_logs"}:
                note = f"{entry['source']} evidence could not be collected ({entry['status']})."
                if note not in report.missing_evidence:
                    report.missing_evidence.append(note)
        if report.recovery_actions:
            check = await asyncio.to_thread(health_check_action, event, config)
            if check is not None:
                actions = recommended_actions(report.model_dump())
                report.recommended_actions = [*actions, check]

        await _save_and_notify(report_agent, report)
        PIPELINE_DURATION.labels(outcome="success").observe(time.monotonic() - started)
        return report.model_dump()

    except ReportOwnershipError as exc:
        PIPELINE_DURATION.labels(outcome="failure").observe(time.monotonic() - started)
        # Retrying cannot change ownership; fail the workflow immediately.
        raise ApplicationError(str(exc), type="ReportOwnershipError", non_retryable=True) from exc
    except Exception:
        PIPELINE_DURATION.labels(outcome="failure").observe(time.monotonic() - started)
        activity.logger.exception("Incident analysis activity failed")
        raise


@activity.defn
async def persist_incident_report(report: dict) -> dict:
    validated = IncidentReport.model_validate(report)
    await _save_and_notify(ReportAgent(), validated)
    activity.logger.info(
        "Incident report lifecycle state persisted",
        extra={
            "incident_id": validated.incident_id,
            "status": validated.status,
            "workflow_id": validated.workflow_id,
            "approval_id": validated.approval.approval_id if validated.approval else None,
        },
    )
    return validated.model_dump()


@activity.defn
async def execute_approved_recovery(payload: dict) -> dict:
    approval = payload.get("approval")
    actions = payload.get("recommended_actions")
    approved_action_ids = payload.get("approved_action_ids")
    if not isinstance(approval, dict) or approval.get("status") != "APPROVED":
        raise PermissionError("Recovery execution requires an approved approval record")
    if not approval.get("incident_id") or not approval.get("workflow_id"):
        raise PermissionError("Recovery execution requires an incident and workflow identity")
    expires_at = _utc(str(approval.get("expires_at") or ""))
    if datetime.now(timezone.utc) >= expires_at:
        raise PermissionError("Recovery approval has expired")
    if not isinstance(actions, list) or not isinstance(approved_action_ids, list):
        raise ValueError("Recovery execution requires a complete approved action set")
    validate_action_set(actions, str(approval.get("action_set_hash") or ""), approved_action_ids)
    if approval.get("action_set_version") != payload.get("action_set_version"):
        raise PermissionError("Approval version does not match the recovery action set")
    if approval.get("approval_id") != payload.get("approval_id"):
        raise PermissionError("Approval identity does not match the recovery request")

    approved = [action for action in actions if action.get("action_id") in set(approved_action_ids)]
    executed = await asyncio.to_thread(execute_actions, approved)
    for item in executed:
        RECOVERY_ACTIONS.labels(action_type=item["action_type"], status=item["status"]).inc()

    activity.logger.info(
        "Approved recovery evaluated for execution",
        extra={
            "incident_id": approval.get("incident_id"),
            "workflow_id": approval.get("workflow_id"),
            "approval_id": approval.get("approval_id"),
            "action_count": len(actions),
            "executed_count": len(executed),
        },
    )
    if not executed:
        return {
            "status": "APPROVED_BUT_NOT_EXECUTABLE",
            "executed_actions": [],
            "execution_status": "NOT_EXECUTABLE",
            "message": (
                "The approved recovery actions are evidence-based manual instructions; "
                "no controlled execution adapter is registered, so no action was executed."
            ),
        }
    manual_count = len(approved) - len(executed)
    succeeded = all(item["status"] == "SUCCESS" for item in executed)
    message = f"{len(executed)} action(s) ran through execution adapters"
    if manual_count:
        message += f"; {manual_count} manual action(s) still need to be carried out by a person"
    return {
        "status": "EXECUTION_SUCCEEDED" if succeeded else "EXECUTION_FAILED",
        "executed_actions": executed,
        "execution_status": "SUCCESS" if succeeded else "FAILED",
        "message": message + ".",
    }


@activity.defn
async def verify_approved_recovery(payload: dict) -> dict:
    if payload.get("execution_status") != "SUCCESS" or not payload.get("executed_actions"):
        raise PermissionError("Recovery verification requires successful executed actions")
    activity.logger.info(
        "Recovery verification requested",
        extra={
            "incident_id": payload.get("incident_id"),
            "approval_id": payload.get("approval_id"),
        },
    )
    executed = [item for item in payload["executed_actions"] if isinstance(item, dict)]
    return await asyncio.to_thread(verify_actions, executed)
