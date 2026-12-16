from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import traceback
from threading import RLock
from typing import Any, Mapping, Protocol
from weakref import WeakValueDictionary

from sqlalchemy.orm import Session, object_session

from incident_agents.approval import action_set_hash
from incident_agents.report_store import get_report_payload, iter_report_payloads
from incident_agents.sdk import incident_category, make_incident_id

from incident_platform_api.core.logger import logger
from incident_platform_api.models.incident import IncidentAnalysis, IncidentApproval
from incident_platform_api.schemas.incident import (
    EnterpriseIncidentCreate,
    EnterpriseIncidentResponse,
    FrontendTelemetryEvent,
    IncidentAnalyzeRequest,
    IncidentApprovalResponse,
)


class MCPInvoker(Protocol):
    async def invoke_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any: ...


_ANALYSIS_LOCKS: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
_INCIDENT_CREATION_LOCK = RLock()


def incident_analysis_lock(incident_id: str) -> asyncio.Lock:
    return _ANALYSIS_LOCKS.setdefault(incident_id, asyncio.Lock())


class ApprovalNotFoundError(Exception):
    pass


class ApprovalStateError(Exception):
    pass


class ApprovalExpiredError(Exception):
    pass


class StaleApprovalError(Exception):
    pass


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _next_incident_id(
    db: Session,
    category: str,
    timestamp: datetime,
) -> str:
    prefix = make_incident_id(category, timestamp, "000").rsplit("-", 1)[0]
    existing = (
        db.query(IncidentAnalysis.incident_id)
        .filter(IncidentAnalysis.incident_id.like(f"{prefix}-%"))
        .all()
    )
    sequences = [
        int(value[0].rsplit("-", 1)[-1])
        for value in existing
        if value[0].rsplit("-", 1)[-1].isdigit()
    ]
    return f"{prefix}-{max(sequences, default=0) + 1:03d}"


def _correlation_context(metadata: dict[str, Any]) -> dict[str, str]:
    context = dict(metadata.get("request_context") or {})
    for key in (
        "event_id",
        "request_id",
        "trace_id",
        "correlation_id",
        "workflow_id",
        "run_id",
    ):
        value = metadata.get(key)
        if value:
            context.setdefault(key, value)
    return {key: str(value) for key, value in context.items() if value}


def _incident_deduplication_keys(
    *,
    timestamp: datetime,
    source: str,
    component: str | None,
    operation: str | None,
    message: str,
    metadata: dict[str, Any],
    evidence: list[dict[str, Any]],
    incident_id: str | None = None,
) -> set[str]:
    keys: set[str] = set()
    context = _correlation_context(metadata)
    if incident_id:
        keys.add(f"incident:{incident_id}")
    if context.get("event_id"):
        keys.add(f"event:{context['event_id']}")
    if context.get("request_id"):
        keys.add(f"request:{context['request_id']}")
    elif context.get("correlation_id"):
        keys.add(
            f"correlation:{context['correlation_id']}:{operation or ''}"
        )
    elif context.get("trace_id"):
        keys.add(f"trace:{context['trace_id']}:{operation or ''}")
    else:
        for key in ("workflow_id", "run_id"):
            if context.get(key):
                keys.add(f"{key}:{context[key]}:{operation or ''}")

    correlation_keys = {
        key for key in keys if not key.startswith("incident:")
    }
    if not correlation_keys:
        errors = [
            (item.get("metadata") or {}).get("error")
            for item in evidence
            if isinstance(item, dict)
        ]
        normalized_errors = [error for error in errors if isinstance(error, dict)]
        signature = {
            "incident_id": incident_id,
            "timestamp": _utc_datetime(timestamp).isoformat(),
            "source": source,
            "component": component,
            "operation": operation,
            "message": message,
            "errors": normalized_errors,
        }
        digest = hashlib.sha256(
            json.dumps(signature, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        keys.add(f"observation:{digest}")
    return keys


def _record_deduplication_keys(record: IncidentAnalysis) -> set[str]:
    metadata = dict(record.incident_metadata or {})
    stored = {
        str(value)
        for value in metadata.get("deduplication_keys", [])
        if value
    }
    return stored | _incident_deduplication_keys(
        timestamp=record.incident_timestamp,
        source=record.source,
        component=record.component,
        operation=record.operation,
        message=record.message,
        metadata=metadata,
        evidence=list(record.evidence or []),
        incident_id=record.incident_id,
    )


def _merge_incident_observation(
    db: Session,
    record: IncidentAnalysis,
    metadata: dict[str, Any],
    evidence: list[dict[str, Any]],
    deduplication_keys: set[str],
) -> IncidentAnalysis:
    merged_evidence = list(record.evidence or [])
    existing_evidence = {
        json.dumps(item, sort_keys=True, default=str)
        for item in merged_evidence
    }
    for item in evidence:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in existing_evidence:
            merged_evidence.append(item)
            existing_evidence.add(key)
    merged_metadata = dict(record.incident_metadata or {})
    for key, value in metadata.items():
        if key == "request_context" and isinstance(value, dict):
            merged_metadata[key] = {
                **dict(merged_metadata.get(key) or {}),
                **value,
            }
        elif key not in merged_metadata or merged_metadata[key] in (None, "", [], {}):
            merged_metadata[key] = value
    merged_metadata["deduplication_keys"] = sorted(
        _record_deduplication_keys(record) | deduplication_keys
    )
    record.evidence = merged_evidence
    record.incident_metadata = merged_metadata
    db.commit()
    db.refresh(record)
    setattr(record, "_incident_created", False)
    return record


def _find_duplicate_incident(
    db: Session,
    payload: EnterpriseIncidentCreate,
    deduplication_keys: set[str],
) -> IncidentAnalysis | None:
    if payload.incident_id:
        existing = get_incident(db, payload.incident_id)
        if existing is not None:
            comparable = {
                key
                for key in deduplication_keys
                if not key.startswith("incident:")
            }
            stored = {
                key
                for key in _record_deduplication_keys(existing)
                if not key.startswith("incident:")
            }
            return existing if comparable & stored else None
    anchor = _utc_datetime(payload.incident_timestamp)
    window = int(os.getenv("INCIDENT_CORRELATION_WINDOW_SECONDS", "300"))
    candidates = (
        db.query(IncidentAnalysis)
        .filter(
            IncidentAnalysis.incident_timestamp
            >= anchor - timedelta(seconds=window)
        )
        .filter(
            IncidentAnalysis.incident_timestamp
            <= anchor + timedelta(seconds=window)
        )
        .order_by(IncidentAnalysis.incident_timestamp.desc())
        .all()
    )
    incoming_event_keys = {
        key for key in deduplication_keys if key.startswith(("event:", "incident:"))
    }
    for candidate in candidates:
        candidate_keys = _record_deduplication_keys(candidate)
        if incoming_event_keys & candidate_keys:
            return candidate
        if candidate.source == payload.source and deduplication_keys & candidate_keys:
            return candidate
    return None


def incident_was_created(record: IncidentAnalysis) -> bool:
    return bool(getattr(record, "_incident_created", True))


def automatic_analysis_needed(record: IncidentAnalysis) -> bool:
    return record.report is None and record.status not in {
        "ANALYZING",
        "SUBMITTED",
        "PENDING_APPROVAL",
        "APPROVED",
        "EXECUTING",
        "VERIFYING",
        "RESOLVED",
        "REJECTED",
    }


def _create_incident(
    db: Session,
    payload: EnterpriseIncidentCreate,
) -> IncidentAnalysis:
    incident_metadata = dict(payload.metadata)
    for key in (
        "user_context",
        "request_context",
        "session_id",
        "request_id",
        "trace_id",
        "correlation_id",
        "page",
        "url",
    ):
        value = getattr(payload, key)
        if value:
            incident_metadata[key] = value

    category = incident_category(
        payload.source,
        payload.incident_type,
        incident_metadata,
    )
    incident_metadata.setdefault("category", category)
    deduplication_keys = _incident_deduplication_keys(
        timestamp=payload.incident_timestamp,
        source=payload.source,
        component=payload.component,
        operation=payload.operation,
        message=payload.message,
        metadata=incident_metadata,
        evidence=list(payload.evidence or []),
        incident_id=payload.incident_id,
    )
    duplicate = _find_duplicate_incident(
        db,
        payload,
        deduplication_keys,
    )
    if duplicate is not None:
        return _merge_incident_observation(
            db,
            duplicate,
            incident_metadata,
            list(payload.evidence or []),
            deduplication_keys,
        )
    incident_metadata["deduplication_keys"] = sorted(deduplication_keys)

    record = IncidentAnalysis(
        incident_id=payload.incident_id or _next_incident_id(
            db,
            category,
            payload.incident_timestamp,
        ),
        incident_timestamp=_utc_datetime(payload.incident_timestamp),
        environment=payload.environment,
        source=payload.source,
        component=payload.component,
        incident_type=payload.incident_type,
        severity=payload.severity,
        message=payload.message,
        operation=payload.operation,
        status="NEW",
        incident_metadata=incident_metadata,
        evidence=payload.evidence,
        logql=payload.logql,
        promql_queries=payload.promql_queries,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    setattr(record, "_incident_created", True)
    return record


def create_incident(
    db: Session,
    payload: EnterpriseIncidentCreate,
) -> IncidentAnalysis:
    with _INCIDENT_CREATION_LOCK:
        return _create_incident(db, payload)


def get_incident(db: Session, incident_id: str) -> IncidentAnalysis | None:
    return (
        db.query(IncidentAnalysis)
        .filter(IncidentAnalysis.incident_id == incident_id)
        .first()
    )


def _frontend_context(payload: FrontendTelemetryEvent) -> dict[str, str]:
    context = dict(payload.request_context or {})
    for key in ("request_id", "trace_id", "correlation_id"):
        value = getattr(payload, key)
        if value:
            context.setdefault(key, value)
    return {key: str(value) for key, value in context.items() if value}


def find_correlated_incident(
    db: Session,
    payload: FrontendTelemetryEvent,
    exclude_id: int | None = None,
) -> IncidentAnalysis | None:
    anchor = _utc_datetime(payload.timestamp)
    window = int(os.getenv("INCIDENT_CORRELATION_WINDOW_SECONDS", "300"))
    candidates = (
        db.query(IncidentAnalysis)
        .filter(IncidentAnalysis.status != "TELEMETRY")
        .filter(
            IncidentAnalysis.incident_timestamp
            >= anchor - timedelta(seconds=window)
        )
        .filter(IncidentAnalysis.incident_timestamp <= anchor + timedelta(seconds=window))
        .order_by(IncidentAnalysis.incident_timestamp.desc())
        .all()
    )
    incoming_context = _frontend_context(payload)
    for record in candidates:
        if exclude_id is not None and record.id == exclude_id:
            continue
        metadata = record.incident_metadata or {}
        stored_context = dict(metadata.get("request_context") or {})
        for key in ("request_id", "trace_id", "correlation_id"):
            if metadata.get(key):
                stored_context.setdefault(key, metadata[key])
        for key in ("request_id", "correlation_id", "trace_id"):
            incoming_value = incoming_context.get(key)
            if incoming_value:
                if incoming_value == str(stored_context.get(key) or ""):
                    return record
                break
    return None


def attach_frontend_event(
    db: Session,
    record: IncidentAnalysis,
    telemetry: IncidentAnalysis,
) -> IncidentAnalysis:
    evidence = list(record.evidence or [])
    existing_evidence = {
        json.dumps(item, sort_keys=True, default=str)
        for item in evidence
    }
    for item in telemetry.evidence or []:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in existing_evidence:
            evidence.append(item)
            existing_evidence.add(key)
    record.evidence = evidence
    metadata = dict(record.incident_metadata or {})
    related = list(metadata.get("related_frontend_event_ids") or [])
    telemetry_id = (telemetry.incident_metadata or {}).get("event_id")
    if telemetry_id and telemetry_id not in related:
        related.append(telemetry_id)
    metadata["related_frontend_event_ids"] = related
    metadata["deduplication_keys"] = sorted(
        _record_deduplication_keys(record)
        | _record_deduplication_keys(telemetry)
    )
    record.incident_metadata = metadata
    db.delete(telemetry)
    db.commit()
    db.refresh(record)
    return record


def list_incidents(db: Session, limit: int = 100) -> list[IncidentAnalysis]:
    ordered_ids = [
        incident_id
        for incident_id, in (
            db.query(IncidentAnalysis.id)
            .filter(IncidentAnalysis.status != "TELEMETRY")
            .order_by(
                IncidentAnalysis.incident_timestamp.desc(),
                IncidentAnalysis.id.desc(),
            )
            .limit(limit)
            .all()
        )
    ]
    if not ordered_ids:
        return []
    records = (
        db.query(IncidentAnalysis)
        .filter(IncidentAnalysis.id.in_(ordered_ids))
        .all()
    )
    by_id = {record.id: record for record in records}
    return [by_id[incident_id] for incident_id in ordered_ids if incident_id in by_id]


def get_incident_approval(
    db: Session,
    incident_id: str,
) -> IncidentApproval | None:
    return (
        db.query(IncidentApproval)
        .filter(IncidentApproval.incident_id == incident_id)
        .order_by(IncidentApproval.action_set_version.desc())
        .first()
    )


def sync_approval_from_report(
    db: Session,
    record: IncidentAnalysis,
    report: dict[str, Any],
) -> IncidentApproval | None:
    approval_data = report.get("approval")
    if not isinstance(approval_data, dict):
        return None
    actions = list(report.get("recommended_actions") or [])
    if action_set_hash(actions) != approval_data.get("action_set_hash"):
        raise ValueError("Saved report approval does not match its recovery action set")
    approval = (
        db.query(IncidentApproval)
        .filter(IncidentApproval.approval_id == approval_data["approval_id"])
        .first()
    )
    if approval is None:
        approval = IncidentApproval(
            approval_id=approval_data["approval_id"],
            incident_id=record.incident_id,
            workflow_id=approval_data["workflow_id"],
            action_set_version=approval_data["action_set_version"],
            action_set_hash=approval_data["action_set_hash"],
            status=approval_data["status"],
            recommended_actions=actions,
            approved_actions=list(report.get("approved_actions") or []),
            requested_at=_report_datetime(approval_data["requested_at"]),
            expires_at=_report_datetime(approval_data["expires_at"]),
            decided_at=(
                _report_datetime(approval_data["decided_at"])
                if approval_data.get("decided_at")
                else None
            ),
            decided_by=approval_data.get("decided_by"),
            rejection_reason=approval_data.get("rejection_reason"),
            execution_status=report.get("execution_status"),
            verification_status=(report.get("verification_result") or {}).get("status"),
            audit_events=[
                {
                    "event": "APPROVAL_REQUESTED",
                    "timestamp": approval_data["requested_at"],
                    "action_set_hash": approval_data["action_set_hash"],
                }
            ],
        )
        db.add(approval)
    else:
        previous_status = approval.status
        previous_execution = approval.execution_status
        previous_verification = approval.verification_status
        report_status = str(approval_data.get("status") or approval.status)
        if approval.status == "PENDING_APPROVAL" or report_status == approval.status:
            approval.status = report_status
        approval.approved_actions = list(report.get("approved_actions") or [])
        approval.execution_status = report.get("execution_status")
        verification = report.get("verification_result") or {}
        approval.verification_status = verification.get("status")
        audit_events = list(approval.audit_events or [])
        event_timestamp = datetime.now(timezone.utc).isoformat()
        if approval.status != previous_status:
            audit_events.append(
                {"event": approval.status, "timestamp": event_timestamp}
            )
        if approval.execution_status and approval.execution_status != previous_execution:
            audit_events.append(
                {
                    "event": f"EXECUTION_{approval.execution_status}",
                    "timestamp": event_timestamp,
                }
            )
        if approval.verification_status and approval.verification_status != previous_verification:
            audit_events.append(
                {
                    "event": f"VERIFICATION_{approval.verification_status}",
                    "timestamp": event_timestamp,
                }
            )
        approval.audit_events = audit_events
        if approval_data.get("decided_at"):
            approval.decided_at = _report_datetime(approval_data["decided_at"])
        approval.decided_by = approval_data.get("decided_by") or approval.decided_by
        approval.rejection_reason = (
            approval_data.get("rejection_reason") or approval.rejection_reason
        )
    if (
        approval.status != "PENDING_APPROVAL"
        and (report.get("approval") or {}).get("status") == "PENDING_APPROVAL"
    ):
        report = dict(report)
        report_approval = dict(report.get("approval") or {})
        report_approval.update(
            {
                "status": approval.status,
                "decided_at": (
                    approval.decided_at.isoformat() if approval.decided_at else None
                ),
                "decided_by": approval.decided_by,
                "rejection_reason": approval.rejection_reason,
            }
        )
        report["approval"] = report_approval
        report["status"] = approval.status
        report["approved_actions"] = list(approval.approved_actions or [])
    record.report = report
    record.workflow_id = approval.workflow_id
    record.status = str(report.get("status") or approval.status)
    db.commit()
    db.refresh(record)
    db.refresh(approval)
    return approval


def approval_response(approval: IncidentApproval) -> IncidentApprovalResponse:
    return IncidentApprovalResponse.model_validate(approval)


def decide_recovery(
    db: Session,
    record: IncidentAnalysis,
    *,
    decision: str,
    approval_id: str,
    action_set_version: int,
    expected_hash: str,
    approved_action_ids: list[str] | None,
    decided_by_user_id: int,
    decided_by: str,
    reason: str | None,
) -> tuple[IncidentApproval, bool]:
    approval = (
        db.query(IncidentApproval)
        .filter(IncidentApproval.incident_id == record.incident_id)
        .order_by(IncidentApproval.action_set_version.desc())
        .with_for_update()
        .first()
    )
    if approval is None:
        raise ApprovalNotFoundError("Approval record not found")
    if approval.approval_id != approval_id:
        raise StaleApprovalError("A newer recovery action set requires a new decision")
    if (
        approval.action_set_version != action_set_version
        or approval.action_set_hash != expected_hash
        or action_set_hash(list(approval.recommended_actions or [])) != expected_hash
    ):
        raise StaleApprovalError("Approval does not match the current recovery action set")

    normalized = decision.upper()
    target_status = "APPROVED" if normalized == "APPROVE" else "REJECTED"
    expected_ids = [
        str(action.get("action_id") or "")
        for action in approval.recommended_actions or []
    ]
    if normalized == "APPROVE" and approved_action_ids != expected_ids:
        raise StaleApprovalError("Approved actions do not match the reviewed action set")
    if approval.status == target_status:
        return approval, approval.signal_status != "SENT"
    if approval.status == "EXPIRED":
        raise ApprovalExpiredError("Approval window has expired")
    if approval.status != "PENDING_APPROVAL":
        raise ApprovalStateError(
            f"Approval is already {approval.status}; conflicting decisions are not allowed"
        )

    now = datetime.now(timezone.utc)
    expires_at = _utc_datetime(approval.expires_at)
    if now >= expires_at:
        approval.status = "EXPIRED"
        record.status = "EXPIRED"
        approval.audit_events = [
            *(approval.audit_events or []),
            {"event": "APPROVAL_EXPIRED", "timestamp": now.isoformat()},
        ]
        db.commit()
        raise ApprovalExpiredError("Approval window has expired")

    approval.status = target_status
    approval.approved_actions = expected_ids if normalized == "APPROVE" else []
    approval.decided_at = now
    approval.decided_by_user_id = decided_by_user_id
    approval.decided_by = decided_by
    approval.rejection_reason = reason if normalized == "REJECT" else None
    approval.signal_status = "PENDING"
    approval.audit_events = [
        *(approval.audit_events or []),
        {
            "event": target_status,
            "timestamp": now.isoformat(),
            "decided_by_user_id": decided_by_user_id,
            "action_set_hash": expected_hash,
        },
    ]
    record.status = target_status
    report = dict(record.report or {})
    if report:
        report["status"] = target_status
        report["approved_actions"] = list(approval.approved_actions or [])
        report_approval = dict(report.get("approval") or {})
        report_approval.update(
            {
                "status": target_status,
                "decided_at": now.isoformat().replace("+00:00", "Z"),
                "decided_by": decided_by,
                "rejection_reason": approval.rejection_reason,
            }
        )
        report["approval"] = report_approval
        record.report = report
    db.commit()
    db.refresh(approval)
    logger.info(
        "Incident recovery decision recorded",
        extra={
            "incident_id": record.incident_id,
            "workflow_id": approval.workflow_id,
            "approval_id": approval.approval_id,
            "decision": target_status,
        },
    )
    return approval, True


def mark_approval_signal(
    db: Session,
    approval: IncidentApproval,
    status: str,
) -> IncidentApproval:
    approval.signal_status = status
    db.commit()
    db.refresh(approval)
    return approval


def incident_response(record: IncidentAnalysis) -> EnterpriseIncidentResponse:
    response = EnterpriseIncidentResponse.model_validate(record)
    metadata = record.incident_metadata or {}
    response.category = str(metadata.get("category") or "Backend")
    timestamp = record.incident_timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    response.incident_date = timestamp.astimezone(timezone.utc).strftime("%d-%m-%Y")
    session = object_session(record)
    approval = get_incident_approval(session, record.incident_id) if session else None
    if approval is not None:
        response.approval = approval_response(approval)
    return response


def _report_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return _utc_datetime(value)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return _utc_datetime(parsed)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def saved_report_response(report: dict[str, Any]) -> EnterpriseIncidentResponse:
    evidence = list(report.get("evidence") or [])
    first_evidence = evidence[0] if evidence else {}
    evidence_metadata = first_evidence.get("metadata") or {}
    evidence_labels = first_evidence.get("labels") or {}
    environment = str(
        report.get("environment")
        or evidence_metadata.get("environment")
        or evidence_labels.get("environment")
        or "unknown"
    )
    timestamp = _report_datetime(report.get("incident_timestamp"))
    generated_at = _report_datetime(report.get("generated_at"))
    category = str(report.get("category") or "Backend")
    metadata = {
        "storage": "report_file",
        "category": category,
    }
    return EnterpriseIncidentResponse.model_validate(
        {
            "incident_id": str(report["incident_id"]),
            "incident_timestamp": timestamp,
            "environment": environment,
            "source": str(report.get("source") or "external-enterprise-application"),
            "component": report.get("component"),
            "incident_type": str(report.get("incident_type") or "unknown"),
            "category": category,
            "incident_date": str(report.get("incident_date") or timestamp.strftime("%d-%m-%Y")),
            "severity": str(report.get("severity") or "UNKNOWN"),
            "message": str(
                report.get("error_message")
                or report.get("summary")
                or report.get("raw_error")
                or report.get("incident_type")
                or "Incident report"
            ),
            "operation": report.get("error_endpoint"),
            "status": str(report.get("status") or "COMPLETED"),
            "incident_metadata": metadata,
            "evidence": evidence,
            "report": report,
            "workflow_id": report.get("workflow_id"),
            "error": None,
            "created_at": generated_at,
            "updated_at": generated_at,
        }
    )


def ensure_incident_for_report(
    db: Session,
    report: dict[str, Any],
) -> IncidentAnalysis:
    incident_id = str(report["incident_id"])
    record = get_incident(db, incident_id)
    if record is None:
        response = saved_report_response(report)
        record = IncidentAnalysis(
            incident_id=incident_id,
            incident_timestamp=response.incident_timestamp,
            environment=response.environment,
            source=response.source,
            application_id=(
                str(report.get("application_id")).strip()
                if report.get("application_id")
                else None
            ),
            component=response.component,
            incident_type=response.incident_type,
            severity=response.severity,
            message=response.message,
            operation=response.operation,
            status=response.status,
            incident_metadata={"category": response.category, "storage": "report_file"},
            evidence=response.evidence,
            report=report,
            workflow_id=response.workflow_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
    if isinstance(report.get("approval"), dict):
        sync_approval_from_report(db, record, report)
    return record


def get_saved_report(incident_id: str) -> dict[str, Any] | None:
    return get_report_payload(incident_id)


def list_saved_report_responses(limit: int = 100) -> list[EnterpriseIncidentResponse]:
    reports: list[EnterpriseIncidentResponse] = []
    for report in iter_report_payloads(limit=limit):
        try:
            if report.get("incident_id"):
                reports.append(saved_report_response(report))
        except (KeyError, TypeError, ValueError):
            continue
    reports.sort(key=lambda item: item.incident_timestamp, reverse=True)
    return reports[:limit]


def _event_payload(record: IncidentAnalysis) -> dict[str, Any]:
    timestamp = _utc_datetime(record.incident_timestamp)
    metadata = dict(record.incident_metadata or {})
    metadata.setdefault("environment", record.environment)
    if record.operation:
        metadata.setdefault("operation", record.operation)
    if record.application_id:
        # The operator token is trusted to keep the owning application.
        metadata["application_id"] = record.application_id
    return {
        "incident_id": record.incident_id,
        "incident_timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "source": record.source,
        "event_type": record.incident_type,
        "component": record.component,
        "severity": record.severity,
        "message": record.message,
        "metadata": metadata,
    }


def _extend_unique_evidence(
    evidence: list[dict[str, Any]],
    items: list[dict[str, Any]],
) -> None:
    existing = {
        json.dumps(item, sort_keys=True, default=str)
        for item in evidence
    }
    for item in items:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in existing:
            evidence.append(item)
            existing.add(key)


def _record_request_context(record: IncidentAnalysis) -> dict[str, Any]:
    metadata = record.incident_metadata or {}
    context = dict(metadata.get("request_context") or {})
    for key in ("request_id", "trace_id", "correlation_id"):
        if metadata.get(key):
            context.setdefault(key, metadata[key])
    return context


def _component_logql(
    component: str | None,
    request_context: Mapping[str, Any] | None = None,
) -> str:
    if component:
        application = (
            "mysql"
            if component.strip().lower() in {"database", "mysql", "sql"}
            else component
        )
        query = f"{{application={json.dumps(application)}}}"
    else:
        query = '{job=~".+"}'

    context = request_context or {}
    correlation_value = next(
        (
            context.get(key)
            for key in ("request_id", "trace_id", "correlation_id")
            if context.get(key)
        ),
        None,
    )
    if correlation_value:
        query += f" |= {json.dumps(str(correlation_value))}"
    return query


async def analyze_incident(
    db: Session,
    record: IncidentAnalysis,
    client: MCPInvoker,
    request: IncidentAnalyzeRequest | None = None,
) -> IncidentAnalysis:
    override = request or IncidentAnalyzeRequest()
    evidence = list(
        (record.evidence if override.evidence is None else override.evidence)
        or []
    )
    logql = (
        override.logql
        or record.logql
        or _component_logql(record.component, _record_request_context(record))
    )
    promql_queries = (
        record.promql_queries
        if override.promql_queries is None
        else override.promql_queries
    )
    event = _event_payload(record)

    record.status = "ANALYZING"
    record.error = None
    db.commit()
    try:
        collected = await client.invoke_tool(
            "collect_incident_evidence",
            {
                "event": event,
                "logql": logql,
                "promql_queries": promql_queries or [],
            },
        )
        if not isinstance(collected, dict):
            raise ValueError(
                "MCP collect_incident_evidence returned an invalid result"
            )
        collected_items = list(
            collected.get("bundle", {}).get("items", [])
        )
        _extend_unique_evidence(evidence, collected_items)

        category = incident_category(
            record.source,
            record.incident_type,
            record.incident_metadata or {},
        )
        github_incident = (
            category.casefold() == "github"
            or "github" in record.source.casefold()
            or "github" in record.incident_type.casefold()
        )
        if override.include_github or github_incident:
            try:
                github = await client.invoke_tool(
                    "collect_github_evidence",
                    {
                        "event": event,
                        "window_minutes": override.github_window_minutes,
                        "max_commits": override.github_max_commits,
                    },
                )
                if isinstance(github, dict):
                    _extend_unique_evidence(
                        evidence,
                        list(github.get("items", [])),
                    )
            except Exception as exc:
                evidence.append(
                    {
                        "source": "github",
                        "timestamp": event["incident_timestamp"],
                        "message": str(exc),
                        "component": record.component,
                        "kind": "collector_error",
                        "metadata": {
                            "collector": "github",
                            "collector_error": str(exc),
                        },
                    }
                )

        record.evidence = evidence
        previous_approval = get_incident_approval(db, record.incident_id)
        arguments: dict[str, Any] = {
            "event": event,
            "evidence": {"items": evidence},
            "logql": logql,
            "promql_queries": promql_queries or [],
            "action_set_version": (
                previous_approval.action_set_version + 1
                if previous_approval is not None
                else 1
            ),
        }
        report = await client.invoke_tool("analyze_incident", arguments)
        if isinstance(report, dict) and set(report) == {"result"}:
            report = report["result"]
        if not isinstance(report, dict):
            raise ValueError("MCP analyze_incident returned an invalid result")
        record.report = report
        record.status = str(report.get("status") or "COMPLETED")
        record.component = report.get("component") or record.component
        record.incident_type = report.get("incident_type") or record.incident_type
        record.severity = report.get("severity") or record.severity
        if isinstance(report.get("approval"), dict):
            sync_approval_from_report(db, record, report)
    except Exception as exc:
        record.status = "FAILED"
        record.error = str(exc)
        db.commit()
        raise
    db.commit()
    db.refresh(record)
    return record


async def submit_incident(
    db: Session,
    record: IncidentAnalysis,
    client: MCPInvoker,
) -> IncidentAnalysis:
    previous_approval = get_incident_approval(db, record.incident_id)
    arguments: dict[str, Any] = {
        "event": _event_payload(record),
        "logql": record.logql or _component_logql(
            record.component,
            _record_request_context(record),
        ),
        "promql_queries": record.promql_queries or [],
        "action_set_version": (
            previous_approval.action_set_version + 1
            if previous_approval is not None
            else 1
        ),
    }
    if record.evidence:
        arguments["evidence"] = {"items": record.evidence}
    result = await client.invoke_tool("submit_incident_analysis", arguments)
    if not isinstance(result, dict):
        raise ValueError("MCP submit_incident_analysis returned an invalid result")
    record.workflow_id = result.get("workflow_id")
    record.status = str(result.get("status") or "SUBMITTED")
    db.commit()
    db.refresh(record)
    return record


def create_frontend_incident(
    db: Session,
    payload: FrontendTelemetryEvent,
) -> IncidentAnalysis:
    component = payload.component or payload.application
    details = payload.model_dump(
        mode="json",
        exclude_none=True,
        exclude={"metadata"},
    )
    is_performance = (
        payload.event_type.startswith("performance")
        or payload.event_type == "web_vital"
    )
    incident_metadata = dict(payload.metadata)
    for key in (
        "user_context",
        "request_context",
        "session_id",
        "request_id",
        "trace_id",
        "correlation_id",
        "page",
        "url",
        "http_status",
    ):
        value = getattr(payload, key)
        if value:
            incident_metadata[key] = value
    if payload.event_id:
        incident_metadata["event_id"] = payload.event_id
    evidence_metadata = {**details, **payload.metadata}
    if not is_performance:
        error = {
            "type": payload.exception_name or payload.event_type,
            "message": payload.message,
            "file": payload.file,
            "line": payload.line,
            "function": payload.function,
            "code": payload.code,
            "layer": "frontend",
            "endpoint": payload.url,
        }
        normalized_error = {
            key: value for key, value in error.items() if value is not None
        }
        evidence_metadata["error"] = normalized_error
        incident_metadata["error"] = normalized_error
    else:
        incident_metadata["metric"] = details
    evidence = {
        "source": "frontend",
        "timestamp": _utc_datetime(payload.timestamp).isoformat().replace(
            "+00:00", "Z"
        ),
        "message": (
            f"{payload.event_type}: "
            f"{payload.stack or payload.component_stack or payload.message}"
        ),
        "component": component,
        "kind": "metric" if is_performance else "error",
        "labels": {
            "application": payload.application,
            "service": component,
            "environment": payload.environment,
            "event_type": payload.event_type,
        },
        "metadata": evidence_metadata,
        "value": payload.duration_ms,
    }
    category = incident_category(payload.source, payload.event_type, incident_metadata)
    if (
        payload.event_type.lower() in {"api_failure", "fetch_error"}
        and payload.http_status is not None
        and payload.http_status >= 500
    ):
        category = "Backend"
    incident_metadata["category"] = category
    incident = EnterpriseIncidentCreate(
        incident_timestamp=payload.timestamp,
        environment=payload.environment,
        source=payload.source,
        component=component,
        incident_type=payload.event_type,
        severity=payload.severity,
        message=payload.message,
        operation=payload.operation or payload.route,
        metadata=incident_metadata,
        evidence=[evidence],
    )
    return create_incident(db, incident)


def _exception_candidates(
    exc: BaseException,
    seen: set[int] | None = None,
) -> list[BaseException]:
    visited = seen if seen is not None else set()
    if id(exc) in visited:
        return []
    visited.add(id(exc))
    candidates: list[BaseException] = []
    nested = getattr(exc, "exceptions", None)
    if isinstance(nested, tuple):
        for child in nested:
            if isinstance(child, BaseException):
                candidates.extend(_exception_candidates(child, visited))
    cause = exc.__cause__ or exc.__context__
    if isinstance(cause, BaseException) and cause is not exc:
        candidates.extend(_exception_candidates(cause, visited))
    candidates.append(exc)
    return candidates


def _application_frame(
    frames: list[traceback.FrameSummary],
) -> traceback.FrameSummary | None:
    framework_markers = (
        "site-packages",
        "/usr/lib/",
        "/usr/local/lib/",
    )
    for frame in reversed(frames):
        normalized = frame.filename.replace("\\", "/")
        if not any(marker in normalized for marker in framework_markers):
            return frame
    return None


def create_runtime_incident(
    db: Session,
    exc: BaseException,
    *,
    service: str,
    environment: str,
    operation: str | None = None,
    metadata: dict[str, Any] | None = None,
    http_status: int | None = None,
) -> IncidentAnalysis:
    timestamp = datetime.now(timezone.utc)
    causal_exception = exc
    frame = None
    extracted_frames: list[dict[str, Any]] = []
    for candidate in _exception_candidates(exc):
        candidate_frames = traceback.extract_tb(candidate.__traceback__)
        extracted_frames.extend(
            {
                "file": candidate_frame.filename,
                "line": candidate_frame.lineno,
                "function": candidate_frame.name,
                "code": candidate_frame.line,
                "exception_type": type(candidate).__name__,
            }
            for candidate_frame in candidate_frames
        )
        candidate_frame = _application_frame(candidate_frames)
        if candidate_frame is not None and frame is None:
            causal_exception = candidate
            frame = candidate_frame
    if frame is None:
        frames = traceback.extract_tb(exc.__traceback__)
        frame = frames[-1] if frames else None
    raw_traceback = "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )
    status_code = http_status
    if status_code is None and hasattr(exc, "status_code"):
        status_code = exc.status_code
    error = {
        "type": type(causal_exception).__name__,
        "message": str(causal_exception),
        "file": frame.filename if frame else None,
        "line": frame.lineno if frame else None,
        "function": frame.name if frame else None,
        "code": frame.line if frame else None,
        "layer": "application",
        "endpoint": operation,
        "http_status": status_code or 500,
    }
    error = {key: value for key, value in error.items() if value is not None}
    evidence = {
        "source": "application",
        "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "message": raw_traceback,
        "component": service,
        "kind": "traceback",
        "labels": {
            "service": service,
            "environment": environment,
        },
        "metadata": {
            "error": error,
            "traceback_frames": extracted_frames,
            **(metadata or {}),
        },
    }
    payload = EnterpriseIncidentCreate(
        incident_timestamp=timestamp,
        environment=environment,
        source=service,
        component=service,
        incident_type=type(causal_exception).__name__,
        severity="HIGH",
        message=str(causal_exception),
        operation=operation,
        metadata=metadata or {},
        evidence=[evidence],
    )
    return create_incident(db, payload)
