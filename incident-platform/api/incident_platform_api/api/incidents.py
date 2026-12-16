from __future__ import annotations

import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from incident_platform_api.api.auth import require_approver, require_viewer
from incident_platform_api.core.database import get_db
from incident_platform_api.models.operator import User
from incident_platform_api.schemas.incident import (
    EnterpriseIncidentCreate,
    EnterpriseIncidentResponse,
    FrontendTelemetryEvent,
    FrontendTelemetryResponse,
    IncidentAnalyzeRequest,
    IncidentApprovalResponse,
    RecoveryDecisionRequest,
    RecoveryDecisionResponse,
    RuntimeFailureRequest,
)
from incident_platform_api.services.incident_analysis import (
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalStateError,
    StaleApprovalError,
    analyze_incident,
    approval_response,
    automatic_analysis_needed,
    attach_frontend_event,
    create_frontend_incident,
    create_incident,
    decide_recovery,
    ensure_incident_for_report,
    find_correlated_incident,
    get_incident,
    get_incident_approval,
    get_saved_report,
    incident_analysis_lock,
    incident_response,
    incident_was_created,
    list_incidents,
    mark_approval_signal,
    list_saved_report_responses,
    saved_report_response,
    submit_incident,
)
from incident_agents.temporal.client import signal_recovery_approval

from incident_platform_api.services.telemetry_access import authorize_telemetry
from incident_platform_api.services.mcp_client import (
    MCPClient,
    MCPClientError,
    MCPConnectionError,
    MCPTimeoutError,
)


router = APIRouter(prefix="/api", tags=["Enterprise Incidents"])
STATIC_DIRECTORY = Path(__file__).resolve().parents[1] / "static"


def get_mcp_client() -> MCPClient:
    return MCPClient()


async def _close_client(client: MCPClient) -> None:
    if not client.is_connected:
        return
    try:
        await client.close()
    except MCPClientError:
        return


def _mcp_http_error(exc: MCPClientError) -> HTTPException:
    if isinstance(exc, MCPTimeoutError):
        return HTTPException(status_code=504, detail=str(exc))
    if isinstance(exc, MCPConnectionError):
        return HTTPException(status_code=503, detail=str(exc))
    return HTTPException(status_code=502, detail=str(exc))


def _is_frontend_incident_candidate(event_type: str) -> bool:
    normalized = event_type.strip().lower()
    if normalized.startswith("performance_") or normalized == "web_vital":
        return False
    return any(
        marker in normalized
        for marker in ("error", "exception", "rejection", "failure", "timeout", "crash", "resource")
    )


@router.get("/dashboard", include_in_schema=False)
def incident_dashboard() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "incident-dashboard.html")


@router.get("/mcp/tools")
async def discover_mcp_tools(
    client: MCPClient = Depends(get_mcp_client),
    _: User = Depends(require_viewer),
) -> list[dict]:
    try:
        tools = await client.discover_tools()
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.input_schema,
                "output_schema": tool.output_schema,
            }
            for tool in tools
        ]
    except MCPClientError as exc:
        raise _mcp_http_error(exc) from None
    finally:
        await _close_client(client)


@router.post("/demo/runtime-error")
async def trigger_runtime_failure(payload: RuntimeFailureRequest) -> None:
    enabled = os.getenv("ENABLE_TEST_FAILURE", "false").strip().lower()
    if enabled != "true":
        raise HTTPException(status_code=404, detail="Runtime failure demo is disabled")
    error = RuntimeError(payload.message)
    setattr(error, "incident_component", payload.service)
    setattr(error, "incident_environment", payload.environment)
    setattr(error, "incident_operation", payload.operation)
    setattr(error, "incident_metadata", payload.metadata)
    raise error


@router.post(
    "/incidents",
    response_model=EnterpriseIncidentResponse,
    status_code=201,
)
def create_enterprise_incident(
    payload: EnterpriseIncidentCreate,
    db: Session = Depends(get_db),
    _: User = Depends(require_approver),
) -> EnterpriseIncidentResponse:
    try:
        record = create_incident(db, payload)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Incident ID already exists") from None
    return incident_response(record)


@router.get("/incidents", response_model=list[EnterpriseIncidentResponse])
def get_enterprise_incidents(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
) -> list[EnterpriseIncidentResponse]:
    database_items = [incident_response(item) for item in list_incidents(db, limit)]
    by_id = {item.incident_id: item for item in database_items}
    for item in list_saved_report_responses(limit):
        by_id.setdefault(item.incident_id, item)
    return sorted(
        by_id.values(),
        key=lambda item: item.incident_timestamp.isoformat(),
        reverse=True,
    )[:limit]


@router.get(
    "/incidents/{incident_id}",
    response_model=EnterpriseIncidentResponse,
)
def get_enterprise_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
) -> EnterpriseIncidentResponse:
    record = get_incident(db, incident_id)
    report = get_saved_report(incident_id)
    if report is not None:
        record = ensure_incident_for_report(db, report)
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_response(record)


@router.get("/incidents/{incident_id}/report")
def get_enterprise_incident_report(
    incident_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
) -> dict:
    record = get_incident(db, incident_id)
    report = get_saved_report(incident_id)
    if report is not None:
        record = ensure_incident_for_report(db, report)
        return record.report
    if record is not None and record.report is not None:
        return record.report
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    raise HTTPException(status_code=404, detail="Incident report is not available")


@router.post(
    "/incidents/{incident_id}/analyze",
    response_model=EnterpriseIncidentResponse,
)
async def analyze_enterprise_incident(
    incident_id: str,
    payload: IncidentAnalyzeRequest | None = None,
    db: Session = Depends(get_db),
    client: MCPClient = Depends(get_mcp_client),
    _: User = Depends(require_approver),
) -> EnterpriseIncidentResponse:
    record = get_incident(db, incident_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if record.status in {
        "PENDING_APPROVAL",
        "APPROVED",
        "EXECUTING",
        "VERIFYING",
    }:
        raise HTTPException(
            status_code=409,
            detail="Incident already has an active recovery approval workflow",
        )
    try:
        async with incident_analysis_lock(record.incident_id):
            record = await analyze_incident(db, record, client, payload)
    except MCPClientError as exc:
        raise _mcp_http_error(exc) from None
    except Exception:
        raise HTTPException(status_code=502, detail="Incident analysis failed") from None
    finally:
        await _close_client(client)
    return incident_response(record)


@router.post(
    "/incidents/{incident_id}/submit",
    response_model=EnterpriseIncidentResponse,
)
async def submit_enterprise_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    client: MCPClient = Depends(get_mcp_client),
    _: User = Depends(require_approver),
) -> EnterpriseIncidentResponse:
    record = get_incident(db, incident_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    try:
        record = await submit_incident(db, record, client)
    except MCPClientError as exc:
        raise _mcp_http_error(exc) from None
    except Exception:
        raise HTTPException(status_code=502, detail="Incident submission failed") from None
    finally:
        await _close_client(client)
    return incident_response(record)


async def _apply_recovery_decision(
    incident_id: str,
    payload: RecoveryDecisionRequest,
    decision: str,
    db: Session,
    user: User,
) -> RecoveryDecisionResponse:
    record = get_incident(db, incident_id)
    report = get_saved_report(incident_id)
    if report is not None:
        record = ensure_incident_for_report(db, report)
    if record is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    try:
        approval, should_signal = decide_recovery(
            db,
            record,
            decision=decision,
            approval_id=payload.approval_id,
            action_set_version=payload.action_set_version,
            expected_hash=payload.action_set_hash,
            approved_action_ids=(
                payload.approved_action_ids if decision == "APPROVE" else None
            ),
            decided_by_user_id=user.id,
            decided_by=user.email,
            reason=payload.reason,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except StaleApprovalError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ApprovalStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    if should_signal:
        signal_payload = {
            "approval_id": approval.approval_id,
            "decision": decision,
            "action_set_version": approval.action_set_version,
            "action_set_hash": approval.action_set_hash,
            "approved_action_ids": list(approval.approved_actions or []),
            "decided_by": user.email,
            "reason": approval.rejection_reason,
        }
        try:
            await signal_recovery_approval(approval.workflow_id, signal_payload)
        except Exception as exc:
            mark_approval_signal(db, approval, "FAILED")
            raise HTTPException(
                status_code=503,
                detail="Decision was recorded but Temporal signaling failed; retry the same decision",
            ) from exc
        approval = mark_approval_signal(db, approval, "SENT")
    db.refresh(record)
    return RecoveryDecisionResponse(
        incident_id=incident_id,
        status=record.status,
        approval_status=approval.status,
        approval=approval_response(approval),
    )


@router.get(
    "/incidents/{incident_id}/approval",
    response_model=IncidentApprovalResponse,
    responses={404: {"description": "Incident or approval not found"}},
)
def get_recovery_approval(
    incident_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
) -> IncidentApprovalResponse:
    record = get_incident(db, incident_id)
    report = get_saved_report(incident_id)
    if report is not None:
        record = ensure_incident_for_report(db, report)
    approval = get_incident_approval(db, incident_id) if record is not None else None
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    return approval_response(approval)


@router.post(
    "/incidents/{incident_id}/approve",
    response_model=RecoveryDecisionResponse,
    summary="Approve exact incident recovery actions",
    description=(
        "Atomically approves a PENDING_APPROVAL checkpoint and signals its "
        "Temporal workflow. Repeated identical approval is idempotent."
    ),
    responses={
        401: {"description": "Authentication required"},
        403: {"description": "The approver role is required"},
        404: {"description": "Incident or approval not found"},
        409: {"description": "Approval already completed with another state"},
        410: {"description": "Approval expired"},
        422: {"description": "Action-set identity is stale or invalid"},
        503: {"description": "Temporal signal delivery failed"},
    },
)
async def approve_recovery(
    incident_id: str,
    payload: RecoveryDecisionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_approver),
) -> RecoveryDecisionResponse:
    return await _apply_recovery_decision(
        incident_id,
        payload,
        "APPROVE",
        db,
        user,
    )


@router.post(
    "/incidents/{incident_id}/reject",
    response_model=RecoveryDecisionResponse,
    summary="Reject incident recovery actions",
    description=(
        "Atomically rejects a PENDING_APPROVAL checkpoint, records the reason, "
        "and signals Temporal to skip all recovery execution."
    ),
    responses={
        401: {"description": "Authentication required"},
        403: {"description": "The approver role is required"},
        404: {"description": "Incident or approval not found"},
        409: {"description": "Approval already completed with another state"},
        410: {"description": "Approval expired"},
        422: {"description": "Action-set identity is stale or invalid"},
        503: {"description": "Temporal signal delivery failed"},
    },
)
async def reject_recovery(
    incident_id: str,
    payload: RecoveryDecisionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_approver),
) -> RecoveryDecisionResponse:
    if not payload.reason or not payload.reason.strip():
        raise HTTPException(status_code=422, detail="Rejection reason is required")
    return await _apply_recovery_decision(
        incident_id,
        payload,
        "REJECT",
        db,
        user,
    )


@router.post(
    "/telemetry/frontend",
    response_model=FrontendTelemetryResponse,
    status_code=202,
)
async def ingest_frontend_telemetry(
    payload: FrontendTelemetryEvent,
    request: Request,
    analyze: bool | None = Query(default=None),
    db: Session = Depends(get_db),
    client: MCPClient = Depends(get_mcp_client),
) -> FrontendTelemetryResponse:
    owner = authorize_telemetry(request)
    should_analyze = (
        analyze
        if analyze is not None
        else _is_frontend_incident_candidate(payload.event_type)
    )
    try:
        record = create_frontend_incident(db, payload)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Telemetry event ID already exists") from None
    if owner is not None and not record.application_id:
        record.application_id = owner.id
        db.commit()
        db.refresh(record)

    existing = (
        find_correlated_incident(db, payload, exclude_id=record.id)
        if should_analyze
        else None
    )
    lock = incident_analysis_lock((existing or record).incident_id) if should_analyze else None
    if lock is not None:
        await lock.acquire()
    try:
        if existing is not None and existing.id != record.id:
            db.refresh(existing)
            record = attach_frontend_event(db, existing, record)

        analyzed = False
        if should_analyze:
            try:
                db.refresh(record)
                if automatic_analysis_needed(record):
                    record = await analyze_incident(db, record, client)
                    analyzed = True
            except Exception:
                db.refresh(record)
            finally:
                await _close_client(client)
        elif incident_was_created(record):
            record.status = "TELEMETRY"
            db.commit()
            db.refresh(record)
        return FrontendTelemetryResponse(
            incident=incident_response(record),
            analyzed=analyzed,
        )
    finally:
        if lock is not None:
            lock.release()
