"""Read-only incident view for external application owners (``/my-incidents``).

Internet-facing. Sign-in is an emailed single-use link; the resulting session
token travels as ``Authorization: Bearer`` from the page's sessionStorage. A
session can read only the applications whose approved access request belongs
to the signed-in, verified email — checked on every call.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from incident_agents.app_identity import ApplicationAccessError
from incident_agents.report_store import get_report, list_reports
from incident_platform_api.api.public_onboarding import _client_ip, _rate_limit
from incident_platform_api.core.database import get_db
from incident_platform_api.core.logger import logger
from incident_platform_api.mailer import public_base_url, public_mcp_url, send_email, smtp_configured
from incident_platform_api.models.viewer import ViewerSession
from incident_platform_api.services import token_reissue, viewer_access
from incident_platform_api.services.viewer_access import ViewerAuthError

router = APIRouter(prefix="/api/viewer", tags=["Application Incident Viewer"])

MAX_LINK_REQUESTS_PER_IP_PER_HOUR = 10
MAX_LINK_REQUESTS_PER_EMAIL_PER_HOUR = 5
MAX_SIGN_INS_PER_IP_PER_HOUR = 30
MAX_REISSUES_PER_IP_PER_HOUR = 10

LINK_SENT_MESSAGE = (
    "If this email owns an approved application, a sign-in link is on its way. "
    "It works once and expires in a few minutes."
)

_bearer = HTTPBearer(auto_error=False)


def _unauthorized(exc: Exception) -> HTTPException:
    return HTTPException(status_code=401, detail=str(exc), headers={"WWW-Authenticate": "Bearer"})


def current_viewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> ViewerSession:
    try:
        return viewer_access.authenticate(db, credentials.credentials if credentials else None)
    except ViewerAuthError as exc:
        raise _unauthorized(exc) from None


def _application(db: Session, viewer: ViewerSession, application_id: str) -> dict:
    try:
        return viewer_access.application_for(db, viewer, application_id)
    except ViewerAuthError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


class SignInLinkRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class SignInRequest(BaseModel):
    token: str = Field(min_length=10, max_length=200)


@router.post("/sign-in-link", status_code=202)
def request_sign_in_link(payload: SignInLinkRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    """Email a single-use sign-in link. The response never reveals whether the email is known."""
    email = viewer_access.normalize_email(payload.email)
    _rate_limit(_client_ip(request), MAX_LINK_REQUESTS_PER_IP_PER_HOUR, "viewer-link-ip")
    _rate_limit(email, MAX_LINK_REQUESTS_PER_EMAIL_PER_HOUR, "viewer-link-email")
    raw = viewer_access.create_sign_in_link(db, email)
    response: dict = {"status": "sent", "message": LINK_SENT_MESSAGE}
    if raw is None:
        logger.info("Viewer sign-in requested for an email without applications")
        return response
    link = f"{public_base_url()}/my-incidents/sign-in/{raw}"
    minutes = int(viewer_access.link_ttl().total_seconds() // 60)
    sent = send_email(
        email,
        "Your Incident Platform sign-in link",
        "Hello,\n\n"
        "Open this link to view your application's incidents on the Incident Platform:\n\n"
        f"    {link}\n\n"
        f"It works once and expires in {minutes} minutes.\n"
        "If you did not ask for this, ignore this message; nobody can sign in without the link.\n",
    )
    if not sent and not smtp_configured():
        # Local development: without SMTP there is no other way to reach the link.
        response["dev_sign_in_link"] = link
    return response


@router.post("/sessions")
def sign_in(payload: SignInRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    """Exchange the emailed link for a read-only session (POST, so mail scanners cannot burn links)."""
    _rate_limit(_client_ip(request), MAX_SIGN_INS_PER_IP_PER_HOUR, "viewer-sign-in")
    try:
        raw, session = viewer_access.consume_sign_in_link(db, payload.token)
    except ViewerAuthError as exc:
        raise _unauthorized(exc) from None
    logger.info("Viewer signed in", extra={"viewer_session_id": session.id})
    return {
        "access_token": raw,
        "token_type": "bearer",
        "expires_at": session.expires_at.isoformat() + "Z",
        "email": session.email,
    }


@router.get("/me")
def me(viewer: ViewerSession = Depends(current_viewer), db: Session = Depends(get_db)) -> dict:
    return {
        "email": viewer.email,
        "expires_at": viewer.expires_at.isoformat() + "Z",
        "applications": viewer_access.owned_applications(db, viewer.email),
    }


@router.post("/sign-out")
def sign_out(viewer: ViewerSession = Depends(current_viewer), db: Session = Depends(get_db)) -> dict:
    viewer_access.revoke(db, viewer)
    return {"status": "signed_out"}


@router.get("/applications/{application_id}/incidents")
def list_application_incidents(
    application_id: str,
    search: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=64),
    severity: str | None = Query(default=None, max_length=32),
    created_after: str | None = Query(default=None, max_length=40),
    created_before: str | None = Query(default=None, max_length=40),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    viewer: ViewerSession = Depends(current_viewer),
    db: Session = Depends(get_db),
) -> dict:
    application = _application(db, viewer, application_id)
    items = list_reports(
        limit=limit,
        offset=offset,
        search=search,
        status=status,
        severity=severity,
        created_after=created_after,
        created_before=created_before,
        application=viewer_access.identity_for(application),
    )
    current = viewer_access.lifecycle_statuses(db, [item["incident_id"] for item in items])
    keep = ("incident_id", "status", "summary", "severity", "component", "incident_type", "generated_at", "occurrence_count")
    incidents = [
        {**{key: item.get(key) for key in keep}, "status": current.get(item["incident_id"], item.get("status"))}
        for item in items
    ]
    return {"application": application, "incidents": incidents}


@router.get("/applications/{application_id}/incidents/{incident_id}")
def get_application_incident(
    application_id: str,
    incident_id: str,
    viewer: ViewerSession = Depends(current_viewer),
    db: Session = Depends(get_db),
) -> dict:
    application = _application(db, viewer, application_id)
    try:
        report = get_report(incident_id, application=viewer_access.identity_for(application))
    except (ApplicationAccessError, ValueError):
        report = None
    if report is None:
        # Same answer for "missing" and "someone else's" — no cross-application probing.
        raise HTTPException(status_code=404, detail="Incident not found")
    payload = viewer_access.viewer_report(report.model_dump(mode="json"))
    payload["status"] = viewer_access.lifecycle_statuses(db, [incident_id]).get(incident_id, payload.get("status"))
    return {
        "application": application,
        "report": payload,
        "approval": viewer_access.approval_outcome(db, incident_id),
    }


@router.get("/applications/{application_id}/credentials")
def application_credentials(
    application_id: str,
    viewer: ViewerSession = Depends(current_viewer),
    db: Session = Depends(get_db),
) -> dict:
    """Connection details and token lifecycle for the owner. Never returns token values or hashes."""
    application = _application(db, viewer, application_id)
    registered = viewer_access.registered_application(db, application_id)
    return {
        "application": {**application, "permissions": registered["permissions"]},
        "mcp_url": public_mcp_url(),
        "tokens": token_reissue.token_summary(db, application_id),
        "reissues": token_reissue.history(db, application_id),
        "policy": token_reissue.policy(db, application),
    }


@router.post("/applications/{application_id}/token-reissues", status_code=202)
def request_token_reissue(
    application_id: str,
    request: Request,
    viewer: ViewerSession = Depends(current_viewer),
    db: Session = Depends(get_db),
) -> dict:
    """Email the owner a single-use link that creates a replacement token when revealed."""
    _rate_limit(_client_ip(request), MAX_REISSUES_PER_IP_PER_HOUR, "viewer-reissue")
    application = _application(db, viewer, application_id)
    try:
        result = token_reissue.request_reissue(
            db, application, email=viewer.email, requester_ip=_client_ip(request)
        )
    except token_reissue.ReissueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if result["approval_required"]:
        message = (
            "Your request is waiting for the platform team. Once approved, a one-time link "
            f"is emailed to {viewer.email}. Nothing changes until you reveal the new token."
        )
    else:
        message = f"A one-time link was emailed to {viewer.email}. Open it and click Reveal to get the new token."
    return {**result, "message": message}
