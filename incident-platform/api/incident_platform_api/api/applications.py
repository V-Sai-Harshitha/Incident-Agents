"""Application Management (portal admins only).

Registers external applications and issues their MCP bearer tokens. Raw tokens
appear only in the response that creates them; responses carrying a token are
marked ``Cache-Control: no-store``. Only token hashes are stored, and audit log
lines contain IDs and display prefixes, never token values.

These endpoints use the human portal login (admin role). Application tokens
cannot call them, and portal sessions cannot call the MCP endpoint.

Access requests: any signed-in portal user can ask for an application to be
registered (``/api/application-requests``). A request never creates or carries
a token. An admin approves it here, which runs the same registration as
``POST /api/admin/applications``; the token is shown once, to that admin only.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from incident_agents import app_registry
from incident_platform_api.api.auth import require_admin, require_viewer
from incident_platform_api.core.database import get_db
from incident_platform_api.core.logger import logger
from incident_platform_api.mailer import public_base_url, send_email, smtp_configured
from incident_platform_api.models.operator import User
from incident_platform_api.services import token_reissue
from incident_platform_api.schemas.applications import (
    AccessRequestApprove,
    AccessRequestApprovedResponse,
    AccessRequestCreate,
    AccessRequestReject,
    AccessRequestView,
    ApplicationCreateRequest,
    ApplicationCreatedResponse,
    ApplicationUpdateRequest,
    ApplicationView,
    IssuedToken,
    TokenCreateRequest,
    TokenRotateRequest,
    TokenRotatedResponse,
    TokenView,
)

router = APIRouter(prefix="/api/admin/applications", tags=["Application Management"])
requests_router = APIRouter(prefix="/api/application-requests", tags=["Application Access Requests"])

MAX_PENDING_REQUESTS_PER_USER = 5


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _run(db: Session, operation):
    try:
        result = operation()
        db.commit()
        return result
    except app_registry.NotFoundError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except app_registry.RegistryError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Conflicting application or token") from exc


def _audit(action: str, admin: User, **fields: str | None) -> None:
    logger.info("Application registry change", extra={"action": action, "admin": admin.email, **fields})


def _create_with_token(db: Session, admin: User, *, name, description, permissions, incident_id_prefix,
                       token_name, expires_in_days):
    application = app_registry.create_application(
        db,
        name=name,
        description=description,
        permissions=permissions,
        incident_id_prefix=incident_id_prefix,
        created_by=admin.email,
    )
    token, raw = app_registry.issue_token(
        db,
        application["id"],
        name=token_name or "Initial token",
        expires_in_days=expires_in_days,
        created_by=admin.email,
    )
    return application, token, raw


@router.get("", response_model=list[ApplicationView])
def list_applications(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> list[dict]:
    return app_registry.list_applications(db)


@router.post("", response_model=ApplicationCreatedResponse, status_code=201)
def register_application(
    payload: ApplicationCreateRequest,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Register an application and issue its first token (shown once)."""
    application, token, raw = _run(
        db,
        lambda: _create_with_token(
            db,
            admin,
            name=payload.name,
            description=payload.description,
            permissions=payload.permissions,
            incident_id_prefix=payload.incident_id_prefix,
            token_name=payload.token_name,
            expires_in_days=payload.token_expires_in_days,
        ),
    )
    _no_store(response)
    _audit("application_registered", admin, application_id=application["id"], token_id=token["id"],
           token_prefix=token["token_prefix"])
    return {
        "application": app_registry.get_application(db, application["id"]),
        "credentials": IssuedToken(token=raw, token_details=TokenView(**token)),
    }


# ------------------------------------------------------------------
# Access requests (admin side). Declared before /{application_id}.
# ------------------------------------------------------------------


@router.get("/requests", response_model=list[AccessRequestView])
def list_access_requests(
    status: str | None = Query(default="pending"),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> list[dict]:
    """Requests awaiting review (``status=all`` lists every request)."""
    return app_registry.list_access_requests(db, status=None if status == "all" else status)


@router.post("/requests/{request_id}/approve", response_model=AccessRequestApprovedResponse, status_code=201)
def approve_access_request(
    request_id: str,
    payload: AccessRequestApprove,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Register the requested application (admin may adjust values) and show its token once."""

    def operation():
        request = app_registry.get_access_request(db, request_id)
        if request["status"] != "pending":
            raise app_registry.RegistryError(f"Access request is already {request['status']}")
        description = payload.description if payload.description is not None else "\n".join(
            part for part in (
                request["description"],
                f"Team: {request['owning_team']}" if request["owning_team"] else None,
                f"Contact: {request['contact']}" if request["contact"] else None,
                f"Environment: {request['environment']}" if request["environment"] else None,
                f"Requested by: {request['requested_by']}",
            ) if part
        )
        is_public = request.get("channel") == "public"
        access_days = payload.token_expires_in_days or request["access_days"] or 90
        if is_public:
            # Public channel: the token is NOT issued here. It is created only
            # when the recipient opens their one-time retrieval link — it never
            # passes through the admin, an inbox, or any storage.
            application = app_registry.create_application(
                db,
                name=payload.name or request["application_name"],
                description=description,
                permissions=payload.permissions if payload.permissions is not None else request["permissions"],
                incident_id_prefix=payload.incident_id_prefix or request["incident_id_prefix"],
                created_by=admin.email,
            )
            connection = db
            retrieval_raw, expires = app_registry.prepare_retrieval_link(connection, request_id)
            from sqlalchemy import update as sqla_update
            connection.execute(
                sqla_update(app_registry.access_requests)
                .where(app_registry.access_requests.c.id == request_id)
                .values(access_days=access_days)
            )
            decided = app_registry.decide_access_request(
                db, request_id, status="approved", decided_by=admin.email,
                reason=payload.note, application_id=application["id"],
            )
            return decided, application, None, None, retrieval_raw, expires, access_days
        application, token, raw = _create_with_token(
            db,
            admin,
            name=payload.name or request["application_name"],
            description=description,
            permissions=payload.permissions if payload.permissions is not None else request["permissions"],
            incident_id_prefix=payload.incident_id_prefix or request["incident_id_prefix"],
            token_name="Initial token",
            expires_in_days=access_days,
        )
        decided = app_registry.decide_access_request(
            db, request_id, status="approved", decided_by=admin.email,
            reason=payload.note, application_id=application["id"],
        )
        return decided, application, token, raw, None, None, access_days

    decided, application, token, raw, retrieval_raw, expires, access_days = _run(db, operation)
    _no_store(response)
    _audit("access_request_approved", admin, request_id=request_id, application_id=application["id"],
           token_id=token["id"] if token else None, token_prefix=token["token_prefix"] if token else None)

    if retrieval_raw is not None:
        link = f"{public_base_url()}/credentials/{retrieval_raw}"
        sent = send_email(
            decided["email"],
            f"Access approved for {application['name']} — retrieve your credentials",
            "Hello,\n\n"
            f"Your request to connect \"{application['name']}\" to the Incident Platform was approved.\n\n"
            "Retrieve your credentials by opening this link within 48 hours. "
            "It works exactly once, so open it only when you are ready to copy the token into your secret manager:\n\n"
            f"    {link}\n\n"
            f"Application ID: {application['id']}\n"
            f"Incident ID prefix: {application['incident_id_prefix']}\n\n"
            "If the link expires before you use it, contact the platform team for a new one.\n\n"
            "Once your application reports incidents, your team can read them at "
            f"{public_base_url()}/my-incidents by signing in with this email address.\n",
        )
        result = {
            "request": decided,
            "application": app_registry.get_application(db, application["id"]),
            "delivery": {
                "channel": "email_link",
                "email": decided["email"],
                "email_sent": sent,
                "link_expires_at": expires.isoformat(),
                "note": "The token is issued only when the recipient opens the one-time link.",
            },
        }
        if not sent:
            # Local development without SMTP: the admin must pass the link manually.
            result["delivery"]["dev_retrieval_link"] = link
        return result
    return {
        "request": decided,
        "application": app_registry.get_application(db, application["id"]),
        "credentials": IssuedToken(token=raw, token_details=TokenView(**token)),
    }


@router.post("/requests/{request_id}/reissue-retrieval", response_model=None)
def reissue_retrieval_link(
    request_id: str,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Replace the retrieval link for an approved public request.

    Use when the link expired or the recipient lost it before use. Any
    earlier link stops working because its hash is overwritten. Already
    retrieved credentials are unaffected — this only mints a new link.
    """

    def operation():
        request = app_registry.get_access_request(db, request_id)
        if request.get("channel") != "public" or request["status"] != "approved":
            raise app_registry.RegistryError("Retrieval links exist only for approved public requests")
        if request.get("retrieved_at") is not None:
            raise app_registry.RegistryError(
                "Credentials were already retrieved. Issue a new token on the application instead."
            )
        raw, expires = app_registry.prepare_retrieval_link(db, request_id)
        return request, raw, expires

    request, raw, expires = _run(db, operation)
    link = f"{public_base_url()}/credentials/{raw}"
    sent = send_email(
        request["email"],
        f"Your new credentials link for {request['application_name']}",
        "Hello,\n\n"
        "A new one-time credentials link was created for your approved application access.\n\n"
        f"    {link}\n\n"
        "It replaces any earlier link and expires in 48 hours.\n",
    )
    _audit("retrieval_link_reissued", admin, request_id=request_id)
    result = {"email_sent": sent, "link_expires_at": expires.isoformat()}
    if not sent:
        result["dev_retrieval_link"] = link
    return result


@router.get("/reissues", response_model=None)
def list_token_reissues(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> list[dict]:
    """Self-service token reissues: everything awaiting approval plus the last 14 days."""
    return token_reissue.list_for_admin(db)


@router.post("/reissues/{reissue_id}/approve", response_model=None)
def approve_token_reissue(
    reissue_id: str,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Send the owner the single-use link. The admin never sees the new token."""
    try:
        result = token_reissue.approve(db, reissue_id, admin_email=admin.email)
    except token_reissue.ReissueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except app_registry.NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    _audit("token_reissue_approved", admin, reissue_id=reissue_id, application_id=result["request"]["application_id"])
    return result


@router.post("/reissues/{reissue_id}/reject", response_model=None)
def reject_token_reissue(
    reissue_id: str,
    payload: AccessRequestReject,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    try:
        result = token_reissue.reject(db, reissue_id, admin_email=admin.email, reason=payload.reason)
    except token_reissue.ReissueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except app_registry.NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    _audit("token_reissue_rejected", admin, reissue_id=reissue_id, application_id=result["application_id"])
    return result


@router.post("/requests/{request_id}/reject", response_model=AccessRequestView)
def reject_access_request(
    request_id: str,
    payload: AccessRequestReject,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    result = _run(
        db,
        lambda: app_registry.decide_access_request(
            db, request_id, status="rejected", decided_by=admin.email, reason=payload.reason
        ),
    )
    _audit("access_request_rejected", admin, request_id=request_id)
    if result.get("channel") == "public" and result.get("email"):
        send_email(
            result["email"],
            f"Access request for {result['application_name']} was not approved",
            "Hello,\n\n"
            f"Your request to connect \"{result['application_name']}\" to the Incident Platform was not approved.\n\n"
            f"Reason: {result['decision_reason'] or 'No reason provided'}\n\n"
            "You can reply to the platform team if you have questions.\n",
        )
    return result


@router.get("/{application_id}", response_model=ApplicationView)
def get_application(application_id: str, db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    return _run(db, lambda: app_registry.get_application(db, application_id))


@router.patch("/{application_id}", response_model=ApplicationView)
def update_application(
    application_id: str,
    payload: ApplicationUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    result = _run(
        db,
        lambda: app_registry.update_application(
            db,
            application_id,
            name=payload.name,
            description=payload.description,
            permissions=payload.permissions,
        ),
    )
    _audit("application_updated", admin, application_id=application_id,
           permissions=",".join(result["permissions"]))
    return result


@router.post("/{application_id}/deactivate", response_model=ApplicationView)
def deactivate_application(
    application_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)
) -> dict:
    """Reject every token of this application (within the MCP token cache window)."""
    result = _run(db, lambda: app_registry.set_application_status(db, application_id, active=False))
    _audit("application_deactivated", admin, application_id=application_id)
    return result


@router.post("/{application_id}/activate", response_model=ApplicationView)
def activate_application(
    application_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)
) -> dict:
    result = _run(db, lambda: app_registry.set_application_status(db, application_id, active=True))
    _audit("application_activated", admin, application_id=application_id)
    return result


@router.post("/{application_id}/tokens", response_model=IssuedToken, status_code=201)
def issue_token(
    application_id: str,
    payload: TokenCreateRequest,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> IssuedToken:
    """Add another token (several tokens may be active at once)."""
    token, raw = _run(
        db,
        lambda: app_registry.issue_token(
            db, application_id, name=payload.name, expires_in_days=payload.expires_in_days, created_by=admin.email
        ),
    )
    _no_store(response)
    _audit("token_issued", admin, application_id=application_id, token_id=token["id"], token_prefix=token["token_prefix"])
    return IssuedToken(token=raw, token_details=TokenView(**token))


@router.post("/{application_id}/tokens/{token_id}/revoke", response_model=TokenView)
def revoke_token(
    application_id: str, token_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)
) -> dict:
    result = _run(db, lambda: app_registry.revoke_token(db, application_id, token_id, revoked_by=admin.email))
    _audit("token_revoked", admin, application_id=application_id, token_id=token_id)
    return result


@router.post("/{application_id}/tokens/{token_id}/rotate", response_model=TokenRotatedResponse)
def rotate_token(
    application_id: str,
    token_id: str,
    payload: TokenRotateRequest,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Issue a replacement token; the old one keeps working for ``grace_hours``."""
    new_token, raw, old_token = _run(
        db,
        lambda: app_registry.rotate_token(
            db,
            application_id,
            token_id,
            grace_hours=payload.grace_hours,
            expires_in_days=payload.expires_in_days,
            created_by=admin.email,
        ),
    )
    _no_store(response)
    _audit("token_rotated", admin, application_id=application_id, token_id=new_token["id"],
           previous_token_id=token_id, token_prefix=new_token["token_prefix"])
    return {
        "credentials": IssuedToken(token=raw, token_details=TokenView(**new_token)),
        "previous_token": old_token,
    }


# ------------------------------------------------------------------
# Access requests (any signed-in portal user)
# ------------------------------------------------------------------


@requests_router.post("", response_model=AccessRequestView, status_code=201)
def submit_access_request(
    payload: AccessRequestCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
) -> dict:
    """Ask the platform team to register an application. No token is created."""
    pending = app_registry.list_access_requests(db, requested_by=user.email, status="pending")
    if len(pending) >= MAX_PENDING_REQUESTS_PER_USER:
        raise HTTPException(status_code=429, detail="Too many pending requests; wait for a decision first")
    result = _run(
        db,
        lambda: app_registry.create_access_request(
            db,
            application_name=payload.application_name,
            description=payload.description,
            owning_team=payload.owning_team,
            contact=payload.contact,
            environment=payload.environment,
            permissions=payload.permissions,
            incident_id_prefix=payload.incident_id_prefix,
            access_days=payload.access_days,
            requested_by=user.email,
        ),
    )
    logger.info("Application access requested", extra={"request_id": result["id"], "requested_by": user.email})
    return result


@requests_router.get("", response_model=list[AccessRequestView])
def list_my_access_requests(db: Session = Depends(get_db), user: User = Depends(require_viewer)) -> list[dict]:
    """The caller's own requests only."""
    return app_registry.list_access_requests(db, requested_by=user.email)


@requests_router.post("/{request_id}/cancel", response_model=AccessRequestView)
def cancel_access_request(
    request_id: str, db: Session = Depends(get_db), user: User = Depends(require_viewer)
) -> dict:
    def operation():
        request = app_registry.get_access_request(db, request_id)
        if request["requested_by"] != user.email:
            raise app_registry.NotFoundError(f"Access request not found: {request_id}")
        return app_registry.decide_access_request(db, request_id, status="cancelled", decided_by=user.email)

    return _run(db, operation)
