"""Public onboarding endpoints — no authentication, internet-facing.

These endpoints let an external team file an application access request
without any portal account, confirm ownership of their email address, and
retrieve approved credentials through a single-use link.

Abuse protection: small per-IP sliding-window rate limits, strict size
limits, and email verification before an admin is asked to review. Nothing
here ever returns token material except the single-use reveal, and that is
consumed atomically.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from incident_agents import app_registry
from incident_platform_api.core.database import get_db
from incident_platform_api.core.logger import logger
from incident_platform_api.mailer import public_base_url, public_mcp_url, send_email, smtp_configured
from incident_platform_api.services import token_reissue

router = APIRouter(prefix="/api/public", tags=["Public Onboarding"])

# Per-process sliding-window limits. The window is small on purpose: this is
# a low-volume onboarding endpoint, not a data path.
MAX_SUBMISSIONS_PER_IP_PER_HOUR = 5
MAX_REVEAL_ATTEMPTS_PER_IP_PER_HOUR = 30

_windows: dict[str, deque[float]] = defaultdict(deque)
_lock = Lock()


def reset_rate_limits() -> None:
    """Test hook: clears the in-memory sliding windows."""
    with _lock:
        _windows.clear()


def _rate_limit(key: str, limit: int, scope: str) -> None:
    now = time.time()
    with _lock:
        window = _windows[f"{scope}:{key}"]
        while window and window[0] <= now - 3600:
            window.popleft()
        if len(window) >= limit:
            raise HTTPException(status_code=429, detail="Too many requests. Please try again later.")
        window.append(now)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    return forwarded or (request.client.host if request.client else "unknown")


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


class PublicAccessRequestBody(BaseModel):
    application_name: str = Field(min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    owning_team: str | None = Field(default=None, max_length=160)
    contact: str | None = Field(default=None, max_length=320)
    environment: str | None = Field(default=None, max_length=32)
    email: str = Field(min_length=3, max_length=320)


def _verification_email(email: str, token: str, application_name: str) -> None:
    link = f"{public_base_url()}/verify/{token}"
    sent = send_email(
        email,
        "Confirm your Incident Platform access request",
        "Hello,\n\n"
        f"We received a request to connect the application \"{application_name}\" to the Incident Platform.\n\n"
        "Confirm that you own this email address by opening this link within 72 hours:\n\n"
        f"    {link}\n\n"
        "A platform administrator will review your request after confirmation.\n"
        "If you did not make this request, ignore this message — nothing further will happen.\n",
    )
    if not sent:
        logger.warning("Verification email not delivered (no SMTP)", extra={"request_email": email})


@router.post("/access-requests", status_code=202)
def submit_public_access_request(
    payload: PublicAccessRequestBody,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    """File a request without any portal account. Emails a verification link."""
    _rate_limit(_client_ip(request), MAX_SUBMISSIONS_PER_IP_PER_HOUR, "submit")

    def operation():
        view, raw = app_registry.create_public_access_request(
            db,
            application_name=payload.application_name,
            description=payload.description,
            owning_team=payload.owning_team,
            contact=payload.contact,
            environment=payload.environment,
            email=payload.email,
            requested_by=payload.email.strip().lower(),
        )
        return view, raw

    view, raw = _run(db, operation)
    _verification_email(view["email"], raw, view["application_name"])
    logger.info("Public access request filed", extra={"request_id": view["id"]})
    response = {
        "status": "pending_verification",
        "message": "Check your email for a confirmation link. An administrator reviews confirmed requests.",
    }
    if not smtp_configured():
        # Local development: without SMTP there is no other way to reach the link.
        response["dev_verification_link"] = f"{public_base_url()}/verify/{raw}"
    return response


@router.get("/access-requests/verify/{token}")
def verify_email(token: str, db: Session = Depends(get_db)) -> dict:
    """Email-confirmation link target. Idempotent for the valid link."""
    view = _run(db, lambda: app_registry.verify_access_request_email(db, token))
    return {
        "status": "verified",
        "application_name": view["application_name"],
        "message": "Your email is confirmed. A platform administrator will now review your request.",
    }


@router.post("/credentials/{token}/reveal")
def reveal_credentials(token: str, request: Request, db: Session = Depends(get_db)) -> dict:
    """Single-use credential reveal behind the emailed link.

    The application bearer token is attached by this endpoint exactly once.
    Email security scanners prefetch GET links, so the reveal is deliberately
    a POST triggered by a human clicking the button on the credentials page.
    """
    _rate_limit(_client_ip(request), MAX_REVEAL_ATTEMPTS_PER_IP_PER_HOUR, "reveal")
    reissue_row = token_reissue.find_by_link(db, token)
    if reissue_row is not None:
        return _reveal_reissue(db, reissue_row)

    def operation():
        view = app_registry.reveal_credentials(db, token)
        if not view["application_id"]:
            raise app_registry.RegistryError("This link is not ready yet")
        # Deferred issuance: the application bearer token is created only now,
        # in the presence of the recipient. It never passes through the admin,
        # an inbox, or any storage — it exists in this response and nowhere else.
        token_row, raw = app_registry.issue_token(
            db,
            view["application_id"],
            name="Initial token (delivered)",
            expires_in_days=view["access_days"],
            created_by=f"retrieval:{view['id']}",
        )
        application = app_registry.get_application(db, view["application_id"])
        return view, application, token_row, raw

    view, application, token_row, raw = _run(db, operation)
    logger.info("Credentials retrieved through one-time link", extra={"request_id": view["id"]})
    return _credentials_response(application, token_row, raw)


def _credentials_response(application: dict, token_row: dict, raw: str) -> dict:
    return {
        "token": raw,
        "token_type": "bearer",
        "application_id": application["id"],
        "application_name": application["name"],
        "incident_id_prefix": application["incident_id_prefix"],
        "permissions": application["permissions"],
        "expires_at": token_row["expires_at"].isoformat() if token_row["expires_at"] else None,
        "mcp_url_hint": public_mcp_url(),
        "viewer_url": f"{public_base_url()}/my-incidents",
        "warning": "Copy this token now into a secret manager. This page will not show it again — the link is already consumed.",
    }


def _reveal_reissue(db: Session, row) -> dict:
    """Single-use reveal for a self-service replacement token (see services/token_reissue)."""
    result = _run(db, lambda: token_reissue.reveal(db, row))
    return {
        **_credentials_response(result["application"], result["token"], result["raw"]),
        "reissue": result["reissue"],
    }
