"""Admin-issued operator invitations.

Flow: an admin enters the operator's email and role in the portal. The
platform emails a single-use link valid ``INVITATION_TTL_HOURS`` (default
48). The recipient opens it, chooses their own name and password, and the
account is created with the pre-assigned role. No password and no shared
invite code ever passes through a person, every invitation is attributable
to the admin who sent it, and a pending invitation can be revoked on its own.

Only the SHA-256 hash of the link is stored; the raw link exists only in the
email (or the dev-mode response when SMTP is not configured).
"""

from __future__ import annotations

from datetime import timedelta
import os
import secrets
from typing import Any

from sqlalchemy.orm import Session

from incident_agents import app_registry
from incident_platform_api.core.logger import logger
from incident_platform_api.mailer import public_base_url, send_email
from incident_platform_api.models.invitation import OperatorInvitation
from incident_platform_api.models.operator import User
from incident_platform_api.services.auth_service import ROLES, normalize_email, signup

INVITATION_TTL_HOURS = 48


class InvitationError(ValueError):
    """The invitation cannot proceed; the message is safe to show to the caller."""


def _ttl_hours() -> int:
    return max(1, min(336, int(os.getenv("OPERATOR_INVITATION_TTL_HOURS", str(INVITATION_TTL_HOURS)))))


def _hash(raw: str) -> str:
    return app_registry.hash_public_token(raw)


def utcnow():
    return app_registry.utcnow()


def view(row: OperatorInvitation) -> dict[str, Any]:
    now = utcnow()
    if row.accepted_at is not None:
        status = "accepted"
    elif row.revoked_at is not None:
        status = "revoked"
    elif row.expires_at <= now:
        status = "expired"
    else:
        status = "pending"
    return {
        "id": row.id,
        "email": row.email,
        "role": row.role,
        "status": status,
        "invited_by": row.invited_by,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "accepted_at": row.accepted_at,
    }


def create(db: Session, *, email: str, role: str, invited_by: str) -> dict[str, Any]:
    """Issue an invitation and email the link. Caller commits."""
    if role not in ROLES:
        raise InvitationError(f"Role must be one of: {', '.join(ROLES)}")
    normalized = normalize_email(email)
    if db.query(User).filter(User.email == normalized).first() is not None:
        raise InvitationError("An account with this email already exists")

    pending = (
        db.query(OperatorInvitation)
        .filter(
            OperatorInvitation.email == normalized,
            OperatorInvitation.accepted_at.is_(None),
            OperatorInvitation.revoked_at.is_(None),
        )
        .all()
    )
    for row in pending:
        # A fresh invitation replaces older unused ones: their links die now.
        row.revoked_at = utcnow()

    raw = secrets.token_urlsafe(32)
    row = OperatorInvitation(
        id=secrets.token_hex(8),
        email=normalized,
        role=role,
        token_hash=_hash(raw),
        invited_by=invited_by,
        created_at=utcnow(),
        expires_at=utcnow() + timedelta(hours=_ttl_hours()),
    )
    db.add(row)
    db.flush()

    link = f"{public_base_url()}/welcome/{raw}"
    sent = send_email(
        normalized,
        "You're invited to the Incident Platform",
        "Hello,\n\n"
        f"{invited_by} invited you to the Incident Platform operations portal "
        f"with the '{role}' role.\n\n"
        f"Open this link within {_ttl_hours()} hours to choose your password and activate your account. "
        "It works exactly once:\n\n"
        f"    {link}\n\n"
        "If you were not expecting this, ignore the message — the link will expire unused.\n",
    )
    logger.info(
        "Operator invitation created",
        extra={"invitation_id": row.id, "role": role, "invited_by": invited_by},
    )
    result: dict[str, Any] = {"invitation": view(row), "email_sent": sent}
    if not sent:
        result["dev_invite_link"] = link
    return result


def list_all(db: Session) -> list[dict[str, Any]]:
    rows = db.query(OperatorInvitation).order_by(OperatorInvitation.created_at.desc()).limit(100).all()
    return [view(row) for row in rows]


def revoke(db: Session, invitation_id: str) -> dict[str, Any]:
    row = db.query(OperatorInvitation).filter(OperatorInvitation.id == invitation_id).first()
    if row is None:
        raise app_registry.NotFoundError(f"Invitation not found: {invitation_id}")
    if row.accepted_at is not None:
        raise InvitationError("This invitation was already accepted")
    if row.revoked_at is None:
        # The hash is kept so a replay gets the accurate "revoked" answer;
        # the revoked_at check in peek() is what actually blocks it.
        row.revoked_at = utcnow()
    return view(row)


def peek(db: Session, raw_token: str) -> dict[str, Any]:
    """Display-safe preview for the welcome page: the link is the bearer secret."""
    row = db.query(OperatorInvitation).filter(OperatorInvitation.token_hash == _hash(raw_token)).first()
    if row is None:
        raise InvitationError("This invitation link is not valid. Ask the administrator for a new one.")
    now = utcnow()
    if row.accepted_at is not None:
        raise InvitationError("This invitation was already used. Sign in instead.")
    if row.revoked_at is not None:
        raise InvitationError("This invitation was revoked. Ask the administrator for a new one.")
    if row.expires_at <= now:
        raise InvitationError("This invitation has expired. Ask the administrator for a new one.")
    return {"email": row.email, "role": row.role, "expires_at": row.expires_at}


def accept(db: Session, raw_token: str, *, name: str, password: str) -> User:
    """Consume the link and create the account. Caller commits."""
    preview = peek(db, raw_token)  # raises with a safe message for every invalid state
    row = db.query(OperatorInvitation).filter(OperatorInvitation.token_hash == _hash(raw_token)).first()
    from incident_platform_api.services.auth_service import DuplicateEmailError
    try:
        user = signup(db, name, row.email, password, role=row.role)
    except DuplicateEmailError:
        # The account appeared after the invitation was issued.
        raise InvitationError("An account with this email already exists. Sign in instead.") from None
    row.accepted_at = utcnow()
    row.user_id = user.id
    # The hash is kept so a replay gets the accurate "already used" answer;
    # single use is enforced by the accepted_at check in peek().
    logger.info(
        "Operator invitation accepted",
        extra={"invitation_id": row.id, "role": row.role, "user_id": user.id},
    )
    return user
