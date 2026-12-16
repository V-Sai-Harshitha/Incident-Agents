"""Self-service token replacement for application owners.

Rules (see README section 5F):
- Only a signed-in owner of an active application can ask; the new token is
  created only when the emailed single-use link is revealed, so a stolen
  browser session alone can never obtain a token.
- Revealing the new token revokes every older active token immediately:
  there is exactly one working token per application afterwards. Owners are
  warned that the application pauses reporting until it is updated.
- Environments in ``TOKEN_REISSUE_APPROVAL_ENVIRONMENTS`` (default ``prod``)
  wait for an admin before the link is sent. ``*`` means every environment.
- A reissue never changes permissions or the incident ID prefix.
"""

from __future__ import annotations

from datetime import timedelta
import os
import secrets
from typing import Any

from sqlalchemy import and_, func, select, update
from sqlalchemy.orm import Session

from incident_agents import app_registry
from incident_platform_api.core.logger import logger
from incident_platform_api.mailer import public_base_url, send_email
from incident_platform_api.models.operator import User
from incident_platform_api.models.token_reissue import TokenReissueRequest

REASON = "replacement"
OPEN_STATUSES = ("awaiting_approval", "link_sent")
RETRIEVAL_TTL_HOURS = 48
DEFAULT_TOKEN_DAYS = 90


class ReissueError(ValueError):
    """The reissue cannot proceed; the message is safe to show to the owner."""


def daily_limit() -> int:
    return max(1, int(os.getenv("TOKEN_REISSUE_DAILY_LIMIT", "3")))


def approval_required(environment: str | None) -> bool:
    configured = os.getenv("TOKEN_REISSUE_APPROVAL_ENVIRONMENTS", "prod")
    values = {value.strip().lower() for value in configured.split(",") if value.strip()}
    return "*" in values or (environment or "").strip().lower() in values


def _hash(raw: str) -> str:
    return app_registry.hash_public_token(raw)


def _requests_today(db: Session, application_id: str) -> int:
    since = app_registry.utcnow() - timedelta(days=1)
    return (
        db.query(func.count(TokenReissueRequest.id))
        .filter(
            TokenReissueRequest.application_id == application_id,
            TokenReissueRequest.requested_at >= since,
            TokenReissueRequest.status != "rejected",
        )
        .scalar()
        or 0
    )


def policy(db: Session, application: dict[str, Any]) -> dict[str, Any]:
    used = _requests_today(db, application["id"])
    return {
        "approval_required": approval_required(application.get("environment")),
        "daily_limit": daily_limit(),
        "remaining_today": max(0, daily_limit() - used),
        "link_ttl_hours": RETRIEVAL_TTL_HOURS,
    }


def view(row: TokenReissueRequest) -> dict[str, Any]:
    now = app_registry.utcnow()
    expired = (
        row.status == "link_sent"
        and row.retrieval_expires_at is not None
        and row.retrieval_expires_at <= now
    )
    return {
        "id": row.id,
        "application_id": row.application_id,
        "email": row.email,
        "reason": row.reason,
        "status": "expired" if expired else row.status,
        "requested_at": row.requested_at,
        "decided_by": row.decided_by,
        "decided_at": row.decided_at,
        "decision_reason": row.decision_reason,
        "retrieval_expires_at": row.retrieval_expires_at,
        "retrieved_at": row.retrieved_at,
        "new_token_prefix": row.new_token_prefix,
        "old_tokens_affected": row.old_tokens_affected,
    }


def history(db: Session, application_id: str, limit: int = 5) -> list[dict[str, Any]]:
    rows = (
        db.query(TokenReissueRequest)
        .filter(TokenReissueRequest.application_id == application_id)
        .order_by(TokenReissueRequest.requested_at.desc())
        .limit(limit)
        .all()
    )
    return [view(row) for row in rows]


def token_summary(db: Session, application_id: str) -> list[dict[str, Any]]:
    """Display-safe token list: prefixes and lifecycle only, never hashes."""
    keep = ("token_prefix", "name", "status", "created_at", "expires_at", "revoked_at", "last_used_at")
    tokens = app_registry.get_application(db, application_id)["tokens"]
    return [{key: token[key] for key in keep} for token in reversed(tokens)]


def _attach_link(row: TokenReissueRequest) -> str:
    raw = secrets.token_urlsafe(32)
    row.retrieval_token_hash = _hash(raw)
    row.retrieval_expires_at = app_registry.utcnow() + timedelta(hours=RETRIEVAL_TTL_HOURS)
    row.status = "link_sent"
    return raw


def admin_emails(db: Session) -> list[str]:
    return [email for (email,) in db.query(User.email).filter(User.role == "admin").all()]


def _notify_admins(db: Session, subject: str, body: str) -> None:
    for email in admin_emails(db):
        send_email(email, subject, body)


def _send_link(row: TokenReissueRequest, application: dict[str, Any], raw: str) -> tuple[str, bool]:
    link = f"{public_base_url()}/credentials/{raw}"
    sent = send_email(
        row.email,
        f"New token for {application['name']} — retrieve it once",
        "Hello,\n\n"
        f"A new token was requested for \"{application['name']}\" from your /my-incidents session.\n\n"
        f"Open this link within {RETRIEVAL_TTL_HOURS} hours and click Reveal. It works exactly once:\n\n"
        f"    {link}\n\n"
        "All current tokens stop working the moment you reveal the new one, so update your\n"
        "application straight away. Already-expired tokens are unaffected.\n"
        "\n"
        "If you did not ask for this, do not open the link and tell the platform team.\n",
    )
    return link, sent


def request_reissue(
    db: Session, application: dict[str, Any], *, email: str, requester_ip: str | None
) -> dict[str, Any]:
    open_rows = (
        db.query(TokenReissueRequest)
        .filter(
            TokenReissueRequest.application_id == application["id"],
            TokenReissueRequest.status.in_(OPEN_STATUSES),
        )
        .all()
    )
    if any(row.status == "awaiting_approval" for row in open_rows):
        raise ReissueError("A request for this application is already waiting for platform approval.")
    if _requests_today(db, application["id"]) >= daily_limit():
        raise ReissueError(
            f"This application already requested {daily_limit()} new tokens in the last 24 hours. "
            "Contact the platform team if you need another."
        )
    for row in open_rows:
        # A new request replaces an unused link: the old link stops working.
        row.status = "superseded"
        row.retrieval_token_hash = None

    row = TokenReissueRequest(
        id=secrets.token_hex(8),
        application_id=application["id"],
        email=email,
        reason=REASON,
        status="awaiting_approval",
        requester_ip=(requester_ip or "")[:64] or None,
        requested_at=app_registry.utcnow(),
    )
    db.add(row)
    needs_approval = approval_required(application.get("environment"))
    raw = None if needs_approval else _attach_link(row)
    db.commit()

    result: dict[str, Any] = {"request": view(row), "approval_required": needs_approval}
    if raw is not None:
        link, sent = _send_link(row, application, raw)
        result["email_sent"] = sent
        if not sent:
            result["dev_retrieval_link"] = link
    _notify_admins(
        db,
        f"Token reissue {'awaiting your approval' if needs_approval else 'requested'}: {application['name']}",
        f"Application: {application['name']} ({application['id']})\n"
        f"Requested by: {email}\nIP: {requester_ip or 'unknown'}\n\n"
        + (
            f"Review it in the portal: {public_base_url()}/api/dashboard (Applications).\n"
            if needs_approval
            else "No action is needed unless this request is unexpected.\n"
        ),
    )
    logger.info(
        "Token reissue requested",
        extra={"reissue_id": row.id, "application_id": application["id"],
               "approval_required": needs_approval},
    )
    return result


def _row(db: Session, reissue_id: str) -> TokenReissueRequest:
    row = db.query(TokenReissueRequest).filter(TokenReissueRequest.id == reissue_id).first()
    if row is None:
        raise app_registry.NotFoundError(f"Reissue request not found: {reissue_id}")
    return row


def approve(db: Session, reissue_id: str, *, admin_email: str) -> dict[str, Any]:
    row = _row(db, reissue_id)
    if row.status != "awaiting_approval":
        raise ReissueError(f"This request is already {row.status}")
    application = app_registry.get_application(db, row.application_id)
    if application["status"] != "active":
        raise ReissueError("The application is not active")
    row.decided_by = admin_email
    row.decided_at = app_registry.utcnow()
    raw = _attach_link(row)
    db.commit()
    link, sent = _send_link(row, application, raw)
    result: dict[str, Any] = {"request": view(row), "email_sent": sent}
    if not sent:
        result["dev_retrieval_link"] = link
    return result


def reject(db: Session, reissue_id: str, *, admin_email: str, reason: str) -> dict[str, Any]:
    row = _row(db, reissue_id)
    if row.status != "awaiting_approval":
        raise ReissueError(f"This request is already {row.status}")
    row.status = "rejected"
    row.decided_by = admin_email
    row.decided_at = app_registry.utcnow()
    row.decision_reason = reason.strip()
    db.commit()
    application = app_registry.get_application(db, row.application_id)
    send_email(
        row.email,
        f"New token request for {application['name']} was not approved",
        "Hello,\n\n"
        f"The platform team did not approve the new token for \"{application['name']}\".\n\n"
        f"Reason: {row.decision_reason}\n\nYour existing tokens are unchanged.\n",
    )
    return view(row)


def list_for_admin(db: Session, *, include_recent: bool = True) -> list[dict[str, Any]]:
    query = db.query(TokenReissueRequest)
    if include_recent:
        since = app_registry.utcnow() - timedelta(days=14)
        query = query.filter(
            (TokenReissueRequest.status == "awaiting_approval") | (TokenReissueRequest.requested_at >= since)
        )
    else:
        query = query.filter(TokenReissueRequest.status == "awaiting_approval")
    rows = query.order_by(TokenReissueRequest.requested_at.desc()).limit(50).all()
    names = {app["id"]: app["name"] for app in app_registry.list_applications(db)}
    return [{**view(row), "application_name": names.get(row.application_id, row.application_id)} for row in rows]


def _token_days(db: Session, application_id: str) -> int:
    requests = app_registry.access_requests
    days = db.execute(
        select(requests.c.access_days)
        .where(and_(requests.c.application_id == application_id, requests.c.status == "approved"))
        .order_by(requests.c.decided_at.desc())
    ).scalar()
    return int(days or DEFAULT_TOKEN_DAYS)


def find_by_link(db: Session, raw_link: str) -> TokenReissueRequest | None:
    return db.query(TokenReissueRequest).filter(TokenReissueRequest.retrieval_token_hash == _hash(raw_link)).first()


def reveal(db: Session, row: TokenReissueRequest) -> dict[str, Any]:
    """Consume the link, create the token, and retire the older tokens.

    The caller commits. Raises ``app_registry.RegistryError`` with a message
    safe to show to the recipient.
    """
    now = app_registry.utcnow()
    if row.retrieved_at is not None or row.status == "completed":
        raise app_registry.RegistryError("This token was already retrieved. Request another from /my-incidents if needed.")
    if row.status != "link_sent":
        raise app_registry.RegistryError("This link is no longer valid. Request a new token from /my-incidents.")
    if row.retrieval_expires_at is not None and row.retrieval_expires_at <= now:
        raise app_registry.RegistryError("This link has expired. Request a new token from /my-incidents.")
    claimed = db.execute(
        update(TokenReissueRequest)
        .where(and_(TokenReissueRequest.id == row.id, TokenReissueRequest.retrieved_at.is_(None)))
        .values(retrieved_at=now, status="completed")
    ).rowcount
    if claimed != 1:
        raise app_registry.RegistryError("This token was already retrieved.")

    previous = [
        token for token in app_registry.get_application(db, row.application_id)["tokens"]
        if token["status"] == "active"
    ]
    actor = f"reissue:{row.id}"
    # Revoke first so a compromised token stops working even if issuing hits
    # the active-token cap. Expired tokens are not active, so they are untouched.
    for token in previous:
        app_registry.revoke_token(db, row.application_id, token["id"], revoked_by=actor)
    token_view, raw = app_registry.issue_token(
        db,
        row.application_id,
        name="Reissued (self-service)",
        expires_in_days=_token_days(db, row.application_id),
        created_by=actor,
    )
    db.execute(
        update(TokenReissueRequest)
        .where(TokenReissueRequest.id == row.id)
        .values(new_token_prefix=token_view["token_prefix"], old_tokens_affected=len(previous))
    )
    application = app_registry.get_application(db, row.application_id)
    old_effect = f"{len(previous)} older token(s) revoked"
    _notify_admins(
        db,
        f"Token reissued: {application['name']}",
        f"Application: {application['name']} ({application['id']})\nOwner: {row.email}\n"
        f"New token: {token_view['token_prefix']}…\nOlder tokens: {old_effect}\n",
    )
    logger.info(
        "Token reissued",
        extra={"reissue_id": row.id, "application_id": row.application_id,
               "token_prefix": token_view["token_prefix"], "old_tokens": len(previous)},
    )
    return {
        "application": application,
        "token": token_view,
        "raw": raw,
        "reissue": {
            "old_tokens_affected": len(previous),
            "old_tokens_effect": old_effect,
        },
    }
