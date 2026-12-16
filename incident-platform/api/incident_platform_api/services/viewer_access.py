"""Read-only incident access for the people who own an external application.

Sign-in is passwordless: an emailed single-use link that expires quickly.
A viewer may read an application when its access request was approved for
that same, verified email and the application is still active. That rule is
evaluated on every request, never cached in the session.

Reads go through the same ownership checks the MCP server applies to
application tokens (``report_store`` with an ``ApplicationIdentity``), so a
viewer can never see more than the application itself could.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import os
import secrets
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from incident_agents import app_registry
from incident_agents.app_identity import ApplicationIdentity
from incident_platform_api.models.incident import IncidentAnalysis, IncidentApproval
from incident_platform_api.models.viewer import ViewerSession, ViewerSignInLink


class ViewerAuthError(PermissionError):
    """Missing, unknown, expired, or already-used viewer credential."""


def link_ttl() -> timedelta:
    return timedelta(minutes=int(os.getenv("VIEWER_LINK_TTL_MINUTES", "15")))


def session_ttl() -> timedelta:
    return timedelta(hours=int(os.getenv("VIEWER_SESSION_HOURS", "8")))


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


def normalize_email(email: str) -> str:
    return email.strip().lower()


def owned_applications(db: Session, email: str) -> list[dict[str, Any]]:
    """Active applications whose approved request belongs to this verified email."""
    requests = app_registry.access_requests
    applications = app_registry.applications
    rows = db.execute(
        select(
            applications.c.id,
            applications.c.name,
            applications.c.incident_id_prefix,
            requests.c.environment,
        )
        .select_from(requests.join(applications, applications.c.id == requests.c.application_id))
        .where(
            and_(
                requests.c.email == normalize_email(email),
                requests.c.email_verified_at.is_not(None),
                requests.c.status == "approved",
                applications.c.status == "active",
            )
        )
        .order_by(applications.c.name)
    ).all()
    seen: dict[str, dict[str, Any]] = {}
    for row in rows:
        seen.setdefault(
            row.id,
            {
                "id": row.id,
                "name": row.name,
                "incident_id_prefix": row.incident_id_prefix,
                "environment": row.environment,
            },
        )
    return list(seen.values())


def create_sign_in_link(db: Session, email: str) -> str | None:
    """Return a raw single-use link token, or None when the email owns nothing.

    The caller must respond identically in both cases so the endpoint cannot
    be used to discover which addresses are registered.
    """
    address = normalize_email(email)
    if not owned_applications(db, address):
        return None
    now = app_registry.utcnow()
    db.query(ViewerSignInLink).filter(ViewerSignInLink.expires_at <= now).delete()
    raw = secrets.token_urlsafe(32)
    db.add(ViewerSignInLink(email=address, token_hash=_hash(raw), expires_at=now + link_ttl()))
    db.commit()
    return raw


def consume_sign_in_link(db: Session, raw_link: str) -> tuple[str, ViewerSession]:
    """Exchange a link for a session. The link is consumed atomically."""
    now = app_registry.utcnow()
    link = db.query(ViewerSignInLink).filter(ViewerSignInLink.token_hash == _hash(raw_link)).first()
    if link is None:
        raise ViewerAuthError("This sign-in link is not valid. Request a new one.")
    if link.used_at is not None:
        raise ViewerAuthError("This sign-in link was already used. Request a new one.")
    if link.expires_at <= now:
        raise ViewerAuthError("This sign-in link has expired. Request a new one.")
    claimed = (
        db.query(ViewerSignInLink)
        .filter(ViewerSignInLink.id == link.id, ViewerSignInLink.used_at.is_(None))
        .update({ViewerSignInLink.used_at: now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise ViewerAuthError("This sign-in link was already used. Request a new one.")
    if not owned_applications(db, link.email):
        db.commit()
        raise ViewerAuthError("No active application is linked to this email any more.")
    db.query(ViewerSession).filter(ViewerSession.expires_at <= now).delete()
    raw = secrets.token_urlsafe(32)
    session = ViewerSession(email=link.email, token_hash=_hash(raw), expires_at=now + session_ttl())
    db.add(session)
    db.commit()
    db.refresh(session)
    return raw, session


def authenticate(db: Session, raw_session: str | None) -> ViewerSession:
    if not raw_session:
        raise ViewerAuthError("Sign in to view incidents.")
    session = db.query(ViewerSession).filter(ViewerSession.token_hash == _hash(raw_session)).first()
    if session is None or session.revoked_at is not None or session.expires_at <= app_registry.utcnow():
        raise ViewerAuthError("Your session has ended. Sign in again.")
    return session


def revoke(db: Session, session: ViewerSession) -> None:
    session.revoked_at = app_registry.utcnow()
    db.commit()


def application_for(db: Session, session: ViewerSession, application_id: str) -> dict[str, Any]:
    for application in owned_applications(db, session.email):
        if application["id"] == application_id:
            return application
    raise ViewerAuthError("You do not have access to this application.")


def registered_application(db: Session, application_id: str) -> dict[str, Any]:
    return app_registry.get_application(db, application_id)


def identity_for(application: dict[str, Any]) -> ApplicationIdentity:
    """The same identity shape the MCP server uses, limited to reading."""
    return ApplicationIdentity(
        id=application["id"],
        name=application["name"],
        incident_id_prefix=application["incident_id_prefix"],
        permissions=frozenset({"incidents:read", "incidents:status"}),
        source="viewer",
    )


def lifecycle_statuses(db: Session, incident_ids: list[str]) -> dict[str, str]:
    """Current lifecycle status from the workflow table, which is fresher than the report."""
    if not incident_ids:
        return {}
    rows = (
        db.query(IncidentAnalysis.incident_id, IncidentAnalysis.status)
        .filter(IncidentAnalysis.incident_id.in_(incident_ids))
        .all()
    )
    return {incident_id: status for incident_id, status in rows if status}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    aware = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def approval_outcome(db: Session, incident_id: str) -> dict[str, Any] | None:
    """Latest approval decision, without internal operator identities."""
    approval = (
        db.query(IncidentApproval)
        .filter(IncidentApproval.incident_id == incident_id)
        .order_by(IncidentApproval.action_set_version.desc(), IncidentApproval.id.desc())
        .first()
    )
    if approval is None:
        return None
    return {
        "status": approval.status,
        "requested_at": _iso(approval.requested_at),
        "expires_at": _iso(approval.expires_at),
        "decided_at": _iso(approval.decided_at),
        "rejection_reason": approval.rejection_reason,
        "execution_status": approval.execution_status,
        "verification_status": approval.verification_status,
    }


# Fields an application owner sees. Raw evidence and internal agent output
# stay inside the platform: evidence can include platform-side logs, and the
# MCP report tool remains available to the application for full detail.
VIEWER_REPORT_FIELDS = (
    "incident_id",
    "generated_at",
    "incident_timestamp",
    "status",
    "incident_type",
    "category",
    "component",
    "severity",
    "confidence",
    "summary",
    "root_cause",
    "technical_explanation",
    "business_impact",
    "error_type",
    "error_message",
    "error_file",
    "error_line",
    "error_function",
    "error_endpoint",
    "recovery_actions",
    "verification_actions",
    "preventive_actions",
    "hypotheses",
    "analysis_limitations",
    "missing_evidence",
    "evidence_collection",
    "execution_status",
    "occurrence_count",
    "duplicate_incident_ids",
)


def viewer_report(report: dict[str, Any]) -> dict[str, Any]:
    return {field: report.get(field) for field in VIEWER_REPORT_FIELDS if field in report}
