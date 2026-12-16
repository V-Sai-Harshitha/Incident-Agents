"""Registered external applications and their MCP bearer tokens (MySQL).

This is the database-backed application registry. It complements the static
``MCP_APPLICATIONS`` / ``MCP_APPLICATIONS_FILE`` configuration (still supported)
and is managed by platform admins in the portal's Application Management page.

Tokens
    ``ipt_`` + 43 URL-safe characters from ``secrets.token_urlsafe(32)``
    (256 bits of entropy). Only the SHA-256 hash and a short display prefix are
    stored. The raw token is returned once, when it is created, and is never
    stored or logged. SHA-256 without a salt is appropriate here because the
    token is random and high-entropy (unlike a password).

Lifecycle
    An application can hold several active tokens, which enables zero-downtime
    rotation: issue a new token, give the old one a short grace expiry, and move
    the client over. Tokens can expire and can be revoked individually.
    Deactivating an application rejects all of its tokens at once.

Permissions (per application)
    ``incidents:submit``  analyze and submit incidents (and the analysis helper tools)
    ``incidents:read``    read the application's reports
    ``incidents:status``  read analysis / approval status
    ``logs:write``        ship logs to ``/v1/logs``

This module is the only place that turns tokens into hashes; it is shared by
the operator API (writes) and the MCP server (token validation).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets
from typing import Any

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    func,
    select,
    update,
)

TOKEN_PREFIX = "ipt_"
TOKEN_DISPLAY_LENGTH = 12
PERMISSIONS = ("incidents:submit", "incidents:read", "incidents:status", "logs:write")
DEFAULT_PERMISSIONS = ("incidents:submit", "incidents:read", "incidents:status")
MAX_ACTIVE_TOKENS = 10

metadata = MetaData()

applications = Table(
    "mcp_applications",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(160), nullable=False),
    Column("description", Text, nullable=True),
    Column("incident_id_prefix", String(64), nullable=False, unique=True),
    Column("permissions", String(255), nullable=False),
    Column("status", String(16), nullable=False, default="active", index=True),
    Column("created_by", String(320), nullable=True),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
    Column("deactivated_at", DateTime, nullable=True),
)

tokens = Table(
    "mcp_application_tokens",
    metadata,
    Column("id", String(32), primary_key=True),
    Column(
        "application_id",
        String(64),
        ForeignKey("mcp_applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("name", String(120), nullable=False),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("token_prefix", String(16), nullable=False),
    Column("created_by", String(320), nullable=True),
    Column("created_at", DateTime, nullable=False),
    Column("expires_at", DateTime, nullable=True, index=True),
    Column("revoked_at", DateTime, nullable=True),
    Column("revoked_by", String(320), nullable=True),
    Column("last_used_at", DateTime, nullable=True),
)


# Access requests: a signed-in portal user asks for an application to be
# registered. A request never carries or creates a token; approval by an admin
# runs the normal registration, and the token is shown to that admin only.
REQUEST_STATUSES = ("pending", "approved", "rejected", "cancelled")

access_requests = Table(
    "mcp_application_requests",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("application_name", String(160), nullable=False),
    Column("description", Text, nullable=True),
    Column("owning_team", String(160), nullable=True),
    Column("contact", String(320), nullable=True),
    Column("environment", String(32), nullable=True),
    Column("permissions", String(255), nullable=False),
    Column("incident_id_prefix", String(64), nullable=True),
    Column("access_days", Integer, nullable=True),
    Column("status", String(16), nullable=False, default="pending", index=True),
    Column("requested_by", String(320), nullable=False, index=True),
    Column("requested_at", DateTime, nullable=False),
    Column("decided_by", String(320), nullable=True),
    Column("decided_at", DateTime, nullable=True),
    Column("decision_reason", Text, nullable=True),
    Column("application_id", String(64), nullable=True),
    # Public-channel requests: filed without a portal account through the
    # public onboarding page. `email` is the requester's verified address.
    # Token columns store SHA-256 hashes only; the raw values travel once
    # inside email links and are never stored or logged.
    Column("channel", String(16), nullable=False, default="portal", index=True),
    Column("email", String(320), nullable=True),
    Column("email_verified_at", DateTime, nullable=True),
    Column("verification_token_hash", String(64), nullable=True, index=True),
    Column("verification_expires_at", DateTime, nullable=True),
    Column("retrieval_token_hash", String(64), nullable=True, index=True),
    Column("retrieval_expires_at", DateTime, nullable=True),
    Column("retrieved_at", DateTime, nullable=True),
)


class RegistryError(ValueError):
    """Invalid registry operation (unknown application or token, bad input)."""


class NotFoundError(RegistryError):
    pass


# ============================================================
# TOKENS
# ============================================================


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def generate_token() -> tuple[str, str, str]:
    """Return ``(raw_token, display_prefix, sha256_hash)``."""
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return raw, raw[:TOKEN_DISPLAY_LENGTH], hash_token(raw)


def normalize_permissions(values: list[str] | tuple[str, ...] | None) -> list[str]:
    chosen = list(DEFAULT_PERMISSIONS if values is None else values)
    unknown = sorted(set(chosen) - set(PERMISSIONS))
    if unknown:
        raise RegistryError(f"Unknown permission(s): {', '.join(unknown)}")
    return [permission for permission in PERMISSIONS if permission in chosen]


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "app"


def _pascal(name: str) -> str:
    return "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", name) if part)[:24] or "App"


def _token_view(row: Any, now: datetime | None = None) -> dict[str, Any]:
    current = now or utcnow()
    if row.revoked_at is not None:
        state = "revoked"
    elif row.expires_at is not None and row.expires_at <= current:
        state = "expired"
    else:
        state = "active"
    return {
        "id": row.id,
        "name": row.name,
        "token_prefix": row.token_prefix,
        "status": state,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "revoked_at": row.revoked_at,
        "revoked_by": row.revoked_by,
        "last_used_at": row.last_used_at,
    }


def _application_view(row: Any, token_rows: list[Any] | None = None) -> dict[str, Any]:
    view = {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "incident_id_prefix": row.incident_id_prefix,
        "permissions": [value for value in (row.permissions or "").split(",") if value],
        "status": row.status,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "deactivated_at": row.deactivated_at,
    }
    if token_rows is not None:
        now = utcnow()
        view["tokens"] = [_token_view(token, now) for token in token_rows]
        view["active_token_count"] = sum(1 for token in view["tokens"] if token["status"] == "active")
    return view


# ============================================================
# ADMIN OPERATIONS (connection = SQLAlchemy Connection or Session)
# ============================================================


def _application_row(connection, application_id: str):
    row = connection.execute(select(applications).where(applications.c.id == application_id)).first()
    if row is None:
        raise NotFoundError(f"Application not found: {application_id}")
    return row


def list_applications(connection) -> list[dict[str, Any]]:
    app_rows = connection.execute(select(applications).order_by(applications.c.created_at)).all()
    token_rows = connection.execute(select(tokens).order_by(tokens.c.created_at)).all()
    by_app: dict[str, list[Any]] = {}
    for token in token_rows:
        by_app.setdefault(token.application_id, []).append(token)
    return [_application_view(row, by_app.get(row.id, [])) for row in app_rows]


def get_application(connection, application_id: str) -> dict[str, Any]:
    row = _application_row(connection, application_id)
    token_rows = connection.execute(
        select(tokens).where(tokens.c.application_id == application_id).order_by(tokens.c.created_at)
    ).all()
    return _application_view(row, token_rows)


def _unique_prefix(connection, requested: str | None, name: str) -> str:
    if requested:
        prefix = requested.strip()
        if not re.fullmatch(r"INC-[A-Za-z0-9._-]+-", prefix):
            raise RegistryError("incident_id_prefix must look like INC-Name- (letters, digits, . _ -)")
        taken = connection.execute(
            select(applications.c.id).where(applications.c.incident_id_prefix == prefix)
        ).first()
        if taken is not None:
            raise RegistryError(f"incident_id_prefix {prefix} is already used by another application")
        return prefix
    base = f"INC-{_pascal(name)}"
    prefix = f"{base}-"
    counter = 2
    while connection.execute(
        select(applications.c.id).where(applications.c.incident_id_prefix == prefix)
    ).first() is not None:
        prefix = f"{base}{counter}-"
        counter += 1
    return prefix


def create_application(
    connection,
    *,
    name: str,
    description: str | None,
    permissions: list[str] | None,
    incident_id_prefix: str | None,
    created_by: str | None,
) -> dict[str, Any]:
    clean_name = name.strip()
    if not clean_name:
        raise RegistryError("Application name is required")
    granted = normalize_permissions(permissions)
    application_id = f"{_slug(clean_name)}-{secrets.token_hex(3)}"
    while connection.execute(
        select(applications.c.id).where(applications.c.id == application_id)
    ).first() is not None:
        application_id = f"{_slug(clean_name)}-{secrets.token_hex(3)}"
    now = utcnow()
    connection.execute(
        applications.insert().values(
            id=application_id,
            name=clean_name,
            description=(description or "").strip() or None,
            incident_id_prefix=_unique_prefix(connection, incident_id_prefix, clean_name),
            permissions=",".join(granted),
            status="active",
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
    )
    return get_application(connection, application_id)


def update_application(
    connection,
    application_id: str,
    *,
    name: str | None = None,
    description: str | None = None,
    permissions: list[str] | None = None,
) -> dict[str, Any]:
    _application_row(connection, application_id)
    values: dict[str, Any] = {"updated_at": utcnow()}
    if name is not None:
        if not name.strip():
            raise RegistryError("Application name is required")
        values["name"] = name.strip()
    if description is not None:
        values["description"] = description.strip() or None
    if permissions is not None:
        values["permissions"] = ",".join(normalize_permissions(permissions))
    connection.execute(update(applications).where(applications.c.id == application_id).values(**values))
    return get_application(connection, application_id)


def set_application_status(connection, application_id: str, *, active: bool) -> dict[str, Any]:
    _application_row(connection, application_id)
    now = utcnow()
    connection.execute(
        update(applications)
        .where(applications.c.id == application_id)
        .values(
            status="active" if active else "inactive",
            deactivated_at=None if active else now,
            updated_at=now,
        )
    )
    return get_application(connection, application_id)


def issue_token(
    connection,
    application_id: str,
    *,
    name: str | None = None,
    expires_in_days: int | None = None,
    created_by: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Create a token. Returns ``(token_metadata, raw_token)``; the raw token is not stored."""
    row = _application_row(connection, application_id)
    if row.status != "active":
        raise RegistryError("Cannot issue tokens for an inactive application")
    if expires_in_days is not None and not 1 <= expires_in_days <= 3650:
        raise RegistryError("expires_in_days must be between 1 and 3650")
    now = utcnow()
    active = connection.execute(
        select(func.count())
        .select_from(tokens)
        .where(
            and_(
                tokens.c.application_id == application_id,
                tokens.c.revoked_at.is_(None),
                (tokens.c.expires_at.is_(None)) | (tokens.c.expires_at > now),
            )
        )
    ).scalar_one()
    if active >= MAX_ACTIVE_TOKENS:
        raise RegistryError(f"An application can have at most {MAX_ACTIVE_TOKENS} active tokens; revoke one first")
    raw, prefix, digest = generate_token()
    token_id = f"tok_{secrets.token_hex(8)}"
    connection.execute(
        tokens.insert().values(
            id=token_id,
            application_id=application_id,
            name=(name or "").strip()[:120] or f"Token {now:%Y-%m-%d %H:%M}",
            token_hash=digest,
            token_prefix=prefix,
            created_by=created_by,
            created_at=now,
            expires_at=now + timedelta(days=expires_in_days) if expires_in_days else None,
        )
    )
    token_row = connection.execute(select(tokens).where(tokens.c.id == token_id)).one()
    return _token_view(token_row, now), raw


def _token_row(connection, application_id: str, token_id: str):
    row = connection.execute(
        select(tokens).where(and_(tokens.c.id == token_id, tokens.c.application_id == application_id))
    ).first()
    if row is None:
        raise NotFoundError(f"Token not found: {token_id}")
    return row


def revoke_token(connection, application_id: str, token_id: str, *, revoked_by: str | None) -> dict[str, Any]:
    row = _token_row(connection, application_id, token_id)
    if row.revoked_at is None:
        connection.execute(
            update(tokens).where(tokens.c.id == token_id).values(revoked_at=utcnow(), revoked_by=revoked_by)
        )
    return _token_view(_token_row(connection, application_id, token_id))


def rotate_token(
    connection,
    application_id: str,
    token_id: str,
    *,
    grace_hours: int = 24,
    expires_in_days: int | None = None,
    created_by: str | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Issue a replacement token and let the old one expire after ``grace_hours``.

    Both tokens work during the grace period, so clients switch without downtime.
    ``grace_hours=0`` revokes the old token immediately.
    """
    if not 0 <= grace_hours <= 720:
        raise RegistryError("grace_hours must be between 0 and 720")
    old = _token_row(connection, application_id, token_id)
    if _token_view(old)["status"] != "active":
        raise RegistryError("Only an active token can be rotated")
    new_view, raw = issue_token(
        connection,
        application_id,
        name=f"{old.name} (rotated)"[:120],
        expires_in_days=expires_in_days,
        created_by=created_by,
    )
    if grace_hours == 0:
        old_view = revoke_token(connection, application_id, token_id, revoked_by=created_by)
    else:
        grace_end = utcnow() + timedelta(hours=grace_hours)
        if old.expires_at is None or old.expires_at > grace_end:
            connection.execute(update(tokens).where(tokens.c.id == token_id).values(expires_at=grace_end))
        old_view = _token_view(_token_row(connection, application_id, token_id))
    return new_view, raw, old_view


# ============================================================
# MCP RUNTIME LOOKUPS
# ============================================================


def find_token(connection, token_hash: str, *, now: datetime | None = None) -> dict[str, Any] | None:
    """Valid (active, unexpired, unrevoked) token for an active application, by hash."""
    current = now or utcnow()
    row = connection.execute(
        select(
            tokens.c.id.label("token_id"),
            tokens.c.expires_at,
            tokens.c.revoked_at,
            tokens.c.last_used_at,
            applications.c.id.label("application_id"),
            applications.c.name,
            applications.c.description,
            applications.c.incident_id_prefix,
            applications.c.permissions,
            applications.c.status,
        )
        .select_from(tokens.join(applications, tokens.c.application_id == applications.c.id))
        .where(tokens.c.token_hash == token_hash)
    ).first()
    if row is None or row.revoked_at is not None or row.status != "active":
        return None
    if row.expires_at is not None and row.expires_at <= current:
        return None
    return dict(row._mapping)


def touch_token(connection, token_id: str) -> None:
    connection.execute(update(tokens).where(tokens.c.id == token_id).values(last_used_at=utcnow()))


def active_applications(connection) -> list[dict[str, Any]]:
    rows = connection.execute(select(applications).where(applications.c.status == "active")).all()
    return [dict(row._mapping) for row in rows]


# ============================================================
# ACCESS REQUESTS
# ============================================================


def _request_view(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "application_name": row.application_name,
        "description": row.description,
        "owning_team": row.owning_team,
        "contact": row.contact,
        "environment": row.environment,
        "permissions": [value for value in (row.permissions or "").split(",") if value],
        "incident_id_prefix": row.incident_id_prefix,
        "access_days": row.access_days,
        "status": row.status,
        "requested_by": row.requested_by,
        "requested_at": row.requested_at,
        "decided_by": row.decided_by,
        "decided_at": row.decided_at,
        "decision_reason": row.decision_reason,
        "application_id": row.application_id,
        "channel": getattr(row, "channel", None) or "portal",
        "email": getattr(row, "email", None),
        "email_verified": getattr(row, "email_verified_at", None) is not None,
        "verification_pending": (
            getattr(row, "verification_token_hash", None) is not None
            and getattr(row, "email_verified_at", None) is None
        ),
        "retrieval_issued": getattr(row, "retrieval_token_hash", None) is not None,
        "retrieval_expires_at": getattr(row, "retrieval_expires_at", None),
        "retrieved_at": getattr(row, "retrieved_at", None),
    }


def _request_row(connection, request_id: str):
    row = connection.execute(select(access_requests).where(access_requests.c.id == request_id)).first()
    if row is None:
        raise NotFoundError(f"Access request not found: {request_id}")
    return row


def create_access_request(
    connection,
    *,
    application_name: str,
    description: str | None,
    owning_team: str | None,
    contact: str | None,
    environment: str | None,
    permissions: list[str] | None,
    incident_id_prefix: str | None,
    access_days: int | None,
    requested_by: str,
) -> dict[str, Any]:
    name = application_name.strip()
    if not name:
        raise RegistryError("Application name is required")
    prefix = (incident_id_prefix or "").strip() or None
    if prefix and not re.fullmatch(r"INC-[A-Za-z0-9._-]+-", prefix):
        raise RegistryError("incident_id_prefix must look like INC-Name- (letters, digits, . _ -)")
    request_id = secrets.token_hex(8)
    connection.execute(
        access_requests.insert().values(
            id=request_id,
            application_name=name,
            description=(description or "").strip() or None,
            owning_team=(owning_team or "").strip() or None,
            contact=(contact or "").strip() or None,
            environment=(environment or "").strip() or None,
            permissions=",".join(normalize_permissions(permissions)),
            incident_id_prefix=prefix,
            access_days=access_days,
            status="pending",
            requested_by=requested_by,
            requested_at=utcnow(),
        )
    )
    return _request_view(_request_row(connection, request_id))


def list_access_requests(
    connection, *, requested_by: str | None = None, status: str | None = None
) -> list[dict[str, Any]]:
    query = select(access_requests).order_by(access_requests.c.requested_at.desc())
    if requested_by is not None:
        query = query.where(access_requests.c.requested_by == requested_by)
    if status is not None:
        query = query.where(access_requests.c.status == status)
    return [_request_view(row) for row in connection.execute(query).all()]


def get_access_request(connection, request_id: str) -> dict[str, Any]:
    return _request_view(_request_row(connection, request_id))


def decide_access_request(
    connection,
    request_id: str,
    *,
    status: str,
    decided_by: str,
    reason: str | None = None,
    application_id: str | None = None,
) -> dict[str, Any]:
    """Close a pending request. Only pending requests can be decided."""
    if status not in {"approved", "rejected", "cancelled"}:
        raise RegistryError(f"Invalid request decision: {status}")
    row = _request_row(connection, request_id)
    if row.status != "pending":
        raise RegistryError(f"Access request is already {row.status}")
    connection.execute(
        update(access_requests)
        .where(access_requests.c.id == request_id)
        .values(
            status=status,
            decided_by=decided_by,
            decided_at=utcnow(),
            decision_reason=(reason or "").strip() or None,
            application_id=application_id,
        )
    )
    return _request_view(_request_row(connection, request_id))


VERIFICATION_TTL_HOURS = 72
RETRIEVAL_TTL_HOURS = 48


def hash_public_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def create_public_access_request(
    connection,
    *,
    application_name: str,
    description: str | None,
    owning_team: str | None,
    contact: str | None,
    environment: str | None,
    email: str,
    requested_by: str,
    verification_ttl_hours: int = VERIFICATION_TTL_HOURS,
) -> tuple[dict[str, Any], str]:
    """File a public request. Returns ``(view, raw_verification_token)``.

    The raw token goes into the verification email link; only its hash is
    stored. Public requests carry no permissions or prefix — the admin
    decides those at approval time.
    """
    name = application_name.strip()
    if not name:
        raise RegistryError("Application name is required")
    address = email.strip().lower()
    if not re.fullmatch(r"[^@\s]{1,120}@[^@\s]{1,190}", address):
        raise RegistryError("A valid email address is required")
    pending_same_email = connection.execute(
        select(func.count())
        .select_from(access_requests)
        .where(and_(access_requests.c.email == address, access_requests.c.status == "pending"))
    ).scalar() or 0
    if pending_same_email >= 3:
        raise RegistryError("This email already has pending requests; wait for a decision first")
    raw = secrets.token_urlsafe(32)
    request_id = secrets.token_hex(8)
    connection.execute(
        access_requests.insert().values(
            id=request_id,
            application_name=name,
            description=(description or "").strip() or None,
            owning_team=(owning_team or "").strip() or None,
            contact=(contact or "").strip() or None,
            environment=(environment or "").strip() or None,
            permissions=",".join(normalize_permissions(None)),
            incident_id_prefix=None,
            access_days=None,
            status="pending",
            requested_by=requested_by,
            requested_at=utcnow(),
            channel="public",
            email=address,
            verification_token_hash=hash_public_token(raw),
            verification_expires_at=utcnow() + timedelta(hours=verification_ttl_hours),
        )
    )
    return _request_view(_request_row(connection, request_id)), raw


def verify_access_request_email(connection, raw_token: str) -> dict[str, Any]:
    """Confirm ownership of the email address. Idempotent for a valid link."""
    token_hash = hash_public_token(raw_token)
    row = connection.execute(
        select(access_requests).where(access_requests.c.verification_token_hash == token_hash)
    ).first()
    if row is None:
        raise NotFoundError("Unknown or already-used verification link")
    if row.email_verified_at is None:
        if row.verification_expires_at is not None and row.verification_expires_at <= utcnow():
            raise RegistryError("This verification link has expired; please submit the request again")
        if row.status != "pending":
            raise RegistryError(f"This request is already {row.status}")
        connection.execute(
            update(access_requests)
            .where(access_requests.c.id == row.id)
            .values(email_verified_at=utcnow())
        )
    return _request_view(_request_row(connection, row.id))


def prepare_retrieval_link(
    connection, request_id: str, *, retrieval_ttl_hours: int = RETRIEVAL_TTL_HOURS
) -> tuple[str, datetime]:
    """Attach a single-use credential retrieval token to a request.

    Returns ``(raw_token, expires_at)``. Only the hash is stored. Called when
    an admin approves a public request.
    """
    raw = secrets.token_urlsafe(32)
    expires = utcnow() + timedelta(hours=retrieval_ttl_hours)
    connection.execute(
        update(access_requests)
        .where(access_requests.c.id == request_id)
        .values(retrieval_token_hash=hash_public_token(raw), retrieval_expires_at=expires, retrieved_at=None)
    )
    return raw, expires


def reveal_credentials(connection, raw_token: str) -> dict[str, Any]:
    """Single-use reveal. Returns the approved request view for the link.

    Marks the link as consumed atomically; a second reveal — or an expired
    or unknown link — fails. The caller attaches the application token.
    """
    token_hash = hash_public_token(raw_token)
    row = connection.execute(
        select(access_requests).where(access_requests.c.retrieval_token_hash == token_hash)
    ).first()
    if row is None:
        raise NotFoundError("Unknown or expired retrieval link")
    if row.retrieved_at is not None:
        raise RegistryError("These credentials were already retrieved. Ask the platform team for a new link if needed.")
    if row.retrieval_expires_at is not None and row.retrieval_expires_at <= utcnow():
        raise RegistryError("This retrieval link has expired. Ask the platform team for a new one.")
    result = connection.execute(
        update(access_requests)
        .where(and_(access_requests.c.id == row.id, access_requests.c.retrieved_at.is_(None)))
        .values(retrieved_at=utcnow())
    )
    if result.rowcount != 1:
        raise RegistryError("These credentials were already retrieved. Ask the platform team for a new link if needed.")
    return _request_view(_request_row(connection, row.id))


# Columns added after the first release of access requests. create_all only
# creates missing tables, so existing databases are patched here.
_REQUEST_TABLE_LATE_COLUMNS = {
    "channel": "VARCHAR(16) NOT NULL DEFAULT 'portal'",
    "email": "VARCHAR(320) NULL",
    "email_verified_at": "DATETIME NULL",
    "verification_token_hash": "VARCHAR(64) NULL",
    "verification_expires_at": "DATETIME NULL",
    "retrieval_token_hash": "VARCHAR(64) NULL",
    "retrieval_expires_at": "DATETIME NULL",
    "retrieved_at": "DATETIME NULL",
}


def _ensure_request_columns(bind) -> None:
    from sqlalchemy import inspect as sa_inspect, text as sa_text

    try:
        existing = {column["name"] for column in sa_inspect(bind).get_columns("mcp_application_requests")}
    except Exception:
        return
    if not existing:
        return
    missing = [name for name in _REQUEST_TABLE_LATE_COLUMNS if name not in existing]
    if not missing:
        return
    with bind.begin() as connection:
        for name in missing:
            connection.execute(
                sa_text(f"ALTER TABLE mcp_application_requests ADD COLUMN {name} {_REQUEST_TABLE_LATE_COLUMNS[name]}")
            )


def create_tables(bind) -> None:
    metadata.create_all(bind, checkfirst=True)
    _ensure_request_columns(bind)
