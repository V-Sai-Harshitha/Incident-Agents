"""Multi-application identity for the central Incident MCP server.

Credentials identify the calling application. Clients must never be trusted
to assert their own application_id via tool arguments.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any


_current_application: ContextVar["ApplicationIdentity | None"] = ContextVar(
    "incident_mcp_application",
    default=None,
)

_REGISTRY_KEYS = (
    "MCP_APPLICATIONS_FILE",
    "MCP_APPLICATIONS_JSON",
    "MCP_APPLICATIONS",
    "MCP_AUTH_TOKEN",
    "MCP_AUTH_TOKEN_FILE",
)


@dataclass(frozen=True, slots=True)
class ApplicationIdentity:
    id: str
    name: str
    incident_id_prefix: str = ""
    access_all: bool = False
    token_fingerprint: str = ""
    expires_at: datetime | None = None
    rate_limit_per_minute: int | None = None
    webhook_url: str | None = None
    webhook_secret: str | None = None
    webhook_statuses: tuple[str, ...] = ()
    webhook_min_severity: str | None = None
    github_repository: str | None = None
    github_token: str | None = None
    github_webhook_secret: str | None = None
    telemetry_key: str | None = None
    telemetry_origins: tuple[str, ...] = ()
    # "*" grants every permission (static configuration default, for compatibility).
    permissions: frozenset[str] = frozenset({"*"})
    token_id: str | None = None
    description: str | None = None
    source: str = "config"


class ApplicationAuthError(PermissionError):
    """Raised when application credentials are missing or invalid."""


class ApplicationAccessError(PermissionError):
    """Raised when an application attempts to access another application's data."""


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_expiry(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _token_entries(entry: dict[str, Any]) -> list[tuple[str, datetime | None]]:
    """Support ``token``, ``tokens: [...]`` and ``tokens: [{token, expires_at}]``."""
    tokens: list[tuple[str, datetime | None]] = []
    default_expiry = _parse_expiry(entry.get("expires_at"))
    if entry.get("token"):
        tokens.append((str(entry["token"]).strip(), default_expiry))
    for item in entry.get("tokens") or []:
        if isinstance(item, dict):
            token = str(item.get("token") or "").strip()
            expiry = _parse_expiry(item.get("expires_at")) or default_expiry
        else:
            token, expiry = str(item).strip(), default_expiry
        if token:
            tokens.append((token, expiry))
    return [(token, expiry) for token, expiry in tokens if token]


def _parse_applications_json(payload: Any) -> list[ApplicationIdentity]:
    if isinstance(payload, dict) and "applications" in payload:
        payload = payload["applications"]
    if not isinstance(payload, list):
        raise ValueError("MCP applications config must be a list or {applications: [...]}")
    apps: list[ApplicationIdentity] = []
    for entry in payload:
        if not isinstance(entry, dict):
            raise ValueError("Each MCP application entry must be an object")
        app_id = str(entry.get("id") or "").strip()
        tokens = _token_entries(entry)
        if not app_id or not tokens:
            raise ValueError("Each MCP application requires id and token (or tokens)")
        rate_limit = entry.get("rate_limit_per_minute")

        def text(key: str) -> str | None:
            return str(entry.get(key) or "").strip() or None

        def values(key: str) -> tuple[str, ...]:
            raw = entry.get(key) or []
            if isinstance(raw, str):
                raw = raw.split(",")
            return tuple(str(item).strip() for item in raw if str(item).strip())

        base = ApplicationIdentity(
            id=app_id,
            name=str(entry.get("name") or app_id).strip() or app_id,
            incident_id_prefix=str(entry.get("incident_id_prefix") or "").strip(),
            access_all=bool(entry.get("access_all", False)),
            rate_limit_per_minute=int(rate_limit) if rate_limit not in (None, "") else None,
            webhook_url=text("webhook_url"),
            webhook_secret=text("webhook_secret"),
            webhook_statuses=tuple(value.upper() for value in values("webhook_statuses")),
            webhook_min_severity=(text("webhook_min_severity") or "").upper() or None,
            github_repository=text("github_repository"),
            github_token=text("github_token"),
            github_webhook_secret=text("github_webhook_secret"),
            telemetry_key=text("telemetry_key"),
            telemetry_origins=values("telemetry_origins"),
            permissions=frozenset(values("permissions")) or frozenset({"*"}),
        )
        for token, expiry in tokens:
            apps.append(replace(base, token_fingerprint=_hash_token(token), expires_at=expiry))
    return apps


def _read_secret_file(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def _build_registry(values: dict[str, str] | os._Environ) -> dict[str, ApplicationIdentity]:
    apps: list[ApplicationIdentity] = []

    file_path = (values.get("MCP_APPLICATIONS_FILE") or "").strip()
    if file_path:
        payload = json.loads(Path(file_path).read_text(encoding="utf-8"))
        apps.extend(_parse_applications_json(payload))

    raw_json = (values.get("MCP_APPLICATIONS_JSON") or "").strip()
    if raw_json and not apps:
        apps.extend(_parse_applications_json(json.loads(raw_json)))

    compact = (values.get("MCP_APPLICATIONS") or "").strip()
    if compact and not apps:
        for part in compact.split(","):
            piece = part.strip()
            if not piece:
                continue
            segments = piece.split(":")
            if len(segments) < 2:
                raise ValueError(
                    "MCP_APPLICATIONS entries must be id:token or id:token:prefix"
                )
            app_id, token_field, *rest = segments
            prefix = rest[0] if rest else ""
            # Several tokens separated by "|" allow rotation without downtime.
            for token in (value.strip() for value in token_field.split("|")):
                if not token:
                    continue
                apps.append(
                    ApplicationIdentity(
                        id=app_id.strip(),
                        name=app_id.strip(),
                        incident_id_prefix=prefix.strip(),
                        access_all=False,
                        token_fingerprint=_hash_token(token),
                    )
                )

    legacy = (values.get("MCP_AUTH_TOKEN") or "").strip()
    legacy_file = (values.get("MCP_AUTH_TOKEN_FILE") or "").strip()
    if not legacy and legacy_file:
        legacy = _read_secret_file(legacy_file)
    if legacy:
        operator = ApplicationIdentity(
            id="platform-operator",
            name="Platform Operator",
            incident_id_prefix="",
            access_all=True,
            token_fingerprint=_hash_token(legacy),
        )
        if not any(app.token_fingerprint == operator.token_fingerprint for app in apps):
            apps.append(operator)

    by_fingerprint: dict[str, ApplicationIdentity] = {}
    for app in apps:
        existing = by_fingerprint.get(app.token_fingerprint)
        if existing is not None and existing.id != app.id:
            raise ValueError(f"Duplicate MCP application token for {app.id}")
        by_fingerprint[app.token_fingerprint] = app
    return by_fingerprint


_registry_cache: tuple[tuple[Any, ...], dict[str, ApplicationIdentity]] | None = None
_registry_lock = threading.Lock()


def _cache_key(values: dict[str, str] | os._Environ) -> tuple[Any, ...]:
    key: list[Any] = [values.get(name, "") for name in _REGISTRY_KEYS]
    for name in ("MCP_APPLICATIONS_FILE", "MCP_AUTH_TOKEN_FILE"):
        path = (values.get(name) or "").strip()
        try:
            key.append(os.stat(path).st_mtime_ns if path else None)
        except OSError:
            key.append(None)
    return tuple(key)


def load_application_registry(
    environ: dict[str, str] | None = None,
) -> dict[str, ApplicationIdentity]:
    """Load application credentials from env/file.

    Supported configuration (first match wins for file/json forms):

    - MCP_APPLICATIONS_FILE=/run/secrets/mcp-applications.json
    - MCP_APPLICATIONS_JSON='[{"id":"service-a","tokens":["..."],"incident_id_prefix":"INC-ServiceA-"}]'
    - MCP_APPLICATIONS=service-a:token1|token2:INC-ServiceA-,service-b:token:INC-ServiceB-

    Operator token (access_all=true): MCP_AUTH_TOKEN or MCP_AUTH_TOKEN_FILE.

    The parsed registry is cached until the relevant settings or files change.
    """
    global _registry_cache
    if environ is not None:
        return _build_registry(environ)
    key = _cache_key(os.environ)
    with _registry_lock:
        if _registry_cache is not None and _registry_cache[0] == key:
            return _registry_cache[1]
        registry = _build_registry(os.environ)
        _registry_cache = (key, registry)
        return registry


def auth_required(environ: dict[str, str] | None = None) -> bool:
    values = os.environ if environ is None else environ
    explicit = (values.get("MCP_AUTH_REQUIRED") or "").strip().lower()
    if explicit in {"true", "1", "yes"}:
        return True
    if explicit in {"false", "0", "no"}:
        return False
    transport = (values.get("MCP_TRANSPORT") or "stdio").strip().lower()
    if transport != "streamable-http":
        return False
    return bool(load_application_registry(environ)) or (environ is None and registry_database_enabled())


def resolve_bearer_application(
    authorization_header: str | None,
    *,
    environ: dict[str, str] | None = None,
    now: datetime | None = None,
) -> ApplicationIdentity | None:
    registry = load_application_registry(environ)
    if not registry and not (environ is None and registry_database_enabled()):
        return None
    if not authorization_header:
        return None
    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    fingerprint = _hash_token(token.strip())
    application = registry.get(fingerprint)
    if application is None and environ is None:
        application = _lookup_database_token(fingerprint)
    if application is None:
        return None
    if application.expires_at is not None and (now or datetime.now(timezone.utc)) >= application.expires_at:
        return None
    return application


def find_application(application_id: str | None) -> ApplicationIdentity | None:
    if not application_id:
        return None
    for application in list_applications():
        if application.id == application_id:
            return application
    return None


def find_application_by_repository(repository: str | None) -> ApplicationIdentity | None:
    """Application whose ``github_repository`` matches ``owner/name`` (case-insensitive)."""
    if not repository:
        return None
    wanted = repository.strip().lower()
    for application in list_applications():
        if (application.github_repository or "").lower() == wanted:
            return application
    return None


def find_application_by_telemetry_key(key: str | None) -> ApplicationIdentity | None:
    """Publishable browser key -> application. Keys are public identifiers, not secrets."""
    if not key:
        return None
    for application in list_applications():
        if application.telemetry_key and hmac.compare_digest(application.telemetry_key, key.strip()):
            return application
    return None


# ============================================================
# DATABASE-REGISTERED APPLICATIONS (portal Application Management)
# ============================================================

_logger = logging.getLogger(__name__)
_db_token_cache: dict[str, tuple[float, ApplicationIdentity | None]] = {}
_db_apps_cache: tuple[float, str, list[ApplicationIdentity]] | None = None
_db_tables_ready: set[str] = set()
_db_lock = threading.Lock()
_TOUCH_INTERVAL = timedelta(seconds=60)


def _cache_seconds() -> float:
    try:
        return max(0.0, float(os.getenv("MCP_TOKEN_CACHE_SECONDS", "5")))
    except ValueError:
        return 5.0


def registry_database_enabled() -> bool:
    from incident_agents.database import platform_database_url

    return platform_database_url() is not None


def _registry_engine():
    from incident_agents.database import platform_database_url, shared_engine

    url = platform_database_url()
    if url is None:
        return None
    engine = shared_engine(url)
    if url not in _db_tables_ready:
        from incident_agents.app_registry import create_tables

        create_tables(engine)
        _db_tables_ready.add(url)
    return engine


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def _lookup_database_token(fingerprint: str) -> ApplicationIdentity | None:
    """Validate a token against ``mcp_application_tokens`` (cached for MCP_TOKEN_CACHE_SECONDS)."""
    ttl = _cache_seconds()
    now = time.monotonic()
    with _db_lock:
        cached = _db_token_cache.get(fingerprint)
    if cached is not None and now - cached[0] < ttl:
        return cached[1]
    identity: ApplicationIdentity | None = None
    try:
        engine = _registry_engine()
        if engine is not None:
            from incident_agents.app_registry import find_token, touch_token, utcnow

            with engine.begin() as connection:
                row = find_token(connection, fingerprint)
                if row is not None:
                    if row["last_used_at"] is None or utcnow() - row["last_used_at"] > _TOUCH_INTERVAL:
                        touch_token(connection, row["token_id"])
                    identity = ApplicationIdentity(
                        id=row["application_id"],
                        name=row["name"],
                        incident_id_prefix=row["incident_id_prefix"],
                        token_fingerprint=fingerprint,
                        expires_at=_aware(row["expires_at"]),
                        permissions=frozenset(value for value in row["permissions"].split(",") if value),
                        token_id=row["token_id"],
                        description=row["description"],
                        source="database",
                    )
    except Exception:
        # Fail closed: an unreachable registry never authenticates anyone.
        _logger.warning("Application registry lookup failed", exc_info=True)
        return None
    with _db_lock:
        if len(_db_token_cache) > 10_000:
            _db_token_cache.clear()
        _db_token_cache[fingerprint] = (now, identity)
    return identity


def _database_applications() -> list[ApplicationIdentity]:
    global _db_apps_cache
    from incident_agents.database import platform_database_url

    url = platform_database_url()
    if url is None:
        return []
    now = time.monotonic()
    with _db_lock:
        cached = _db_apps_cache
    if cached is not None and cached[1] == url and now - cached[0] < _cache_seconds():
        return cached[2]
    try:
        from incident_agents.app_registry import active_applications

        with _registry_engine().connect() as connection:
            rows = active_applications(connection)
    except Exception:
        _logger.warning("Application registry listing failed", exc_info=True)
        return cached[2] if cached is not None else []
    apps = [
        ApplicationIdentity(
            id=row["id"],
            name=row["name"],
            incident_id_prefix=row["incident_id_prefix"],
            permissions=frozenset(value for value in row["permissions"].split(",") if value),
            description=row["description"],
            source="database",
        )
        for row in rows
    ]
    with _db_lock:
        _db_apps_cache = (now, url, apps)
    return apps


def clear_registry_caches() -> None:
    """Drop cached token and application lookups (tests and admin tooling)."""
    global _db_apps_cache, _registry_cache
    with _db_lock:
        _db_token_cache.clear()
        _db_apps_cache = None
    with _registry_lock:
        _registry_cache = None


def list_applications() -> list[ApplicationIdentity]:
    """Every known application: static configuration first, then active registered ones."""
    seen: dict[str, ApplicationIdentity] = {}
    for application in load_application_registry().values():
        seen.setdefault(application.id, application)
    for application in _database_applications():
        seen.setdefault(application.id, application)
    return list(seen.values())


def has_permission(application: ApplicationIdentity, permission: str) -> bool:
    return application.access_all or "*" in application.permissions or permission in application.permissions


def require_permission(permission: str) -> ApplicationIdentity:
    application = require_application()
    if not has_permission(application, permission):
        raise ApplicationAccessError(
            f"Application '{application.id}' is not permitted to use '{permission}'"
        )
    return application


class RateLimiter:
    """In-process token bucket per application."""

    def __init__(self) -> None:
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, per_minute: int, now: float | None = None) -> bool:
        if per_minute <= 0:
            return True
        current = time.monotonic() if now is None else now
        capacity = float(per_minute)
        with self._lock:
            tokens, updated = self._buckets.get(key, (capacity, current))
            tokens = min(capacity, tokens + (current - updated) * capacity / 60.0)
            if tokens < 1.0:
                self._buckets[key] = (tokens, current)
                return False
            self._buckets[key] = (tokens - 1.0, current)
            return True


def rate_limit_for(application: ApplicationIdentity) -> int:
    if application.rate_limit_per_minute is not None:
        return application.rate_limit_per_minute
    try:
        return int(os.getenv("MCP_RATE_LIMIT_PER_MINUTE", "0"))
    except ValueError:
        return 0


def set_current_application(application: ApplicationIdentity | None):
    return _current_application.set(application)


def reset_current_application(token) -> None:
    _current_application.reset(token)


def get_current_application() -> ApplicationIdentity | None:
    return _current_application.get()


def require_application() -> ApplicationIdentity:
    application = get_current_application()
    if application is not None:
        return application
    if not auth_required():
        return ApplicationIdentity(
            id="local-dev",
            name="Local Development",
            access_all=True,
        )
    raise ApplicationAuthError("Authenticated application identity is required")


def infer_application_id(
    *,
    incident_id: str,
    application_id: str | None = None,
    source: str | None = None,
) -> str | None:
    if application_id:
        return application_id
    known = list_applications()
    for app in known:
        if app.incident_id_prefix and incident_id.startswith(app.incident_id_prefix):
            return app.id
    if source:
        normalized = source.strip().lower()
        for app in known:
            if app.id.lower() == normalized or app.name.lower() == normalized:
                return app.id
    return None


def assert_can_access_report(
    *,
    incident_id: str,
    application_id: str | None,
    source: str | None = None,
    application: ApplicationIdentity | None = None,
) -> None:
    caller = application or require_application()
    if caller.access_all:
        return
    owner = infer_application_id(
        incident_id=incident_id,
        application_id=application_id,
        source=source,
    )
    if owner is None:
        # Legacy unscoped reports: allow only when incident_id matches caller's prefix.
        if caller.incident_id_prefix and incident_id.startswith(caller.incident_id_prefix):
            return
        raise ApplicationAccessError(
            f"Incident report not authorized for application '{caller.id}'"
        )
    if not hmac.compare_digest(owner, caller.id):
        raise ApplicationAccessError(
            f"Incident report not authorized for application '{caller.id}'"
        )


def assert_incident_id_allowed(incident_id: str, application: ApplicationIdentity) -> None:
    """Applications may only create incidents inside their registered ID prefix."""
    if application.access_all or not application.incident_id_prefix:
        return
    enforce = os.getenv("MCP_ENFORCE_INCIDENT_ID_PREFIX", "true").strip().lower()
    if enforce in {"false", "0", "no"}:
        return
    if not incident_id.startswith(application.incident_id_prefix):
        raise ApplicationAccessError(
            f"incident_id must start with '{application.incident_id_prefix}' "
            f"for application '{application.id}'"
        )


def stamp_event_metadata(metadata: dict[str, Any] | None, application: ApplicationIdentity) -> dict[str, Any]:
    stamped = dict(metadata or {})
    supplied = str(stamped.pop("application_id", "") or "").strip()
    if application.access_all and supplied:
        # Trusted operator acting on behalf of an application keeps its ownership.
        stamped["application_id"] = supplied
        stamped.setdefault("application_name", supplied)
        stamped["submitted_by"] = application.id
        return stamped
    # Never trust client-supplied application identity.
    stamped["application_id"] = application.id
    stamped["application_name"] = application.name
    if application.incident_id_prefix:
        stamped.setdefault("incident_id_prefix", application.incident_id_prefix)
    return stamped
