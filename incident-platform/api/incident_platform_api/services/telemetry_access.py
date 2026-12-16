"""Access control for the public browser telemetry endpoint.

Browsers cannot hold secrets, so telemetry is protected by limits instead:

- **Publishable key** (``X-Incident-Telemetry-Key`` header or ``?key=``): maps the
  event to a registered application (``telemetry_key`` in the JSON registry).
  Keys are public identifiers, like analytics IDs; they only decide ownership.
- **Allowed origins**: when the application lists ``telemetry_origins``, the
  browser ``Origin`` must be one of them.
- **Rate limit** per client IP (``TELEMETRY_RATE_LIMIT_PER_MINUTE``, default 120).
- **Size limit** (``TELEMETRY_MAX_BYTES``, default 65536).

Set ``TELEMETRY_REQUIRE_KEY=true`` (recommended when the endpoint is public)
to reject events without a valid key. Set ``TELEMETRY_TRUST_PROXY=true`` behind
the HTTPS gateway so the client IP is read from ``X-Forwarded-For``.
"""

from __future__ import annotations

import os

from fastapi import HTTPException, Request

from incident_agents.app_identity import (
    ApplicationIdentity,
    RateLimiter,
    find_application_by_telemetry_key,
    load_application_registry,
)

_limiter = RateLimiter()


def _flag(name: str) -> bool:
    return os.getenv(name, "false").strip().lower() in {"true", "1", "yes"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def client_ip(request: Request) -> str:
    if _flag("TELEMETRY_TRUST_PROXY"):
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def telemetry_origins() -> list[str]:
    """Origins registered by applications for CORS on the telemetry endpoint."""
    origins: list[str] = []
    try:
        registry = load_application_registry()
    except Exception:
        return origins
    for application in registry.values():
        for origin in application.telemetry_origins:
            if origin not in origins:
                origins.append(origin)
    return origins


def authorize_telemetry(request: Request) -> ApplicationIdentity | None:
    """Apply size, rate, key, and origin checks. Returns the owning application, if any."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > _int("TELEMETRY_MAX_BYTES", 65536):
        raise HTTPException(status_code=413, detail="Telemetry event too large")
    if not _limiter.allow(f"ip:{client_ip(request)}", _int("TELEMETRY_RATE_LIMIT_PER_MINUTE", 120)):
        raise HTTPException(status_code=429, detail="Too many telemetry events", headers={"Retry-After": "5"})
    key = request.headers.get("x-incident-telemetry-key") or request.query_params.get("key")
    application = find_application_by_telemetry_key(key)
    if key and application is None:
        raise HTTPException(status_code=401, detail="Unknown telemetry key")
    if application is None and _flag("TELEMETRY_REQUIRE_KEY"):
        raise HTTPException(status_code=401, detail="A telemetry key is required")
    if application is not None and application.telemetry_origins:
        origin = request.headers.get("origin")
        if origin and origin not in application.telemetry_origins:
            raise HTTPException(status_code=403, detail="Origin is not allowed for this telemetry key")
    return application
