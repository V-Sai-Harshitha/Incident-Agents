"""ASGI middleware that resolves per-application MCP credentials.

Pure ASGI (not BaseHTTPMiddleware) so Streamable HTTP streaming is preserved.
"""

from __future__ import annotations

import asyncio
import json

from incident_agents.app_identity import (
    RateLimiter,
    auth_required,
    rate_limit_for,
    reset_current_application,
    resolve_bearer_application,
    set_current_application,
)
from incident_agents.metrics import MCP_REQUESTS

# /github/webhook authenticates with GitHub's HMAC signature instead of a bearer token.
_UNAUTHENTICATED_PATHS = {"/metrics", "/github/webhook"}

_UNAUTHORIZED_DETAIL = (
    "This is the MCP endpoint for registered applications, not a web page. "
    "Every request needs an 'Authorization: Bearer <application token>' header. "
    "Request a token at /request-access; operators use the portal at /api/dashboard."
)


async def _reject(
    send,
    status: int,
    error: str,
    headers: list[tuple[bytes, bytes]] | None = None,
    detail: str | None = None,
) -> None:
    payload = {"error": error, **({"detail": detail} if detail else {})}
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                *(headers or []),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class ApplicationAuthMiddleware:
    def __init__(self, app, rate_limiter: RateLimiter | None = None) -> None:
        self.app = app
        self.rate_limiter = rate_limiter or RateLimiter()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope.get("path") in _UNAUTHENTICATED_PATHS:
            await self.app(scope, receive, send)
            return

        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        # Token validation may query the application registry; keep it off the event loop.
        application = await asyncio.to_thread(resolve_bearer_application, headers.get("authorization"))
        if application is None and await asyncio.to_thread(auth_required):
            MCP_REQUESTS.labels(application="unknown", outcome="unauthorized").inc()
            await _reject(
                send,
                401,
                "Unauthorized",
                [(b"www-authenticate", b'Bearer realm="incident-mcp"')],
                _UNAUTHORIZED_DETAIL,
            )
            return

        if application is not None and not self.rate_limiter.allow(
            application.id,
            rate_limit_for(application),
        ):
            MCP_REQUESTS.labels(application=application.id, outcome="rate_limited").inc()
            await _reject(send, 429, "Too Many Requests", [(b"retry-after", b"1")])
            return

        MCP_REQUESTS.labels(
            application=application.id if application else "local-dev",
            outcome="accepted",
        ).inc()
        token = set_current_application(application)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_application(token)
