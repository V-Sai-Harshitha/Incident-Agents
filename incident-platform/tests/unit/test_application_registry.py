"""Application registration and MCP bearer token lifecycle."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import logging

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select, text, update
from sqlalchemy.orm import sessionmaker

from incident_agents import app_identity, app_registry
from incident_agents.app_identity import (
    clear_registry_caches,
    resolve_bearer_application,
    set_current_application,
    reset_current_application,
)
from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def platform(tmp_path, monkeypatch):
    """Operator API and MCP token validation sharing one database."""
    url = f"sqlite:///{tmp_path / 'platform.db'}"
    monkeypatch.setenv("INCIDENT_REPORT_DATABASE_URL", url)
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MCP_TOKEN_CACHE_SECONDS", "0")
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    clear_registry_caches()
    engine = create_engine(url, connect_args={"check_same_thread": False})
    create_tables(engine)
    session = sessionmaker(bind=engine)

    def override_db():
        db = session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    admin = client.post(
        "/api/auth/signup",
        json={"name": "Admin", "email": "admin@example.com", "password": "valid-password"},
    ).json()
    headers = {"Authorization": f"Bearer {admin['access_token']}"}
    try:
        yield client, headers, engine
    finally:
        app.dependency_overrides.clear()
        clear_registry_caches()
        Base.metadata.drop_all(engine)
        app_registry.metadata.drop_all(engine)
        engine.dispose()


def _register(client, headers, name="Checkout Service", **extra):
    response = client.post(
        "/api/admin/applications",
        headers=headers,
        json={"name": name, "description": "Payments team", **extra},
    )
    assert response.status_code == 201, response.text
    return response


# ------------------------------------------------------------------
# Generation and hashing
# ------------------------------------------------------------------


def test_tokens_are_random_prefixed_and_hashed_with_sha256():
    tokens = [app_registry.generate_token() for _ in range(500)]
    raws = {raw for raw, _, _ in tokens}
    assert len(raws) == 500
    raw, prefix, digest = tokens[0]
    assert raw.startswith("ipt_") and len(raw) == 4 + 43  # 32 random bytes, base64url
    assert prefix == raw[:12]
    assert digest == hashlib.sha256(raw.encode()).hexdigest()
    assert app_registry.hash_token(f"  {raw} ") == digest


def test_registration_generates_ids_and_shows_token_once(platform, caplog):
    client, headers, engine = platform
    caplog.set_level(logging.DEBUG)
    response = _register(client, headers)
    body = response.json()
    raw = body["credentials"]["token"]
    application = body["application"]

    assert response.headers["cache-control"] == "no-store"
    assert application["id"].startswith("checkout-service-") and len(application["id"]) == len("checkout-service-") + 6
    assert application["incident_id_prefix"] == "INC-CheckoutService-"
    assert application["permissions"] == ["incidents:submit", "incidents:read", "incidents:status"]
    assert "shown only once" in body["credentials"]["warning"]

    # Later reads never include the token or its hash.
    for listing in (client.get("/api/admin/applications", headers=headers).text,
                    client.get(f"/api/admin/applications/{application['id']}", headers=headers).text):
        assert raw not in listing
        assert app_registry.hash_token(raw) not in listing
        assert raw[:12] in listing  # the display prefix identifies the token

    # Only the hash is stored, and the token never reaches the logs.
    with engine.connect() as connection:
        dump = " ".join(str(value) for row in connection.execute(select(app_registry.tokens)) for value in row)
    assert raw not in dump and app_registry.hash_token(raw) in dump
    assert raw not in caplog.text

    second = _register(client, headers).json()["application"]
    assert second["id"] != application["id"]
    assert second["incident_id_prefix"] == "INC-CheckoutService2-"


def test_only_portal_admins_manage_applications_and_tokens_are_separate(platform):
    client, headers, _ = platform
    raw = _register(client, headers).json()["credentials"]["token"]
    assert client.get("/api/admin/applications").status_code == 401
    # An application token is not a portal login.
    assert client.get("/api/admin/applications", headers={"Authorization": f"Bearer {raw}"}).status_code == 401
    created = client.post("/api/auth/users", headers=headers,
                          json={"name": "Approver", "email": "approver@example.com",
                                "password": "valid-password", "role": "approver"})
    assert created.status_code == 201
    approver = client.post("/api/auth/login", json={"email": "approver@example.com", "password": "valid-password"}).json()
    assert client.get("/api/admin/applications",
                      headers={"Authorization": f"Bearer {approver['access_token']}"}).status_code == 403
    # A portal session is not an MCP credential.
    assert resolve_bearer_application(f"Bearer {approver['access_token']}") is None
    assert resolve_bearer_application(f"Bearer {raw}").id is not None


# ------------------------------------------------------------------
# Validation, expiry, revocation, rotation, deactivation
# ------------------------------------------------------------------


def test_token_resolves_to_application_identity_and_permissions(platform):
    client, headers, _ = platform
    body = _register(client, headers, permissions=["incidents:read"]).json()
    identity = resolve_bearer_application(f"Bearer {body['credentials']['token']}")
    assert identity.id == body["application"]["id"]
    assert identity.incident_id_prefix == "INC-CheckoutService-"
    assert identity.permissions == frozenset({"incidents:read"})
    assert identity.token_id == body["credentials"]["token_details"]["id"]
    assert not identity.access_all
    assert resolve_bearer_application("Bearer ipt_not-a-real-token") is None
    assert resolve_bearer_application(body["credentials"]["token"]) is None  # missing "Bearer"


def test_expired_and_revoked_tokens_are_rejected(platform):
    client, headers, engine = platform
    body = _register(client, headers).json()
    app_id = body["application"]["id"]
    raw = body["credentials"]["token"]
    token_id = body["credentials"]["token_details"]["id"]

    with engine.begin() as connection:
        connection.execute(update(app_registry.tokens).where(app_registry.tokens.c.id == token_id)
                           .values(expires_at=app_registry.utcnow() - timedelta(seconds=1)))
    assert resolve_bearer_application(f"Bearer {raw}") is None
    listing = client.get(f"/api/admin/applications/{app_id}", headers=headers).json()
    assert listing["tokens"][0]["status"] == "expired"

    second = client.post(f"/api/admin/applications/{app_id}/tokens", headers=headers,
                         json={"name": "Staging", "expires_in_days": 30}).json()
    assert resolve_bearer_application(f"Bearer {second['token']}") is not None
    revoked = client.post(f"/api/admin/applications/{app_id}/tokens/{second['token_details']['id']}/revoke",
                          headers=headers).json()
    assert revoked["status"] == "revoked" and revoked["revoked_by"] == "admin@example.com"
    assert resolve_bearer_application(f"Bearer {second['token']}") is None


def test_multiple_tokens_and_zero_downtime_rotation(platform):
    client, headers, _ = platform
    body = _register(client, headers).json()
    app_id = body["application"]["id"]
    old_raw = body["credentials"]["token"]
    old_id = body["credentials"]["token_details"]["id"]

    rotated = client.post(f"/api/admin/applications/{app_id}/tokens/{old_id}/rotate", headers=headers,
                          json={"grace_hours": 24})
    assert rotated.status_code == 200 and rotated.headers["cache-control"] == "no-store"
    new_raw = rotated.json()["credentials"]["token"]
    assert new_raw != old_raw
    # During the grace period both tokens authenticate as the same application.
    assert resolve_bearer_application(f"Bearer {old_raw}").id == app_id
    assert resolve_bearer_application(f"Bearer {new_raw}").id == app_id
    grace_end = rotated.json()["previous_token"]["expires_at"]
    assert grace_end is not None
    later = datetime.fromisoformat(grace_end).replace(tzinfo=timezone.utc) + timedelta(seconds=1)
    assert resolve_bearer_application(f"Bearer {old_raw}", now=later) is None
    assert resolve_bearer_application(f"Bearer {new_raw}", now=later) is not None

    immediate = client.post(
        f"/api/admin/applications/{app_id}/tokens/{rotated.json()['credentials']['token_details']['id']}/rotate",
        headers=headers, json={"grace_hours": 0},
    ).json()
    assert resolve_bearer_application(f"Bearer {new_raw}") is None
    assert resolve_bearer_application(f"Bearer {immediate['credentials']['token']}") is not None
    tokens = client.get(f"/api/admin/applications/{app_id}", headers=headers).json()["tokens"]
    assert [token["status"] for token in tokens].count("active") == 2  # grace-period token + newest


def test_deactivating_an_application_rejects_all_tokens(platform):
    client, headers, _ = platform
    body = _register(client, headers).json()
    app_id = body["application"]["id"]
    extra = client.post(f"/api/admin/applications/{app_id}/tokens", headers=headers, json={}).json()["token"]
    client.post(f"/api/admin/applications/{app_id}/deactivate", headers=headers)
    assert resolve_bearer_application(f"Bearer {body['credentials']['token']}") is None
    assert resolve_bearer_application(f"Bearer {extra}") is None
    assert client.post(f"/api/admin/applications/{app_id}/tokens", headers=headers, json={}).status_code == 422
    client.post(f"/api/admin/applications/{app_id}/activate", headers=headers)
    assert resolve_bearer_application(f"Bearer {extra}") is not None


def test_invalid_admin_input_is_rejected(platform):
    client, headers, _ = platform
    bad_permission = client.post("/api/admin/applications", headers=headers,
                                 json={"name": "X", "permissions": ["admin:everything"]})
    assert bad_permission.status_code == 422
    bad_prefix = client.post("/api/admin/applications", headers=headers,
                             json={"name": "X", "incident_id_prefix": "orders"})
    assert bad_prefix.status_code == 422
    assert client.post("/api/admin/applications/missing/tokens", headers=headers, json={}).status_code == 404


# ------------------------------------------------------------------
# MCP enforcement: permissions and isolation
# ------------------------------------------------------------------


async def _call(identity, tool: str, arguments: dict):
    from mcp import Client

    import incident_agents.mcp.server as server

    token = set_current_application(identity)
    try:
        async with Client(server.mcp, raise_exceptions=True) as client:
            return await client.call_tool(tool, arguments)
    finally:
        reset_current_application(token)


def _event(incident_id: str, **metadata) -> dict:
    return {
        "incident_id": incident_id,
        "incident_timestamp": "2026-01-15T10:00:00Z",
        "component": "api",
        "message": "boom",
        "metadata": metadata,
    }


@pytest.mark.anyio
async def test_permissions_are_enforced_per_tool(platform, monkeypatch):
    client, headers, _ = platform
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    reader = resolve_bearer_application(
        f"Bearer {_register(client, headers, name='Reader', permissions=['incidents:read']).json()['credentials']['token']}"
    )
    denied = await _call(reader, "analyze_incident", {"event": _event("INC-Reader-1")})
    assert denied.is_error and "incidents:submit" in denied.content[0].text
    assert not (await _call(reader, "list_incident_reports", {})).is_error
    status = await _call(reader, "get_incident_status", {"incident_id": "INC-Reader-1"})
    assert status.is_error and "incidents:status" in status.content[0].text


@pytest.mark.anyio
async def test_identity_comes_from_token_and_applications_are_isolated(platform, monkeypatch):
    client, headers, _ = platform
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    a = resolve_bearer_application(f"Bearer {_register(client, headers, name='Alpha').json()['credentials']['token']}")
    b = resolve_bearer_application(f"Bearer {_register(client, headers, name='Beta').json()['credentials']['token']}")

    # A caller-supplied application_id is ignored; the token decides ownership.
    created = await _call(a, "analyze_incident", {"event": _event("INC-Alpha-1", application_id=b.id)})
    assert not created.is_error, created.content
    assert created.structured_content["application_id"] == a.id

    forged = await _call(b, "analyze_incident", {"event": _event("INC-Alpha-2")})
    assert forged.is_error and "must start with 'INC-Beta-'" in forged.content[0].text

    hidden = await _call(b, "get_incident_report", {"incident_id": "INC-Alpha-1"})
    assert hidden.is_error and "not authorized" in hidden.content[0].text
    listed = await _call(b, "list_incident_reports", {})
    assert listed.structured_content["result"] == []
    owned = await _call(a, "list_incident_reports", {})
    assert [item["incident_id"] for item in owned.structured_content["result"]] == ["INC-Alpha-1"]


def test_mcp_http_requests_are_validated_on_every_call(platform, monkeypatch):
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from incident_agents.app_identity import require_application
    from incident_agents.mcp.auth_middleware import ApplicationAuthMiddleware

    client, headers, _ = platform
    body = _register(client, headers).json()
    raw, app_id = body["credentials"]["token"], body["application"]["id"]

    async def whoami(request):
        return JSONResponse({"id": require_application().id})

    mcp_app = Starlette(routes=[Route("/mcp", whoami, methods=["POST"])])
    mcp_app.add_middleware(ApplicationAuthMiddleware)
    mcp = TestClient(mcp_app)
    assert mcp.post("/mcp").status_code == 401
    ok = mcp.post("/mcp", headers={"Authorization": f"Bearer {raw}"})
    assert ok.status_code == 200 and ok.json() == {"id": app_id}
    client.post(f"/api/admin/applications/{app_id}/tokens/{body['credentials']['token_details']['id']}/revoke",
                headers=headers)
    assert mcp.post("/mcp", headers={"Authorization": f"Bearer {raw}"}).status_code == 401


def test_registered_applications_join_the_lookup_used_by_reports(platform):
    client, headers, _ = platform
    application = _register(client, headers, name="Gamma").json()["application"]
    assert app_identity.find_application(application["id"]).incident_id_prefix == "INC-Gamma-"
    assert app_identity.infer_application_id(incident_id="INC-Gamma-123") == application["id"]
    client.post(f"/api/admin/applications/{application['id']}/deactivate", headers=headers)
    clear_registry_caches()
    assert app_identity.find_application(application["id"]) is None


def test_registry_tables_are_created_by_the_operator_api(platform):
    _, _, engine = platform
    with engine.connect() as connection:
        tables = {row[0] for row in connection.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert {"mcp_applications", "mcp_application_tokens"} <= tables
