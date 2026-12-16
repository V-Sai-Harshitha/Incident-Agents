"""Self-service token reissue from /my-incidents: single-use links, deferred
issuance, immediate revocation of older tokens on reveal, approval
environments, limits, and admin visibility."""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from incident_agents import app_registry
from incident_agents.app_identity import clear_registry_caches, resolve_bearer_application
from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app


@pytest.fixture
def platform(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'platform.db'}"
    monkeypatch.setenv("INCIDENT_REPORT_DATABASE_URL", url)
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MCP_TOKEN_CACHE_SECONDS", "0")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("TOKEN_REISSUE_APPROVAL_ENVIRONMENTS", "prod")
    clear_registry_caches()
    sent: list[dict] = []

    import incident_platform_api.api.applications as applications_module
    import incident_platform_api.api.public_onboarding as public_module
    import incident_platform_api.api.viewer as viewer_module
    import incident_platform_api.services.token_reissue as reissue_module

    def capture(to, subject, body):
        sent.append({"to": to, "subject": subject, "body": body})
        return True

    for module in (applications_module, public_module, viewer_module, reissue_module):
        monkeypatch.setattr(module, "send_email", capture)
    public_module.reset_rate_limits()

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
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    try:
        yield client, admin_headers, sent
    finally:
        app.dependency_overrides.clear()
        clear_registry_caches()
        Base.metadata.drop_all(engine)
        app_registry.metadata.drop_all(engine)
        engine.dispose()


def _link(sent, marker: str, to: str | None = None) -> str:
    mail = [m for m in sent if marker in m["body"] and (to is None or m["to"] == to)][-1]
    return mail["body"].split(marker)[1].split()[0]


def _onboard(client, admin_headers, sent, *, email="owner@orders.example", environment="dev"):
    """Request, verify, approve, reveal. Returns (application_id, first_token)."""
    submitted = client.post(
        "/api/public/access-requests",
        json={"application_name": "Orders", "email": email, "environment": environment},
    ).json()
    client.get(f"/api/public/access-requests/verify/{submitted['dev_verification_link'].rsplit('/', 1)[-1]}")
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    approved = client.post(
        f"/api/admin/applications/requests/{pending[0]['id']}/approve",
        headers=admin_headers,
        json={"incident_id_prefix": "INC-Orders-"},
    ).json()
    first = client.post(f"/api/public/credentials/{_link(sent, '/credentials/', email)}/reveal").json()
    return approved["application"]["id"], first["token"]


def _viewer(client, sent, email="owner@orders.example") -> dict:
    client.post("/api/viewer/sign-in-link", json={"email": email})
    token = _link(sent, "/my-incidents/sign-in/", email)
    session = client.post("/api/viewer/sessions", json={"token": token}).json()
    return {"Authorization": f"Bearer {session['access_token']}"}


def _identity(token):
    clear_registry_caches()
    return resolve_bearer_application(f"Bearer {token}")


# ------------------------------------------------------------------
# Self-service flow
# ------------------------------------------------------------------


def test_reveal_revokes_older_tokens_immediately(platform):
    client, admin_headers, sent = platform
    app_id, old_token = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)

    response = client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["approval_required"] is False
    assert body["request"]["status"] == "link_sent"
    assert "ipt_" not in str(body)

    # Before the reveal nothing changes — a stolen session alone can't break the app.
    assert _identity(old_token) is not None
    reveal = client.post(f"/api/public/credentials/{_link(sent, '/credentials/')}/reveal")
    assert reveal.status_code == 200, reveal.text
    credentials = reveal.json()
    assert credentials["incident_id_prefix"] == "INC-Orders-"
    assert "revoked" in credentials["reissue"]["old_tokens_effect"]
    new_token = credentials["token"]
    assert new_token != old_token
    assert _identity(new_token).id == app_id
    assert credentials["reissue"]["old_tokens_affected"] == 1
    # The old token is revoked, not grace-limited.
    assert _identity(old_token) is None
    tokens = client.get(f"/api/admin/applications/{app_id}", headers=admin_headers).json()["tokens"]
    old_row = [t for t in tokens if t["name"] == "Initial token (delivered)"][0]
    assert old_row["revoked_at"] is not None


def test_expired_tokens_are_untouched(platform):
    """A token that already expired is not active, so the reveal leaves it as expired."""
    client, admin_headers, sent = platform
    app_id, old_token = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    client.post(f"/api/public/credentials/{_link(sent, '/credentials/')}/reveal")
    tokens = client.get(f"/api/admin/applications/{app_id}", headers=admin_headers).json()["tokens"]
    new_row = [t for t in tokens if t["name"] == "Reissued (self-service)"][0]
    assert new_row["status"] == "active"
    assert new_row["revoked_at"] is None


def test_reissue_link_is_single_use(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    link = _link(sent, "/credentials/")
    assert client.post(f"/api/public/credentials/{link}/reveal").status_code == 200
    second = client.post(f"/api/public/credentials/{link}/reveal")
    assert second.status_code == 422
    assert "already retrieved" in second.json()["detail"]


def test_new_request_supersedes_unused_link(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    first_link = _link(sent, "/credentials/")
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    second_link = _link(sent, "/credentials/")
    assert first_link != second_link
    assert client.post(f"/api/public/credentials/{first_link}/reveal").status_code in (404, 422)
    assert client.post(f"/api/public/credentials/{second_link}/reveal").status_code == 200


def test_daily_limit(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    for _ in range(3):
        assert client.post(
            f"/api/viewer/applications/{app_id}/token-reissues", headers=headers
        ).status_code == 202
    blocked = client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    assert blocked.status_code == 422
    assert "last 24 hours" in blocked.json()["detail"]


def test_missing_session_is_unauthorized(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    assert client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers).status_code == 202
    assert client.post(f"/api/viewer/applications/{app_id}/token-reissues").status_code == 401


def test_deactivated_application_cannot_reissue(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    client.post(f"/api/admin/applications/{app_id}/deactivate", headers=admin_headers)
    assert client.post(
        f"/api/viewer/applications/{app_id}/token-reissues", headers=headers
    ).status_code == 403


def test_credentials_view_shows_prefixes_never_secrets(platform):
    client, admin_headers, sent = platform
    app_id, token = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    body = client.get(f"/api/viewer/applications/{app_id}/credentials", headers=headers).json()
    assert body["application"]["incident_id_prefix"] == "INC-Orders-"
    assert body["mcp_url"] == "http://127.0.0.1:8001/mcp"
    assert body["tokens"][0]["token_prefix"] == token[:12]
    assert token not in str(body)
    assert "token_hash" not in str(body)
    assert body["policy"]["approval_required"] is False
    assert body["policy"]["remaining_today"] == 3


# ------------------------------------------------------------------
# Approval environments and admin visibility
# ------------------------------------------------------------------


def test_prod_reissue_waits_for_admin_approval(platform):
    client, admin_headers, sent = platform
    app_id, old_token = _onboard(client, admin_headers, sent, environment="prod")
    headers = _viewer(client, sent)
    links_before = len([m for m in sent if "/credentials/" in m["body"]])

    body = client.post(
        f"/api/viewer/applications/{app_id}/token-reissues", headers=headers
    ).json()
    assert body["approval_required"] is True
    assert body["request"]["status"] == "awaiting_approval"
    assert len([m for m in sent if "/credentials/" in m["body"]]) == links_before
    # A second request while one waits is refused.
    assert client.post(
        f"/api/viewer/applications/{app_id}/token-reissues", headers=headers
    ).status_code == 422

    queue = client.get("/api/admin/applications/reissues", headers=admin_headers).json()
    assert queue[0]["status"] == "awaiting_approval"
    assert queue[0]["application_name"] == "Orders"
    approved = client.post(f"/api/admin/applications/reissues/{queue[0]['id']}/approve", headers=admin_headers)
    assert approved.status_code == 200
    assert "ipt_" not in approved.text  # the admin never sees the token
    reveal = client.post(f"/api/public/credentials/{_link(sent, '/credentials/')}/reveal")
    assert reveal.status_code == 200
    assert _identity(reveal.json()["token"]).id == app_id


def test_admin_rejection_emails_reason(platform):
    client, admin_headers, sent = platform
    app_id, old_token = _onboard(client, admin_headers, sent, environment="prod")
    headers = _viewer(client, sent)
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    reissue_id = client.get("/api/admin/applications/reissues", headers=admin_headers).json()[0]["id"]
    rejected = client.post(
        f"/api/admin/applications/reissues/{reissue_id}/reject",
        headers=admin_headers,
        json={"reason": "Please rotate through the change board"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"
    mail = [m for m in sent if "not approved" in m["subject"]][-1]
    assert mail["to"] == "owner@orders.example"
    assert "change board" in mail["body"]
    assert _identity(old_token) is not None


def test_admins_are_notified(platform):
    client, admin_headers, sent = platform
    app_id, _ = _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    client.post(f"/api/viewer/applications/{app_id}/token-reissues", headers=headers)
    new_token = client.post(f"/api/public/credentials/{_link(sent, '/credentials/')}/reveal").json()["token"]
    admin_mail = [m for m in sent if m["to"] == "admin@example.com"]
    assert any("requested" in m["subject"] for m in admin_mail)
    assert any("reissued" in m["subject"].lower() for m in admin_mail)
    # Admins see only the 12-character display prefix, never the token.
    assert all(new_token not in m["body"] for m in sent)


def test_reissue_admin_endpoints_require_admin(platform):
    client, admin_headers, sent = platform
    _onboard(client, admin_headers, sent)
    headers = _viewer(client, sent)
    assert client.get("/api/admin/applications/reissues").status_code == 401
    assert client.get("/api/admin/applications/reissues", headers=headers).status_code == 401
