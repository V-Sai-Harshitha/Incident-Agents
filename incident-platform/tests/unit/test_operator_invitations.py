"""Operator invitations: admin issues email + role, recipient sets their own
password through a single-use link. No shared invite codes, no passwords
through the admin, full attribution, per-invitation revocation."""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from incident_agents import app_registry
from incident_agents.app_identity import clear_registry_caches
from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app


@pytest.fixture
def platform(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'platform.db'}"
    monkeypatch.setenv("INCIDENT_REPORT_DATABASE_URL", url)
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("SMTP_HOST", "")
    clear_registry_caches()
    sent: list[dict] = []

    import incident_platform_api.api.auth as auth_module
    import incident_platform_api.services.invitations as invitation_module

    def capture(to, subject, body):
        sent.append({"to": to, "subject": subject, "body": body})
        return True

    monkeypatch.setattr(invitation_module, "send_email", capture)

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


def _invite_link(sent, email) -> str:
    mail = [m for m in sent if "/welcome/" in m["body"] and m["to"] == email][-1]
    return mail["body"].split("/welcome/")[1].split()[0]


def test_full_invitation_flow(platform):
    client, admin_headers, sent = platform
    created = client.post(
        "/api/auth/invitations", headers=admin_headers,
        json={"email": "teammate@example.com", "role": "approver"},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["email_sent"] is True
    assert "dev_invite_link" not in body  # capture() pretends SMTP exists
    assert body["invitation"]["status"] == "pending"
    assert body["invitation"]["invited_by"] == "admin@example.com"

    token = _invite_link(sent, "teammate@example.com")
    peek = client.get(f"/api/auth/invitations/accept/{token}")
    assert peek.status_code == 200
    assert peek.json()["role"] == "approver"
    assert peek.json()["email"] == "teammate@example.com"

    accepted = client.post(
        "/api/auth/invitations/accept",
        json={"token": token, "name": "Team Mate", "password": "their-own-password"},
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["user"]["role"] == "approver"

    # The acceptance signs them in: the token works against /me.
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {accepted.json()['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == "teammate@example.com"


def test_link_is_single_use(platform):
    client, admin_headers, sent = platform
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "a@example.com", "role": "viewer"})
    token = _invite_link(sent, "a@example.com")
    payload = {"token": token, "name": "A", "password": "valid-password"}
    assert client.post("/api/auth/invitations/accept", json=payload).status_code == 201
    second = client.post("/api/auth/invitations/accept", json=payload)
    assert second.status_code == 422
    assert "already used" in second.json()["detail"]
    # The peek also stops working.
    assert client.get(f"/api/auth/invitations/accept/{token}").status_code == 422


def test_revoked_link_dies(platform):
    client, admin_headers, sent = platform
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "b@example.com", "role": "viewer"})
    token = _invite_link(sent, "b@example.com")
    invitation_id = client.get("/api/auth/invitations", headers=admin_headers).json()[0]["id"]
    revoked = client.delete(f"/api/auth/invitations/{invitation_id}", headers=admin_headers)
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    accepted = client.post("/api/auth/invitations/accept", json={"token": token, "name": "B", "password": "valid-password"})
    assert accepted.status_code == 422
    assert "revoked" in accepted.json()["detail"]


def test_reinvite_supersedes_previous_link(platform):
    client, admin_headers, sent = platform
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "c@example.com", "role": "viewer"})
    first = _invite_link(sent, "c@example.com")
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "c@example.com", "role": "admin"})
    second = _invite_link(sent, "c@example.com")
    assert first != second
    old = client.post("/api/auth/invitations/accept", json={"token": first, "name": "C", "password": "valid-password"})
    assert old.status_code == 422
    new = client.post("/api/auth/invitations/accept", json={"token": second, "name": "C", "password": "valid-password"})
    assert new.status_code == 201
    assert new.json()["user"]["role"] == "admin"


def test_existing_account_cannot_be_invited(platform):
    client, admin_headers, sent = platform
    duplicate = client.post("/api/auth/invitations", headers=admin_headers, json={"email": "admin@example.com", "role": "viewer"})
    assert duplicate.status_code == 422
    assert "already exists" in duplicate.json()["detail"]


def test_non_admin_cannot_invite_or_list(platform):
    client, admin_headers, sent = platform
    # make a viewer through an invitation
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "v@example.com", "role": "viewer"})
    token = _invite_link(sent, "v@example.com")
    accepted = client.post("/api/auth/invitations/accept", json={"token": token, "name": "V", "password": "valid-password"}).json()
    viewer_headers = {"Authorization": f"Bearer {accepted['access_token']}"}
    assert client.post("/api/auth/invitations", headers=viewer_headers, json={"email": "x@example.com", "role": "viewer"}).status_code == 403
    assert client.get("/api/auth/invitations", headers=viewer_headers).status_code == 403
    assert client.get("/api/auth/users", headers=viewer_headers).status_code == 403
    # unauthenticated
    assert client.post("/api/auth/invitations", json={"email": "x@example.com", "role": "viewer"}).status_code == 401


def test_self_demotion_guard_still_applies(platform):
    client, admin_headers, sent = platform
    me = client.get("/api/auth/me", headers=admin_headers).json()
    demote = client.put(f"/api/auth/users/{me['id']}/role", headers=admin_headers, json={"role": "viewer"})
    assert demote.status_code == 409


def test_admin_can_change_roles(platform):
    client, admin_headers, sent = platform
    client.post("/api/auth/invitations", headers=admin_headers, json={"email": "r@example.com", "role": "viewer"})
    token = _invite_link(sent, "r@example.com")
    accepted = client.post("/api/auth/invitations/accept", json={"token": token, "name": "R", "password": "valid-password"}).json()
    uid = accepted["user"]["id"]
    promote = client.put(f"/api/auth/users/{uid}/role", headers=admin_headers, json={"role": "approver"})
    assert promote.status_code == 200
    assert promote.json()["role"] == "approver"


def test_invalid_token_peek_and_accept(platform):
    client, admin_headers, sent = platform
    assert client.get("/api/auth/invitations/accept/not-a-real-token").status_code == 422
    bad = client.post("/api/auth/invitations/accept", json={"token": "not-a-real-token", "name": "X", "password": "valid-password"})
    assert bad.status_code == 422


def test_dev_mode_returns_link_without_smtp(platform, monkeypatch):
    """When SMTP is missing entirely the admin gets the link to pass on."""
    client, admin_headers, sent = platform
    import incident_platform_api.services.invitations as invitation_module
    monkeypatch.setattr(invitation_module, "send_email", lambda *a: False)
    created = client.post("/api/auth/invitations", headers=admin_headers, json={"email": "d@example.com", "role": "viewer"})
    body = created.json()
    assert body["email_sent"] is False
    assert "/welcome/" in body["dev_invite_link"]
