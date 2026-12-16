"""Public onboarding: account-free access requests with email verification
and single-use credential delivery."""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, update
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
    monkeypatch.setenv("SMTP_HOST", "")  # dev mode: no real email
    clear_registry_caches()
    sent_emails: list[dict] = []

    import incident_platform_api.api.applications as applications_module
    import incident_platform_api.api.public_onboarding as public_module

    def capture(to, subject, body):
        sent_emails.append({"to": to, "subject": subject, "body": body})
        return True

    monkeypatch.setattr(applications_module, "send_email", capture)
    monkeypatch.setattr(public_module, "send_email", capture)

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
        yield client, admin_headers, sent_emails, engine
    finally:
        app.dependency_overrides.clear()
        clear_registry_caches()
        Base.metadata.drop_all(engine)
        app_registry.metadata.drop_all(engine)
        engine.dispose()


def _submit(client, email="dev@extcompany.com", **extra):
    return client.post(
        "/api/public/access-requests",
        json={
            "application_name": "Order Management",
            "description": "Order processing service",
            "owning_team": "Commerce",
            "contact": "commerce-oncall@extcompany.com",
            "environment": "prod",
            "email": email,
            **extra,
        },
    )


def _verification_token(engine, email="dev@extcompany.com"):
    """Pull the verification hash's row — tests use the dev link instead."""
    # In dev mode the response carries dev_verification_link; no need to query.
    raise NotImplementedError


def _dev_link(response_json):
    return response_json["dev_verification_link"]


# ------------------------------------------------------------------
# Submitting and verification
# ------------------------------------------------------------------


def test_public_submission_needs_no_login_and_requires_verification(platform):
    client, admin_headers, sent_emails, _ = platform
    response = _submit(client)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] == "pending_verification"
    assert "dev_verification_link" in body  # dev mode without SMTP
    # The admin sees the request, unverified.
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    assert len(pending) == 1
    assert pending[0]["channel"] == "public"
    assert pending[0]["email"] == "dev@extcompany.com"
    assert pending[0]["email_verified"] is False
    # No application registered yet.
    assert client.get("/api/admin/applications", headers=admin_headers).json() == []


def test_verification_link_confirms_email_and_is_idempotent(platform):
    client, admin_headers, _, _ = platform
    link = _dev_link(_submit(client).json())
    token = link.rsplit("/", 1)[-1]
    first = client.get(f"/api/public/access-requests/verify/{token}")
    assert first.status_code == 200
    assert first.json()["status"] == "verified"
    # Re-clicking the same link does not error.
    assert client.get(f"/api/public/access-requests/verify/{token}").status_code == 200
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    assert pending[0]["email_verified"] is True


def test_unknown_verification_token_is_rejected(platform):
    client, _, _, _ = platform
    assert client.get("/api/public/access-requests/verify/nope").status_code == 404


def test_invalid_email_and_spam_cap(platform):
    client, _, _, _ = platform
    assert _submit(client, email="not-an-email").status_code in (422, 400)
    for index in range(3):
        assert _submit(client, application_name=f"App {index}").status_code == 202
    fourth = _submit(client, application_name="App 4")
    assert fourth.status_code == 422
    assert "pending" in fourth.json()["detail"].lower()


# ------------------------------------------------------------------
# Approval: deferred issuance and single-use delivery
# ------------------------------------------------------------------


def _approved_public_request(client, admin_headers):
    link = _dev_link(_submit(client).json())
    client.get(f"/api/public/access-requests/verify/{link.rsplit('/', 1)[-1]}")
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    request_id = pending[0]["id"]
    approved = client.post(
        f"/api/admin/applications/requests/{request_id}/approve",
        headers=admin_headers,
        json={"permissions": ["incidents:submit", "incidents:read"], "incident_id_prefix": "INC-ExtTest-"},
    )
    assert approved.status_code == 201, approved.text
    return approved.json()


def test_public_approval_sends_link_not_token(platform):
    client, admin_headers, sent_emails, _ = platform
    body = _approved_public_request(client, admin_headers)
    # No token material anywhere in the approval response.
    assert body["credentials"] is None
    assert "ipt_" not in str(body)
    assert body["delivery"]["email"] == "dev@extcompany.com"
    assert body["delivery"]["email_sent"] is True
    # The application exists but has zero tokens — issuance is deferred.
    application = client.get(
        f"/api/admin/applications/{body['application']['id']}", headers=admin_headers
    ).json()
    assert application["active_token_count"] == 0
    # The approval email contains a one-time link, never a token.
    approval_mail = [m for m in sent_emails if "approved" in m["subject"].lower()]
    assert len(approval_mail) == 1
    assert "/credentials/" in approval_mail[0]["body"]
    assert "ipt_" not in approval_mail[0]["body"]


def test_reveal_issues_token_once_and_it_authenticates(platform):
    client, admin_headers, sent_emails, _ = platform
    body = _approved_public_request(client, admin_headers)
    approval_mail = [m for m in sent_emails if "approved" in m["subject"].lower()][0]
    link = approval_mail["body"].split("/credentials/")[1].split()[0]

    reveal = client.post(f"/api/public/credentials/{link}/reveal")
    assert reveal.status_code == 200, reveal.text
    credentials = reveal.json()
    assert credentials["token"].startswith("ipt_")
    assert credentials["incident_id_prefix"] == "INC-ExtTest-"
    assert credentials["application_name"] == "Order Management"
    # Locally the MCP server listens on its own port, not the operator API's.
    assert credentials["mcp_url_hint"] == "http://127.0.0.1:8001/mcp"
    assert credentials["viewer_url"].endswith("/my-incidents")
    # The delivered token is a real MCP credential for this application.
    identity = resolve_bearer_application(f"Bearer {credentials['token']}")
    assert identity is not None and identity.id == credentials["application_id"]
    # Single use: the second reveal is refused.
    second = client.post(f"/api/public/credentials/{link}/reveal")
    assert second.status_code == 422
    assert "already retrieved" in second.json()["detail"].lower()


def test_expired_retrieval_link_is_refused(platform):
    client, admin_headers, sent_emails, engine = platform
    body = _approved_public_request(client, admin_headers)
    approval_mail = [m for m in sent_emails if "approved" in m["subject"].lower()][0]
    link = approval_mail["body"].split("/credentials/")[1].split()[0]
    # Age the link beyond its TTL.
    past = datetime.utcnow() - timedelta(hours=1)
    with engine.begin() as conn:
        conn.execute(
            update(app_registry.access_requests).values(retrieval_expires_at=past)
        )
    response = client.post(f"/api/public/credentials/{link}/reveal")
    assert response.status_code == 422
    assert "expired" in response.json()["detail"].lower()


def test_reissue_replaces_retrieval_link(platform):
    client, admin_headers, sent_emails, _ = platform
    body = _approved_public_request(client, admin_headers)
    approval_mail = [m for m in sent_emails if "approved" in m["subject"].lower()][0]
    old_link = approval_mail["body"].split("/credentials/")[1].split()[0]
    request_id = body["request"]["id"]

    reissue = client.post(
        f"/api/admin/applications/requests/{request_id}/reissue-retrieval", headers=admin_headers
    )
    assert reissue.status_code == 200, reissue.text
    # The old link is dead.
    assert client.post(f"/api/public/credentials/{old_link}/reveal").status_code in (404, 422)
    # The new link (from the reissue email) works.
    reissue_mail = [m for m in sent_emails if "new credentials link" in m["subject"].lower()]
    assert len(reissue_mail) == 1
    new_link = reissue_mail[0]["body"].split("/credentials/")[1].split()[0]
    reveal = client.post(f"/api/public/credentials/{new_link}/reveal")
    assert reveal.status_code == 200
    # After retrieval, reissue is refused.
    assert client.post(
        f"/api/admin/applications/requests/{request_id}/reissue-retrieval", headers=admin_headers
    ).status_code == 422


# ------------------------------------------------------------------
# Rejection, rate limiting, and regression on the portal channel
# ------------------------------------------------------------------


def test_rejection_emails_reason_and_registers_nothing(platform):
    client, admin_headers, sent_emails, _ = platform
    _submit(client)
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    rejected = client.post(
        f"/api/admin/applications/requests/{pending[0]['id']}/reject",
        headers=admin_headers,
        json={"reason": "We are not onboarding new applications this quarter"},
    )
    assert rejected.status_code == 200
    rejection_mail = [m for m in sent_emails if "not approved" in m["subject"].lower()]
    assert len(rejection_mail) == 1
    assert "not onboarding new applications" in rejection_mail[0]["body"]
    assert client.get("/api/admin/applications", headers=admin_headers).json() == []


def test_rate_limit_on_public_submission(platform):
    client, _, _, _ = platform
    for index in range(5):
        assert _submit(client, email=f"user{index}@example.com", application_name=f"Svc {index}").status_code == 202
    assert _submit(client, email="user6@example.com", application_name="Svc 6").status_code == 429


def test_portal_channel_still_shows_token_to_admin(platform):
    """Regression: requests filed by signed-in portal users are unchanged."""
    client, admin_headers, _, _ = platform
    client.post(
        "/api/auth/users", headers=admin_headers,
        json={"name": "Dev", "email": "dev@example.com", "password": "valid-password", "role": "viewer"},
    )
    dev = client.post("/api/auth/login", json={"email": "dev@example.com", "password": "valid-password"}).json()
    dev_headers = {"Authorization": f"Bearer {dev['access_token']}"}
    client.post(
        "/api/application-requests", headers=dev_headers,
        json={"application_name": "Internal Service", "permissions": ["incidents:submit"]},
    )
    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    approved = client.post(
        f"/api/admin/applications/requests/{pending[0]['id']}/approve", headers=admin_headers, json={}
    )
    assert approved.status_code == 201
    body = approved.json()
    assert body["credentials"] is not None
    assert body["credentials"]["token"].startswith("ipt_")
    assert body["delivery"] is None
    assert body["request"]["channel"] == "portal"


def test_public_mcp_url_follows_deployment(monkeypatch):
    from incident_platform_api.mailer import public_mcp_url

    monkeypatch.delenv("PUBLIC_MCP_URL", raising=False)
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    assert public_mcp_url() == "http://127.0.0.1:8001/mcp"
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://incidents.example.com/")
    assert public_mcp_url() == "https://incidents.example.com/mcp"
    monkeypatch.setenv("PUBLIC_MCP_URL", "https://mcp.example.com/mcp")
    assert public_mcp_url() == "https://mcp.example.com/mcp"
