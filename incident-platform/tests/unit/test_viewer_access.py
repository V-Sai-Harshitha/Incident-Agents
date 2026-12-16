"""Read-only /my-incidents access for application owners: emailed single-use
sign-in links, sessions, and strict per-application isolation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, update
from sqlalchemy.orm import sessionmaker

from incident_agents import app_registry
from incident_agents.app_identity import clear_registry_caches
from incident_agents.models import IncidentReport
from incident_agents.report_store import save_report
from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app
from incident_platform_api.models.viewer import ViewerSignInLink


@pytest.fixture
def platform(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'platform.db'}"
    monkeypatch.setenv("INCIDENT_REPORT_DATABASE_URL", url)
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MCP_TOKEN_CACHE_SECONDS", "0")
    monkeypatch.setenv("SMTP_HOST", "")
    clear_registry_caches()
    sent: list[dict] = []

    import incident_platform_api.api.applications as applications_module
    import incident_platform_api.api.public_onboarding as public_module
    import incident_platform_api.api.viewer as viewer_module

    def capture(to, subject, body):
        sent.append({"to": to, "subject": subject, "body": body})
        return True

    for module in (applications_module, public_module, viewer_module):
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
        yield client, admin_headers, sent, engine
    finally:
        app.dependency_overrides.clear()
        clear_registry_caches()
        Base.metadata.drop_all(engine)
        app_registry.metadata.drop_all(engine)
        engine.dispose()


def _onboard(client, admin_headers, *, email: str, name: str, prefix: str) -> str:
    submitted = client.post(
        "/api/public/access-requests",
        json={"application_name": name, "email": email, "environment": "dev"},
    ).json()
    token = submitted["dev_verification_link"].rsplit("/", 1)[-1]
    assert client.get(f"/api/public/access-requests/verify/{token}").status_code == 200
    pending = [
        item for item in client.get("/api/admin/applications/requests", headers=admin_headers).json()
        if item["email"] == email and item["status"] == "pending"
    ]
    approved = client.post(
        f"/api/admin/applications/requests/{pending[0]['id']}/approve",
        headers=admin_headers,
        json={"incident_id_prefix": prefix},
    )
    assert approved.status_code == 201, approved.text
    return approved.json()["application"]["id"]


def _report(incident_id: str, application_id: str, **overrides) -> IncidentReport:
    values = {
        "incident_id": incident_id,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "PENDING_APPROVAL",
        "incident_type": "Application Runtime Exception",
        "source": "external-application",
        "application_id": application_id,
        "component": "order-service",
        "severity": "HIGH",
        "confidence": "HIGH",
        "incident_timestamp": "2026-12-07T10:00:00Z",
        "summary": f"Summary for {incident_id}",
        "root_cause": "Table orders does not exist",
        "agent_results": {"internal": "never shown to viewers"},
    }
    values.update(overrides)
    return IncidentReport(**values)


def _sign_in(client, sent, email: str) -> dict:
    response = client.post("/api/viewer/sign-in-link", json={"email": email})
    assert response.status_code == 202
    link = [m for m in sent if m["to"] == email and "sign-in" in m["subject"].lower()][-1]
    token = link["body"].split("/my-incidents/sign-in/")[1].split()[0]
    session = client.post("/api/viewer/sessions", json={"token": token})
    assert session.status_code == 200, session.text
    return {"Authorization": f"Bearer {session.json()['access_token']}"}


@pytest.fixture
def two_apps(platform):
    client, admin_headers, sent, engine = platform
    orders = _onboard(client, admin_headers, email="owner@orders.example", name="Orders", prefix="INC-Orders-")
    billing = _onboard(client, admin_headers, email="owner@billing.example", name="Billing", prefix="INC-Billing-")
    save_report(_report("INC-Orders-20261207-aaaa1111", orders))
    save_report(_report("INC-Billing-20261207-bbbb2222", billing))
    return client, admin_headers, sent, engine, orders, billing


# ------------------------------------------------------------------
# Sign-in
# ------------------------------------------------------------------


def test_unknown_email_gets_identical_response_and_no_email(platform):
    client, _, sent, _ = platform
    response = client.post("/api/viewer/sign-in-link", json={"email": "stranger@nowhere.example"})
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "sent"
    assert "dev_sign_in_link" not in body
    assert not [m for m in sent if m["to"] == "stranger@nowhere.example"]


def test_unverified_or_pending_request_cannot_sign_in(platform):
    client, _, sent, _ = platform
    client.post("/api/public/access-requests", json={"application_name": "Pending", "email": "p@pending.example"})
    client.post("/api/viewer/sign-in-link", json={"email": "p@pending.example"})
    assert not [m for m in sent if "sign-in" in m["subject"].lower()]


def test_link_is_single_use_and_session_is_read_only_bearer(two_apps):
    client, _, sent, _, orders, _ = two_apps
    client.post("/api/viewer/sign-in-link", json={"email": "Owner@Orders.example"})
    mail = [m for m in sent if "sign-in" in m["subject"].lower()][-1]
    assert mail["to"] == "owner@orders.example"
    token = mail["body"].split("/my-incidents/sign-in/")[1].split()[0]
    first = client.post("/api/viewer/sessions", json={"token": token})
    assert first.status_code == 200
    second = client.post("/api/viewer/sessions", json={"token": token})
    assert second.status_code == 401
    assert "already used" in second.json()["detail"]
    headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    me = client.get("/api/viewer/me", headers=headers).json()
    assert [app["id"] for app in me["applications"]] == [orders]


def test_expired_link_is_refused(two_apps):
    client, _, sent, engine, _, _ = two_apps
    client.post("/api/viewer/sign-in-link", json={"email": "owner@orders.example"})
    token = [m for m in sent if "sign-in" in m["subject"].lower()][-1]["body"].split("/my-incidents/sign-in/")[1].split()[0]
    with engine.begin() as connection:
        connection.execute(update(ViewerSignInLink).values(expires_at=app_registry.utcnow() - timedelta(minutes=1)))
    response = client.post("/api/viewer/sessions", json={"token": token})
    assert response.status_code == 401
    assert "expired" in response.json()["detail"]


def test_viewer_endpoints_require_a_session(two_apps):
    client, _, _, _, orders, _ = two_apps
    assert client.get("/api/viewer/me").status_code == 401
    assert client.get(f"/api/viewer/applications/{orders}/incidents").status_code == 401
    assert client.get("/api/viewer/me", headers={"Authorization": "Bearer ipt_not-a-viewer"}).status_code == 401


# ------------------------------------------------------------------
# Isolation and content
# ------------------------------------------------------------------


def test_viewer_sees_only_own_application(two_apps):
    client, _, sent, _, orders, billing = two_apps
    headers = _sign_in(client, sent, "owner@orders.example")
    listing = client.get(f"/api/viewer/applications/{orders}/incidents", headers=headers)
    assert listing.status_code == 200
    assert [item["incident_id"] for item in listing.json()["incidents"]] == ["INC-Orders-20261207-aaaa1111"]
    # Another application's list and report are both refused.
    assert client.get(f"/api/viewer/applications/{billing}/incidents", headers=headers).status_code == 403
    assert client.get(
        f"/api/viewer/applications/{billing}/incidents/INC-Billing-20261207-bbbb2222", headers=headers
    ).status_code == 403
    # Asking for another application's incident through one's own application is a plain 404.
    assert client.get(
        f"/api/viewer/applications/{orders}/incidents/INC-Billing-20261207-bbbb2222", headers=headers
    ).status_code == 404


def test_report_view_hides_internal_fields(two_apps):
    client, _, sent, _, orders, _ = two_apps
    headers = _sign_in(client, sent, "owner@orders.example")
    response = client.get(f"/api/viewer/applications/{orders}/incidents/INC-Orders-20261207-aaaa1111", headers=headers)
    assert response.status_code == 200
    report = response.json()["report"]
    assert report["root_cause"] == "Table orders does not exist"
    assert "agent_results" not in report
    assert "evidence" not in report
    assert response.json()["approval"] is None


def test_deactivating_application_cuts_off_viewer_immediately(two_apps):
    client, admin_headers, sent, _, orders, _ = two_apps
    headers = _sign_in(client, sent, "owner@orders.example")
    assert client.get(f"/api/viewer/applications/{orders}/incidents", headers=headers).status_code == 200
    deactivated = client.post(f"/api/admin/applications/{orders}/deactivate", headers=admin_headers)
    assert deactivated.status_code == 200, deactivated.text
    assert client.get(f"/api/viewer/applications/{orders}/incidents", headers=headers).status_code == 403
    assert client.get("/api/viewer/me", headers=headers).json()["applications"] == []


def test_sign_out_revokes_session(two_apps):
    client, _, sent, _, _, _ = two_apps
    headers = _sign_in(client, sent, "owner@orders.example")
    assert client.post("/api/viewer/sign-out", headers=headers).status_code == 200
    assert client.get("/api/viewer/me", headers=headers).status_code == 401


def test_link_requests_are_rate_limited_per_email(two_apps):
    client, _, _, _, _, _ = two_apps
    for _ in range(5):
        assert client.post("/api/viewer/sign-in-link", json={"email": "owner@orders.example"}).status_code == 202
    assert client.post("/api/viewer/sign-in-link", json={"email": "owner@orders.example"}).status_code == 429


def test_portal_session_token_is_not_a_viewer_session(two_apps):
    client, admin_headers, _, _, _, _ = two_apps
    assert client.get("/api/viewer/me", headers=admin_headers).status_code == 401


def test_my_incidents_pages_are_served_uncached(platform):
    client, _, _, _ = platform
    for path in ("/my-incidents", "/my-incidents/sign-in/abc"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
