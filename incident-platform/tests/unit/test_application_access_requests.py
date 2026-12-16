"""Application access requests: portal users ask, admins approve or reject.

A request never carries or creates a token. Approving one runs the normal
registration and shows the token once, to the deciding admin only.
"""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from incident_agents import app_registry
from incident_agents.app_identity import (
    clear_registry_caches,
    resolve_bearer_application,
)
from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app


@pytest.fixture
def platform(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'platform.db'}"
    monkeypatch.setenv("INCIDENT_REPORT_DATABASE_URL", url)
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MCP_TOKEN_CACHE_SECONDS", "0")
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
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    client.post(
        "/api/auth/users",
        headers=admin_headers,
        json={"name": "Dev", "email": "dev@example.com", "password": "valid-password", "role": "viewer"},
    )
    dev = client.post("/api/auth/login", json={"email": "dev@example.com", "password": "valid-password"}).json()
    dev_headers = {"Authorization": f"Bearer {dev['access_token']}"}
    try:
        yield client, admin_headers, dev_headers
    finally:
        app.dependency_overrides.clear()
        clear_registry_caches()
        Base.metadata.drop_all(engine)
        app_registry.metadata.drop_all(engine)
        engine.dispose()


def _submit(client, dev_headers, **extra):
    response = client.post(
        "/api/application-requests",
        headers=dev_headers,
        json={
            "application_name": "Order Management",
            "description": "Order processing service",
            "owning_team": "Commerce",
            "contact": "commerce-oncall@example.com",
            "environment": "prod",
            "permissions": ["incidents:submit", "incidents:read", "incidents:status"],
            "incident_id_prefix": "INC-Backend-",
            "access_days": 90,
            **extra,
        },
    )
    return response


# ------------------------------------------------------------------
# Submitting
# ------------------------------------------------------------------


def test_signed_in_user_submits_request_with_no_token_created(platform):
    client, admin_headers, dev_headers = platform
    response = _submit(client, dev_headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "pending"
    assert body["requested_by"] == "dev@example.com"
    assert body["incident_id_prefix"] == "INC-Backend-"
    assert "token" not in response.text.lower() or "ipt_" not in response.text
    # Nothing is registered yet: the admin list of applications stays empty.
    assert client.get("/api/admin/applications", headers=admin_headers).json() == []


def test_request_requires_login_and_any_signed_in_user_may_submit(platform):
    client, admin_headers, dev_headers = platform
    assert client.post("/api/application-requests", json={"application_name": "X"}).status_code == 401
    # Viewers are allowed; the request is for an admin to approve, not a privileged action.
    assert _submit(client, dev_headers).status_code == 201


def test_invalid_prefix_and_input_are_rejected(platform):
    client, _, dev_headers = platform
    assert _submit(client, dev_headers, incident_id_prefix="Backend").status_code == 422
    assert _submit(client, dev_headers, application_name="  ").status_code in (422, 400)
    assert _submit(client, dev_headers, permissions=["incidents:admin"]).status_code in (422, 400)


# ------------------------------------------------------------------
# Isolation and visibility
# ------------------------------------------------------------------


def test_requester_sees_only_their_own_requests(platform):
    client, admin_headers, dev_headers = platform
    _submit(client, dev_headers)
    mine = client.get("/api/application-requests", headers=dev_headers).json()
    assert len(mine) == 1 and mine[0]["application_name"] == "Order Management"
    # Another user sees nothing.
    client.post(
        "/api/auth/users", headers=admin_headers,
        json={"name": "Other", "email": "other@example.com", "password": "valid-password", "role": "viewer"},
    )
    other = client.post("/api/auth/login", json={"email": "other@example.com", "password": "valid-password"}).json()
    other_headers = {"Authorization": f"Bearer {other['access_token']}"}
    assert client.get("/api/application-requests", headers=other_headers).json() == []
    # Cancelling someone else's request looks like a missing request.
    assert client.post(f"/api/application-requests/{mine[0]['id']}/cancel", headers=other_headers).status_code == 404


def test_requester_can_cancel_own_pending_request(platform):
    client, _, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]
    cancelled = client.post(f"/api/application-requests/{request_id}/cancel", headers=dev_headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    # Already decided requests cannot change state.
    assert client.post(f"/api/application-requests/{request_id}/cancel", headers=dev_headers).status_code == 422


def test_non_admins_cannot_review_requests(platform):
    client, _, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]
    assert client.get("/api/admin/applications/requests", headers=dev_headers).status_code == 403
    assert client.post(f"/api/admin/applications/requests/{request_id}/approve",
                       headers=dev_headers, json={}).status_code == 403
    assert client.post(f"/api/admin/applications/requests/{request_id}/reject",
                       headers=dev_headers, json={"reason": "no"}).status_code == 403
    assert client.get("/api/admin/applications/requests").status_code == 401


def test_pending_request_cap(platform):
    client, _, dev_headers = platform
    for index in range(5):
        assert _submit(client, dev_headers, application_name=f"Service {index}").status_code == 201
    assert _submit(client, dev_headers, application_name="Service 6").status_code == 429


# ------------------------------------------------------------------
# Admin decisions
# ------------------------------------------------------------------


def test_admin_approval_registers_application_and_shows_token_once(platform):
    client, admin_headers, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]

    pending = client.get("/api/admin/applications/requests", headers=admin_headers).json()
    assert len(pending) == 1
    assert pending[0]["owning_team"] == "Commerce"
    assert pending[0]["environment"] == "prod"

    approved = client.post(
        f"/api/admin/applications/requests/{request_id}/approve", headers=admin_headers, json={}
    )
    assert approved.status_code == 201, approved.text
    assert approved.headers["cache-control"] == "no-store"
    body = approved.json()
    assert body["request"]["status"] == "approved"
    assert body["request"]["application_id"] == body["application"]["id"]
    assert body["application"]["incident_id_prefix"] == "INC-Backend-"
    # Team and contact details are carried into the application description.
    assert "commerce-oncall@example.com" in body["application"]["description"]
    raw = body["credentials"]["token"]
    assert raw.startswith("ipt_")
    # The issued token is a real MCP credential for the registered application.
    identity = resolve_bearer_application(f"Bearer {raw}")
    assert identity is not None and identity.id == body["application"]["id"]
    # Approving again is impossible.
    assert client.post(f"/api/admin/applications/requests/{request_id}/approve",
                       headers=admin_headers, json={}).status_code == 422


def test_admin_can_adjust_requested_values_on_approval(platform):
    client, admin_headers, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]
    approved = client.post(
        f"/api/admin/applications/requests/{request_id}/approve",
        headers=admin_headers,
        json={"permissions": ["incidents:submit"], "token_expires_in_days": 30, "note": "submit only for now"},
    )
    assert approved.status_code == 201
    body = approved.json()
    assert body["application"]["permissions"] == ["incidents:submit"]
    assert body["request"]["decision_reason"] == "submit only for now"


def test_admin_rejection_records_reason_and_registers_nothing(platform):
    client, admin_headers, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]
    rejected = client.post(
        f"/api/admin/applications/requests/{request_id}/reject",
        headers=admin_headers,
        json={"reason": "Use the shared commerce integration instead"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"
    assert rejected.json()["decision_reason"] == "Use the shared commerce integration instead"
    assert client.get("/api/admin/applications", headers=admin_headers).json() == []
    # The requester can see the outcome and the reason.
    mine = client.get("/api/application-requests", headers=dev_headers).json()
    assert mine[0]["status"] == "rejected"
    assert mine[0]["decision_reason"] == "Use the shared commerce integration instead"
    # Rejection without a reason is not allowed.
    assert client.post(
        f"/api/admin/applications/requests/{request_id}/reject", headers=admin_headers, json={"reason": ""}
    ).status_code == 422


def test_status_filter_all_lists_decided_requests(platform):
    client, admin_headers, dev_headers = platform
    request_id = _submit(client, dev_headers).json()["id"]
    client.post(f"/api/admin/applications/requests/{request_id}/reject",
                headers=admin_headers, json={"reason": "no"})
    assert client.get("/api/admin/applications/requests", headers=admin_headers).json() == []
    assert len(client.get("/api/admin/applications/requests?status=all", headers=admin_headers).json()) == 1
