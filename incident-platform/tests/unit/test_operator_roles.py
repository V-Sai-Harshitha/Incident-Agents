from __future__ import annotations

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from incident_platform_api.core.database import Base, create_tables, get_db
from incident_platform_api.main import app


@pytest.fixture
def api(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    create_tables(engine)
    testing_session = sessionmaker(bind=engine)

    def override_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _signup(client: TestClient, email: str, **extra):
    return client.post(
        "/api/auth/signup",
        json={"name": email.split("@")[0], "email": email, "password": "valid-password", **extra},
    )


def _headers(response) -> dict[str, str]:
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_first_account_is_admin_and_signup_then_closes(api, monkeypatch):
    first = _signup(api, "admin@example.com")
    assert first.status_code == 201
    assert first.json()["user"]["role"] == "admin"

    closed = _signup(api, "intruder@example.com")
    assert closed.status_code == 403

    monkeypatch.setenv("OPERATOR_INVITE_CODE", "join-us")
    monkeypatch.setenv("OPERATOR_INVITE_ROLE", "approver")
    assert _signup(api, "guess@example.com", invite_code="wrong").status_code == 403
    invited = _signup(api, "invited@example.com", invite_code="join-us")
    assert invited.status_code == 201
    assert invited.json()["user"]["role"] == "approver"


def test_read_routes_require_login_and_approval_requires_approver(api):
    admin = _headers(_signup(api, "admin@example.com"))
    assert api.get("/api/incidents").status_code == 401

    created = api.post(
        "/api/auth/users",
        headers=admin,
        json={"name": "Viewer", "email": "viewer@example.com", "password": "valid-password"},
    )
    assert created.status_code == 201 and created.json()["role"] == "viewer"
    viewer = _headers(
        api.post("/api/auth/login", json={"email": "viewer@example.com", "password": "valid-password"})
    )

    assert api.get("/api/incidents", headers=viewer).status_code == 200
    decision = {
        "approval_id": "approval-x",
        "action_set_version": 1,
        "action_set_hash": "0" * 64,
        "approved_action_ids": [],
    }
    denied = api.post("/api/incidents/INC-Missing-1/approve", headers=viewer, json=decision)
    assert denied.status_code == 403
    assert api.get("/api/auth/users", headers=viewer).status_code == 403

    viewer_id = created.json()["id"]
    promoted = api.put(f"/api/auth/users/{viewer_id}/role", headers=admin, json={"role": "approver"})
    assert promoted.json()["role"] == "approver"
    allowed = api.post("/api/incidents/INC-Missing-1/approve", headers=viewer, json=decision)
    assert allowed.status_code == 404  # authorized; the incident simply does not exist


def test_frontend_telemetry_and_health_stay_public(api):
    assert api.get("/health").status_code == 200
    assert api.get("/api/dashboard").status_code == 200


def test_existing_installations_are_upgraded_without_lockout(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name VARCHAR(160) NOT NULL, "
                "email VARCHAR(320) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO users (id, name, email, password_hash) VALUES "
                "(1, 'First', 'first@example.com', 'x'), (2, 'Lead', 'lead@example.com', 'x')"
            )
        )
        connection.execute(
            text(
                "CREATE TABLE incident_analyses (id INTEGER PRIMARY KEY, incident_id VARCHAR(120))"
            )
        )
    monkeypatch.setenv("OPERATOR_ADMIN_EMAILS", "lead@example.com")
    create_tables(engine)
    with engine.connect() as connection:
        roles = dict(connection.execute(text("SELECT email, role FROM users")).all())
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(incident_analyses)"))}
    assert roles == {"first@example.com": "viewer", "lead@example.com": "admin"}
    assert "application_id" in columns
