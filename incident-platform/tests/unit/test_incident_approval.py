from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from incident_agents.approval import action_set_hash
from incident_agents.temporal.activities import execute_approved_recovery

from incident_platform_api.api import incidents as enterprise_incidents
from incident_platform_api.core.database import Base, get_db
from incident_platform_api.main import app
from incident_platform_api.models.incident import IncidentAnalysis
from incident_platform_api.services.incident_analysis import sync_approval_from_report


@pytest.fixture
def approval_client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    testing_session = sessionmaker(bind=engine)
    Base.metadata.create_all(engine)

    def override_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    signals: list[tuple[str, dict]] = []

    async def signal(workflow_id: str, decision: dict) -> None:
        signals.append((workflow_id, decision))

    monkeypatch.setattr(enterprise_incidents, "signal_recovery_approval", signal)
    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    signup = client.post(
        "/api/auth/signup",
        json={
            "name": "Incident Operator",
            "email": "operator@example.com",
            "password": "valid-password",
        },
    )
    token = signup.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    try:
        yield client, testing_session, headers, signals
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)
        engine.dispose()


def pending_report(incident_id: str, *, expires_in_minutes: int = 30) -> dict:
    now = datetime.now(timezone.utc)
    actions = [
        {
            "action_id": "action-001",
            "title": "Inspect order serialization",
            "description": "Inspect create_order and correct the confirmed serialization fault.",
            "risk": "HIGH",
            "action_type": "MANUAL",
            "executable": False,
        }
    ]
    digest = action_set_hash(actions)
    return {
        "incident_id": incident_id,
        "generated_at": now.isoformat(),
        "status": "PENDING_APPROVAL",
        "incident_type": "Application Runtime Exception",
        "component": "order-service",
        "severity": "HIGH",
        "confidence": "HIGH",
        "incident_timestamp": now.isoformat(),
        "recommended_actions": actions,
        "approved_actions": [],
        "executed_actions": [],
        "workflow_id": f"incident-approval-{incident_id}",
        "approval": {
            "approval_id": f"approval-{incident_id}",
            "incident_id": incident_id,
            "workflow_id": f"incident-approval-{incident_id}",
            "action_set_version": 1,
            "action_set_hash": digest,
            "status": "PENDING_APPROVAL",
            "requested_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=expires_in_minutes)).isoformat(),
        },
    }


def add_pending(testing_session, report: dict) -> None:
    db = testing_session()
    now = datetime.now(timezone.utc)
    record = IncidentAnalysis(
        incident_id=report["incident_id"],
        incident_timestamp=now,
        environment="test",
        source="test",
        component="order-service",
        incident_type="Application Runtime Exception",
        severity="HIGH",
        message="Order failed",
        status="PENDING_APPROVAL",
        incident_metadata={"category": "Backend"},
        evidence=[],
        report=report,
        workflow_id=report["workflow_id"],
    )
    db.add(record)
    db.commit()
    sync_approval_from_report(db, record, report)
    db.close()


def decision_body(report: dict, *, approve: bool = True) -> dict:
    approval = report["approval"]
    body = {
        "approval_id": approval["approval_id"],
        "action_set_version": approval["action_set_version"],
        "action_set_hash": approval["action_set_hash"],
    }
    if approve:
        body["approved_action_ids"] = [
            item["action_id"] for item in report["recommended_actions"]
        ]
    else:
        body["reason"] = "Requires manual investigation"
    return body


def test_approval_is_exact_and_duplicate_approve_is_idempotent(approval_client):
    client, sessions, headers, signals = approval_client
    report = pending_report("INC-APPROVE-001")
    add_pending(sessions, report)

    first = client.post(
        "/api/incidents/INC-APPROVE-001/approve",
        headers=headers,
        json=decision_body(report),
    )
    second = client.post(
        "/api/incidents/INC-APPROVE-001/approve",
        headers=headers,
        json=decision_body(report),
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["approval_status"] == "APPROVED"
    assert first.json()["approval"]["approved_actions"] == ["action-001"]
    assert len(signals) == 1
    assert signals[0][1]["action_set_hash"] == report["approval"]["action_set_hash"]
    assert first.json()["approval"]["execution_status"] is None


def test_rejection_skips_execution_and_blocks_later_approval(approval_client):
    client, sessions, headers, signals = approval_client
    report = pending_report("INC-REJECT-001")
    add_pending(sessions, report)

    rejected = client.post(
        "/api/incidents/INC-REJECT-001/reject",
        headers=headers,
        json=decision_body(report, approve=False),
    )
    approved = client.post(
        "/api/incidents/INC-REJECT-001/approve",
        headers=headers,
        json=decision_body(report),
    )

    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"
    assert rejected.json()["approval"]["approved_actions"] == []
    assert approved.status_code == 409
    assert len(signals) == 1
    assert signals[0][1]["decision"] == "REJECT"


def test_reject_after_approve_is_conflict(approval_client):
    client, sessions, headers, signals = approval_client
    report = pending_report("INC-CONFLICT-001")
    add_pending(sessions, report)

    assert client.post(
        "/api/incidents/INC-CONFLICT-001/approve",
        headers=headers,
        json=decision_body(report),
    ).status_code == 200
    conflict = client.post(
        "/api/incidents/INC-CONFLICT-001/reject",
        headers=headers,
        json=decision_body(report, approve=False),
    )

    assert conflict.status_code == 409
    assert len(signals) == 1


def test_changed_action_set_and_missing_approved_ids_are_rejected(approval_client):
    client, sessions, headers, signals = approval_client
    report = pending_report("INC-STALE-001")
    add_pending(sessions, report)
    stale = decision_body(report)
    stale["action_set_hash"] = "0" * 64
    missing_ids = decision_body(report)
    missing_ids.pop("approved_action_ids")

    assert client.post(
        "/api/incidents/INC-STALE-001/approve",
        headers=headers,
        json=stale,
    ).status_code == 422
    assert client.post(
        "/api/incidents/INC-STALE-001/approve",
        headers=headers,
        json=missing_ids,
    ).status_code == 422
    assert signals == []


def test_expired_approval_never_signals_execution(approval_client):
    client, sessions, headers, signals = approval_client
    report = pending_report("INC-EXPIRED-001", expires_in_minutes=-1)
    add_pending(sessions, report)

    response = client.post(
        "/api/incidents/INC-EXPIRED-001/approve",
        headers=headers,
        json=decision_body(report),
    )

    assert response.status_code == 410
    assert signals == []


@pytest.mark.anyio
async def test_execution_guard_rejects_missing_or_changed_approval():
    report = pending_report("INC-GUARD-001")
    actions = report["recommended_actions"]
    approval = dict(report["approval"])
    with pytest.raises(PermissionError):
        await execute_approved_recovery(
            {
                "approval": approval,
                "approval_id": approval["approval_id"],
                "action_set_version": 1,
                "recommended_actions": actions,
                "approved_action_ids": ["action-001"],
            }
        )

    approval["status"] = "APPROVED"
    expired = dict(approval)
    expired["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    with pytest.raises(PermissionError):
        await execute_approved_recovery(
            {
                "approval": expired,
                "approval_id": expired["approval_id"],
                "action_set_version": 1,
                "recommended_actions": actions,
                "approved_action_ids": ["action-001"],
            }
        )

    with pytest.raises(ValueError):
        await execute_approved_recovery(
            {
                "approval": approval,
                "approval_id": approval["approval_id"],
                "action_set_version": 1,
                "recommended_actions": [
                    {**actions[0], "description": "Changed after approval"}
                ],
                "approved_action_ids": ["action-001"],
            }
        )


def test_decision_requires_authenticated_operator(approval_client):
    client, sessions, _, signals = approval_client
    report = pending_report("INC-AUTH-001")
    add_pending(sessions, report)

    response = client.post(
        "/api/incidents/INC-AUTH-001/approve",
        json=decision_body(report),
    )

    assert response.status_code == 401
    assert signals == []
