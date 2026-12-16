from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from incident_platform_api.core.database import Base
from incident_platform_api.models.incident import IncidentAnalysis
from incident_platform_api.models.operator import User
from incident_platform_api.schemas.incident import EnterpriseIncidentCreate, FrontendTelemetryEvent
from incident_platform_api.services.incident_analysis import (
    _exception_candidates,
    create_frontend_incident,
    create_incident,
    create_runtime_incident,
    find_correlated_incident,
    list_incidents,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def add_backend_incident(db, metadata, operation="POST /api/orders"):
    record = IncidentAnalysis(
        incident_id="INC-BACKEND-01-01-2026-TEST01",
        incident_timestamp=datetime(2026, 1, 1, 12, tzinfo=timezone.utc),
        environment="test",
        source="backend",
        component="orders-api",
        incident_type="RuntimeError",
        severity="HIGH",
        message="Order request failed",
        operation=operation,
        status="NEW",
        incident_metadata=metadata,
        evidence=[],
        promql_queries=[],
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def frontend_event(**values):
    data = {
        "timestamp": datetime(2026, 1, 1, 12, 1, tzinfo=timezone.utc),
        "event_type": "api_failure",
        "application": "orders-ui",
        "message": "Request failed",
        "operation": "POST /api/orders",
        "url": "http://localhost:8000/api/orders",
        "http_status": 500,
    }
    data.update(values)
    return FrontendTelemetryEvent(**data)


def test_correlates_frontend_and_backend_by_request_id(db):
    backend = add_backend_incident(db, {"request_context": {"request_id": "request-123"}})

    match = find_correlated_incident(db, frontend_event(request_id="request-123"))

    assert match.id == backend.id


def test_does_not_correlate_by_endpoint_and_http_status_alone(db):
    add_backend_incident(db, {"http_status": 500})

    match = find_correlated_incident(db, frontend_event())

    assert match is None


def test_does_not_correlate_unrelated_event(db):
    add_backend_incident(db, {"http_status": 500})

    match = find_correlated_incident(
        db,
        frontend_event(operation="GET /api/profile", url="http://localhost:8000/api/profile", http_status=404),
    )

    assert match is None


def enterprise_event(request_id, incident_id=None):
    return EnterpriseIncidentCreate(
        incident_id=incident_id,
        incident_timestamp=datetime(2026, 1, 1, 12, tzinfo=timezone.utc),
        environment="test",
        source="backend",
        component="inventory-api",
        incident_type="OperationFailure",
        severity="HIGH",
        message="Inventory update failed",
        operation="PATCH /api/inventory/1",
        request_id=request_id,
        request_context={"request_id": request_id} if request_id else {},
        evidence=[
            {
                "source": "application",
                "timestamp": "2026-01-01T12:00:00Z",
                "message": "operation failed",
                "component": "inventory-api",
                "kind": "traceback",
                "metadata": {},
            }
        ],
    )


def test_same_request_processed_twice_returns_one_incident(db):
    first = create_incident(db, enterprise_event("request-one"))
    second = create_incident(db, enterprise_event("request-one"))

    assert first.id == second.id
    assert db.query(IncidentAnalysis).count() == 1


def test_same_failure_from_independent_requests_remains_separate(db):
    first = create_incident(db, enterprise_event("request-one"))
    second = create_incident(db, enterprise_event("request-two"))

    assert first.id != second.id
    assert db.query(IncidentAnalysis).count() == 2


def test_distinct_request_ids_are_not_merged_by_shared_trace(db):
    first_payload = enterprise_event("request-one").model_copy(
        update={"trace_id": "shared-trace"}
    )
    second_payload = enterprise_event("request-two").model_copy(
        update={"trace_id": "shared-trace"}
    )

    first = create_incident(db, first_payload)
    second = create_incident(db, second_payload)

    assert first.id != second.id
    assert db.query(IncidentAnalysis).count() == 2


def test_same_request_observed_by_multiple_detection_paths_merges_evidence(db):
    first_payload = enterprise_event("request-one")
    second_payload = first_payload.model_copy(
        update={
            "message": "Middleware observed the failed request",
            "evidence": [
                {
                    "source": "middleware",
                    "timestamp": "2026-01-01T12:00:01Z",
                    "message": "request returned an error",
                    "component": "inventory-api",
                    "kind": "log",
                    "metadata": {},
                }
            ],
        }
    )

    first = create_incident(db, first_payload)
    second = create_incident(db, second_payload)

    assert first.id == second.id
    assert db.query(IncidentAnalysis).count() == 1
    assert {item["source"] for item in second.evidence} == {
        "application",
        "middleware",
    }


def test_replayed_explicit_event_is_idempotent(db):
    payload = enterprise_event(None, incident_id="INC-EXPLICIT-001")
    first = create_incident(db, payload)
    second = create_incident(db, payload)

    assert first.id == second.id
    assert db.query(IncidentAnalysis).count() == 1


def test_replayed_frontend_event_returns_same_incident(db):
    payload = frontend_event(
        event_id="frontend-event-one",
        request_id="request-one",
        request_context={"request_id": "request-one"},
    )
    first = create_frontend_incident(db, payload)
    second = create_frontend_incident(db, payload)

    assert first.id == second.id
    assert db.query(IncidentAnalysis).count() == 1


def test_exception_candidate_traversal_handles_context_cycles():
    outer = RuntimeError("outer")
    inner = ValueError("inner")
    outer.__context__ = inner
    inner.__context__ = outer

    candidates = _exception_candidates(outer)

    assert candidates == [inner, outer]


def test_runtime_observation_is_idempotent_for_same_request(db):
    error = RuntimeError("runtime operation failed")
    first = create_runtime_incident(
        db,
        error,
        service="inventory-api",
        environment="test",
        operation="PATCH /api/inventory/1",
        metadata={"request_context": {"request_id": "request-one"}},
    )
    second = create_runtime_incident(
        db,
        error,
        service="inventory-api",
        environment="test",
        operation="PATCH /api/inventory/1",
        metadata={"request_context": {"request_id": "request-one"}},
    )

    assert first.id == second.id
    assert db.query(IncidentAnalysis).count() == 1


def test_list_incidents_orders_lightweight_ids_before_loading_large_payloads(db):
    older = add_backend_incident(db, {"payload": "x" * 200000})
    newer = IncidentAnalysis(
        incident_id="INC-BACKEND-02-01-2026-TEST02",
        incident_timestamp=datetime(2026, 1, 2, 12, tzinfo=timezone.utc),
        environment="test",
        source="backend",
        component="orders-api",
        incident_type="RuntimeError",
        severity="HIGH",
        message="Newer request failed",
        operation="POST /api/orders",
        status="NEW",
        incident_metadata={"payload": "y" * 200000},
        evidence=[{"message": "z" * 200000}],
        report={"technical_explanation": "r" * 200000},
        promql_queries=[],
    )
    db.add(newer)
    db.commit()

    result = list_incidents(db, limit=2)

    assert [item.id for item in result] == [newer.id, older.id]
