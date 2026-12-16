from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from incident_platform_api.api.auth import get_current_user
from incident_platform_api.api.incidents import get_mcp_client
from incident_platform_api.models.operator import User
from incident_platform_api.core.database import Base, get_db
from incident_platform_api.main import app
from incident_platform_api.models.incident import IncidentAnalysis
from incident_platform_api.schemas.incident import EnterpriseIncidentCreate, FrontendTelemetryEvent
from incident_platform_api.services.incident_analysis import (
    _component_logql,
    analyze_incident,
    create_frontend_incident,
    create_incident,
    find_correlated_incident,
    create_runtime_incident,
)
from incident_platform_api.services.mcp_client import (
    MCPClient,
    MCPClientConfig,
    MCPTimeoutError,
    MCPTool,
)


ERROR_MESSAGE = "'str' object has no attribute 'missing_method'"



def _admin_operator() -> User:
    return User(id=1, name="Operator", email="operator@example.com", role="admin")


@pytest.fixture
def db() -> Session:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


def incident_payload(component: str = "catalog-service") -> EnterpriseIncidentCreate:
    return EnterpriseIncidentCreate(
        incident_id=f"INC-{component}-001",
        timestamp="2026-08-28T10:00:00Z",
        environment="test",
        source="enterprise-test",
        service=component,
        incident_type="application_error",
        severity="HIGH",
        error="Catalog lookup failed",
        request="GET /catalog/42",
        evidence=[
            {
                "source": "application",
                "timestamp": "2026-08-28T10:00:02Z",
                "message": (
                    "Traceback (most recent call last):\n"
                    '  File "catalog.py", line 41, in get_product\n'
                    "    product.missing_method()\n"
                    f"AttributeError: {ERROR_MESSAGE}"
                ),
                "component": component,
                "kind": "traceback",
                "labels": {"service": component},
                "metadata": {
                    "error": {
                        "type": "AttributeError",
                        "message": ERROR_MESSAGE,
                        "file": "catalog.py",
                        "line": 41,
                        "function": "get_product",
                    }
                },
            }
        ],
    )


def test_generated_incident_id_uses_category_and_incident_date(db: Session) -> None:
    record = create_incident(
        db,
        EnterpriseIncidentCreate(
            timestamp="2026-08-31T10:15:00Z",
            source="backend",
            service="dynamic-service",
            incident_type="application_error",
            message="Dynamic error",
        ),
    )

    assert re.fullmatch(
        r"INC-Backend-2026-08-31-001",
        record.incident_id,
    )
    frontend_record = create_frontend_incident(
        db,
        FrontendTelemetryEvent(
            timestamp="2026-08-31T10:16:00Z",
            event_type="javascript_error",
            application="dynamic-frontend",
            message="Dynamic browser exception",
        ),
    )
    assert re.fullmatch(
        r"INC-Frontend-2026-08-31-001",
        frontend_record.incident_id,
    )
    github_record = create_incident(
        db,
        EnterpriseIncidentCreate(
            timestamp="2026-08-31T10:17:00Z",
            source="github",
            service="github-integration",
            incident_type="deployment_change_failure",
            message="Deployment failed after commit abc123",
        ),
    )
    database_record = create_incident(
        db,
        EnterpriseIncidentCreate(
            timestamp="2026-08-31T10:18:00Z",
            source="mysql",
            service="mysql",
            incident_type="invalid_sql_query",
            message="Unknown table incident_demo_missing_table",
        ),
    )

    assert re.fullmatch(r"INC-GitHub-2026-08-31-001", github_record.incident_id)
    assert re.fullmatch(r"INC-Database-2026-08-31-001", database_record.incident_id)


class FakeMCPClient:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.is_connected = False

    async def discover_tools(self) -> list[MCPTool]:
        return [
            MCPTool(
                name="analyze_incident",
                description="Analyze an incident",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
            )
        ]

    async def invoke_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        values = dict(arguments or {})
        self.calls.append((name, values))
        if self.error:
            raise self.error
        event = values["event"]
        if name == "collect_incident_evidence":
            return {
                "bundle": {
                    "items": [
                        {
                            "source": "loki",
                            "timestamp": event["incident_timestamp"],
                            "message": "Dynamic collected traceback exception",
                            "component": event["component"],
                            "kind": "traceback",
                        }
                    ]
                },
                "component": {"component": event["component"]},
                "evidence": {"validation": "VALIDATED"},
            }
        if name == "collect_github_evidence":
            return {
                "items": [
                    {
                        "source": "github",
                        "timestamp": event["incident_timestamp"],
                        "message": "Commit abc123 preceded the failed deployment",
                        "component": event["component"],
                        "kind": "commit",
                        "metadata": {
                            "repository": "example/orders",
                            "commit_sha": "abc123",
                        },
                    }
                ]
            }
        evidence = values.get("evidence", {}).get("items", [])
        return {
            "incident_id": event["incident_id"],
            "generated_at": "2026-08-28T10:01:00Z",
            "status": "SUCCESS",
            "incident_type": event["event_type"],
            "component": event["component"],
            "severity": event["severity"],
            "confidence": "HIGH",
            "incident_timestamp": event["incident_timestamp"],
            "evidence": evidence,
            "root_cause": evidence[0]["message"] if evidence else "",
        }

    async def close(self) -> None:
        self.is_connected = False


@pytest.mark.anyio
async def test_enterprise_incident_uses_real_mcp_server(
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    payload = incident_payload("catalog-service").model_copy(
        update={"incident_id": None}
    )
    record = create_incident(db, payload)
    assert record.incident_id == "INC-Backend-2026-08-28-001"
    executable = Path(sys.executable).parent / "incident-agents-mcp"
    config = MCPClientConfig(
        server_command=str(executable),
        timeout=30,
    )

    async with MCPClient(config) as client:
        result = await analyze_incident(db, record, client)

    assert result.status == "SUCCESS"
    assert result.component == "catalog-service"
    assert result.report["error_type"] == "AttributeError"
    assert result.report["error_message"] == ERROR_MESSAGE
    assert result.report["error_file"] == "catalog.py"
    assert result.report["error_line"] == 41
    assert result.report["error_function"] == "get_product"
    assert any(
        "catalog.py" in action
        and "get_product" in action
        for action in result.report["recovery_actions"]
    )
    assert result.report["executed_actions"] == []
    assert result.report["evidence"][0]["component"] == "catalog-service"
    assert (tmp_path / f"{result.incident_id}.json").exists()


@pytest.mark.anyio
async def test_generated_runtime_exception_reaches_real_agents(
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    try:
        getattr("runtime-value", "missing_method")()
    except AttributeError as exc:
        record = create_runtime_incident(
            db,
            exc,
            service="runtime-test-service",
            environment="test",
            operation="POST /runtime-test",
        )

    error = record.evidence[0]["metadata"]["error"]
    executable = Path(sys.executable).parent / "incident-agents-mcp"
    async with MCPClient(
        MCPClientConfig(server_command=str(executable), timeout=30)
    ) as client:
        result = await analyze_incident(db, record, client)

    assert result.report["error_type"] == "AttributeError"
    assert result.report["error_message"] == error["message"]
    assert result.report["error_file"] == error["file"]
    assert result.report["error_line"] == error["line"]
    assert result.report["error_function"] == error["function"]
    assert result.report["component"] == "runtime-test-service"


@pytest.mark.anyio
async def test_key_error_recommendations_name_the_actual_missing_field(
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    try:
        test_order = {"order_id": "TEST-ORDER"}
        test_order["required_customer_tier"]
    except KeyError as exc:
        record = create_runtime_incident(
            db,
            exc,
            service="order-service",
            environment="test",
            operation="POST /api/test/backend-error",
            metadata={
                "request_context": {
                    "correlation_id": "test-correlation-id",
                }
            },
        )
    record.evidence = [
        *record.evidence,
        {
            "source": "frontend",
            "timestamp": record.incident_timestamp.isoformat(),
            "message": "api_failure: POST /api/test/backend-error returned 500",
            "component": "incident-demo-frontend",
            "kind": "error",
            "metadata": {
                "http_status": 500,
                "request_context": {"correlation_id": "test-correlation-id"},
            },
        },
    ]
    db.commit()

    executable = Path(sys.executable).parent / "incident-agents-mcp"
    async with MCPClient(
        MCPClientConfig(server_command=str(executable), timeout=30)
    ) as client:
        result = await analyze_incident(db, record, client)

    report = result.report
    assert report["error_type"] == "KeyError"
    assert report["error_message"] == "'required_customer_tier'"
    assert report["error_function"] == "test_key_error_recommendations_name_the_actual_missing_field"
    assert report["error_endpoint"] == "POST /api/test/backend-error"
    assert "required_customer_tier" in report["root_cause"]
    assert any("required_customer_tier" in action for action in report["recovery_actions"])
    assert any("required_customer_tier" in action for action in report["preventive_actions"])
    assert report["related_frontend_events"][0]["source"] == "frontend"
    assert "api_failure" in report["related_frontend_events"][0]["message"]
    assert "Correlated frontend symptom" in report["technical_explanation"]
    assert "backend causal path" in report["technical_explanation"]


@pytest.mark.anyio
async def test_frontend_exception_reaches_real_agents(
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")
    monkeypatch.setenv("MCP_ANALYZE_VIA_TEMPORAL", "false")
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    record = create_frontend_incident(
        db,
        FrontendTelemetryEvent(
            event_id="FE-REAL-001",
            timestamp="2026-08-28T11:00:00Z",
            event_type="javascript_error",
            application="enterprise-portal",
            environment="test",
            component="search-panel",
            message="Cannot read properties of undefined",
            exception_name="TypeError",
            stack="TypeError: Cannot read properties of undefined at renderSearch",
            file="SearchPanel.js",
            line=92,
            function="renderSearch",
            code="throw error;",
            route="/search",
        ),
    )
    executable = Path(sys.executable).parent / "incident-agents-mcp"

    async with MCPClient(
        MCPClientConfig(server_command=str(executable), timeout=30)
    ) as client:
        result = await analyze_incident(db, record, client)

    assert result.status == "SUCCESS"
    assert result.report["component"] == "search-panel"
    assert result.report["incident_type"] == "Frontend JavaScript Exception"
    assert result.report["error_type"] == "TypeError"
    assert result.report["error_file"] == "SearchPanel.js"
    assert result.report["error_line"] == 92
    assert result.report["error_function"] == "renderSearch"
    assert result.report["error_code"] == "throw error;"


def test_enterprise_incident_api_and_dashboard(db: Session) -> None:
    fake = FakeMCPClient()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    app.dependency_overrides[get_mcp_client] = lambda: fake
    try:
        client = TestClient(app)
        created = client.post(
            "/api/incidents",
            json=incident_payload("inventory-api").model_dump(mode="json"),
        )
        analyzed = client.post(
            "/api/incidents/INC-inventory-api-001/analyze",
            json={},
        )
        detail = client.get("/api/incidents/INC-inventory-api-001")
        report = client.get("/api/incidents/INC-inventory-api-001/report")
        dashboard = client.get("/api/dashboard")
        telemetry_script = client.get("/static/frontend-telemetry.js")
        tools = client.get("/api/mcp/tools")
    finally:
        app.dependency_overrides.clear()

    assert created.status_code == 201
    assert analyzed.status_code == 200
    assert detail.status_code == 200
    assert report.status_code == 200
    assert dashboard.status_code == 200
    assert "Incident Operations" in dashboard.text
    assert telemetry_script.status_code == 200
    assert tools.status_code == 200
    assert tools.json()[0]["name"] == "analyze_incident"
    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]
    assert fake.calls[1][1]["event"]["component"] == "inventory-api"
    assert analyzed.json()["report"]["component"] == "inventory-api"


def test_external_mcp_report_file_is_visible_in_existing_dashboard_api(
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    report = {
        "incident_id": "INC-Database-20260908-EXTERNAL01",
        "generated_at": "2026-09-08T08:00:01Z",
        "status": "SUCCESS",
        "incident_type": "HTTP 5xx Failure",
        "category": "Database",
        "incident_date": "08-09-2026",
        "source": "external-enterprise-application",
        "component": "order-service",
        "severity": "HIGH",
        "confidence": "HIGH",
        "incident_timestamp": "2026-09-08T08:00:00Z",
        "error_type": "DatabaseConnectionTimeout",
        "error_message": "Database connection timeout",
        "error_layer": "database",
        "error_endpoint": "POST /api/orders",
        "raw_error": "Order creation failed: Database connection timeout",
        "evidence": [
            {
                "source": "external-enterprise-application",
                "timestamp": "2026-09-08T08:00:00Z",
                "message": "Database connection timeout",
                "component": "order-service",
                "kind": "error",
                "metadata": {"database": "order_db"},
            }
        ],
        "root_cause": "DatabaseConnectionTimeout: Database connection timeout.",
        "recovery_actions": ["Restore the order-service database connection."],
    }
    (tmp_path / f"{report['incident_id']}.json").write_text(
        json.dumps(report),
        encoding="utf-8",
    )
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    try:
        client = TestClient(app)
        listed = client.get("/api/incidents")
        detail = client.get(f"/api/incidents/{report['incident_id']}")
        stored_report = client.get(f"/api/incidents/{report['incident_id']}/report")
        dashboard = client.get("/api/dashboard")
    finally:
        app.dependency_overrides.clear()

    assert listed.status_code == 200
    listed_item = next(
        item for item in listed.json() if item["incident_id"] == report["incident_id"]
    )
    assert listed_item["source"] == "external-enterprise-application"
    assert listed_item["category"] == "Database"
    assert listed_item["status"] == "SUCCESS"
    assert listed_item["metadata"]["storage"] == "report_file"
    assert detail.status_code == 200
    assert detail.json()["report"]["error_type"] == "DatabaseConnectionTimeout"
    assert stored_report.status_code == 200
    assert stored_report.json()["root_cause"] == report["root_cause"]
    assert "Recommended actions" in dashboard.text
    assert "MySQL/SQL" in dashboard.text


@pytest.mark.anyio
async def test_enterprise_analysis_collects_dynamic_evidence_through_mcp(
    db: Session,
) -> None:
    fake = FakeMCPClient()
    payload = EnterpriseIncidentCreate(
        incident_id="INC-DYNAMIC-COLLECTION-001",
        timestamp="2026-08-28T12:00:00Z",
        environment="test",
        source="external-enterprise-application",
        service="dynamic-search-service",
        incident_type="application_error",
        severity="HIGH",
        error="Search requests are failing",
    )
    record = create_incident(db, payload)

    result = await analyze_incident(db, record, fake)

    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]
    assert fake.calls[0][1]["logql"] == '{application="dynamic-search-service"}'
    assert result.evidence[0]["component"] == "dynamic-search-service"
    assert result.report["component"] == "dynamic-search-service"


@pytest.mark.anyio
async def test_existing_backend_evidence_is_augmented_from_observability(
    db: Session,
) -> None:
    fake = FakeMCPClient()
    record = create_incident(db, incident_payload("order-service"))

    result = await analyze_incident(db, record, fake)

    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]
    assert fake.calls[0][1]["logql"] == '{application="order-service"}'
    assert len(result.evidence) == 2


def test_mysql_incident_uses_mysql_log_query() -> None:
    assert _component_logql("mysql") == '{application="mysql"}'
    assert _component_logql("database") == '{application="mysql"}'


@pytest.mark.anyio
async def test_github_source_automatically_collects_github_evidence(
    db: Session,
) -> None:
    fake = FakeMCPClient()
    record = create_incident(
        db,
        EnterpriseIncidentCreate(
            incident_id="INC-GitHub-20260828-001",
            timestamp="2026-08-28T12:30:00Z",
            environment="test",
            source="github",
            service="github-integration",
            incident_type="deployment_change_failure",
            severity="HIGH",
            message="Deployment failed after commit abc123",
            metadata={
                "repository": "example/orders",
                "commit_sha": "abc123",
            },
            evidence=[
                {
                    "source": "github",
                    "timestamp": "2026-08-28T12:30:00Z",
                    "message": "Deployment failed after commit abc123",
                    "component": "github-integration",
                    "kind": "deployment_failure",
                }
            ],
        ),
    )

    result = await analyze_incident(db, record, fake)

    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "collect_github_evidence",
        "analyze_incident",
    ]
    assert result.incident_id == "INC-GitHub-20260828-001"
    assert any(item["source"] == "github" for item in result.evidence)


@pytest.mark.anyio
async def test_frontend_api_failure_collects_correlated_backend_evidence(
    db: Session,
) -> None:
    fake = FakeMCPClient()
    record = create_frontend_incident(
        db,
        FrontendTelemetryEvent(
            event_id="FE-API-CORRELATION-001",
            timestamp="2026-08-28T11:30:00Z",
            event_type="api_failure",
            application="enterprise-portal",
            environment="test",
            component="checkout-page",
            message="API request failed",
            url="/api/orders",
            operation="POST",
            request_context={"correlation_id": "corr-dynamic-123"},
        ),
    )

    result = await analyze_incident(db, record, fake)

    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]
    assert fake.calls[0][1]["logql"] == (
        '{application="checkout-page"} |= "corr-dynamic-123"'
    )
    assert result.evidence[-1]["message"] == (
        "Dynamic collected traceback exception"
    )


def test_frontend_api_failure_attaches_to_existing_backend_incident(
    db: Session,
) -> None:
    backend = create_incident(
        db,
        EnterpriseIncidentCreate(
            incident_timestamp="2026-08-28T13:00:00Z",
            environment="test",
            source="backend",
            service="order-service",
            incident_type="application_error",
            severity="HIGH",
            message="Backend order operation failed",
            request_context={"correlation_id": "corr-shared-001"},
            evidence=[
                {
                    "source": "application",
                    "timestamp": "2026-08-28T13:00:01Z",
                    "message": "AttributeError in order_service.py",
                    "component": "order-service",
                    "kind": "traceback",
                    "metadata": {"error": {"type": "AttributeError"}},
                }
            ],
        ),
    )
    probe = FrontendTelemetryEvent(
        event_id="FE-PROBE",
        timestamp="2026-08-28T13:00:02Z",
        event_type="api_failure",
        application="orders-ui",
        component="order-service",
        message="POST /orders returned HTTP 500",
        http_status=500,
        url="/orders/",
        operation="POST",
        request_context={"correlation_id": "corr-shared-001"},
    )
    assert backend.incident_metadata["request_context"]["correlation_id"] == (
        "corr-shared-001"
    )
    assert find_correlated_incident(db, probe) == backend
    fake = FakeMCPClient()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    app.dependency_overrides[get_mcp_client] = lambda: fake
    try:
        response = TestClient(app).post(
            "/api/telemetry/frontend?analyze=true",
            json={
                "event_id": "FE-RELATED-001",
                "timestamp": "2026-08-28T13:00:02Z",
                "source": "frontend",
                "event_type": "api_failure",
                "application": "orders-ui",
                "environment": "test",
                "component": "order-service",
                "message": "POST /orders returned HTTP 500",
                "http_status": 500,
                "url": "/orders/",
                "operation": "POST",
                "request_context": {"correlation_id": "corr-shared-001"},
            },
        )
        assert response.json()["incident"]["incident_id"] == backend.incident_id
        second_response = TestClient(app).post(
            "/api/telemetry/frontend?analyze=true",
            json={
                "event_id": "FE-RELATED-002",
                "timestamp": "2026-08-28T13:00:03Z",
                "source": "frontend",
                "event_type": "captured_exception",
                "application": "orders-ui",
                "environment": "test",
                "component": "order-service",
                "message": "500 Internal Server Error",
                "exception_name": "Error",
                "request_context": {"correlation_id": "corr-shared-001"},
            },
        )
    finally:
        app.dependency_overrides.clear()

    body = second_response.json()
    assert response.status_code == 202
    assert body["incident"]["incident_id"] == backend.incident_id
    assert body["analyzed"] is False
    assert body["incident"]["category"] == "Backend"
    records = db.query(IncidentAnalysis).all()
    assert len(records) == 1
    assert len(records[0].evidence) == 4
    assert set(records[0].incident_metadata["related_frontend_event_ids"]) == {
        "FE-RELATED-001",
        "FE-RELATED-002",
    }
    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]


def test_frontend_telemetry_preserves_exact_context(db: Session) -> None:
    fake = FakeMCPClient()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    app.dependency_overrides[get_mcp_client] = lambda: fake
    payload = {
        "event_id": "FE-DYNAMIC-001",
        "timestamp": "2026-08-28T11:00:00Z",
        "event_type": "javascript_error",
        "application": "customer-portal",
        "environment": "test",
        "component": "product-panel",
        "message": "Cannot read properties of undefined",
        "exception_name": "TypeError",
        "stack": "TypeError: Cannot read properties of undefined at ProductPanel.render",
        "file": "ProductPanel.js",
        "line": 88,
        "column": 17,
        "function": "render",
        "route": "/products/42",
        "release": "test-build",
        "session_id": "session-dynamic-1",
        "request_context": {"request_id": "request-dynamic-1"},
        "user_context": {"role": "customer"},
    }
    try:
        response = TestClient(app).post(
            "/api/telemetry/frontend",
            params={"analyze": "true"},
            json=payload,
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 202
    body = response.json()
    assert body["analyzed"] is True
    evidence = body["incident"]["evidence"][0]
    assert "metadata" not in body["incident"]["metadata"]
    assert body["incident"]["metadata"]["error"]["file"] == "ProductPanel.js"
    assert body["incident"]["metadata"]["session_id"] == "session-dynamic-1"
    assert body["incident"]["metadata"]["request_context"]["request_id"] == "request-dynamic-1"
    assert body["incident"]["metadata"]["user_context"]["role"] == "customer"
    assert evidence["component"] == "product-panel"
    assert evidence["metadata"]["error"]["file"] == "ProductPanel.js"
    assert evidence["metadata"]["error"]["line"] == 88
    assert evidence["metadata"]["error"]["function"] == "render"
    assert [call[0] for call in fake.calls] == [
        "collect_incident_evidence",
        "analyze_incident",
    ]


def test_normal_frontend_telemetry_is_not_auto_analyzed(db: Session) -> None:
    fake = FakeMCPClient()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    app.dependency_overrides[get_mcp_client] = lambda: fake
    test_client = TestClient(app)
    try:
        response = test_client.post(
            "/api/telemetry/frontend",
            json={
                "event_type": "custom_event",
                "application": "customer-portal",
                "environment": "test",
                "message": "Normal navigation completed",
            },
        )
        listed_incidents = test_client.get("/api/incidents").json()
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 202
    body = response.json()
    telemetry_id = body["incident"]["incident_id"]
    assert body["analyzed"] is False
    assert body["incident"]["status"] == "TELEMETRY"
    assert fake.calls == []
    assert all(
        item["incident_id"] != telemetry_id
        for item in listed_incidents
    )


def test_mcp_timeout_is_returned_as_gateway_timeout(db: Session) -> None:
    fake = FakeMCPClient(MCPTimeoutError("MCP tool timed out: analyze_incident"))
    create_incident(db, incident_payload("billing-service"))

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = _admin_operator
    app.dependency_overrides[get_mcp_client] = lambda: fake
    try:
        response = TestClient(app).post(
            "/api/incidents/INC-billing-service-001/analyze",
            json={},
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 504
    assert response.json()["detail"] == "MCP tool timed out: analyze_incident"
    record = db.query(IncidentAnalysis).filter_by(
        incident_id="INC-billing-service-001"
    ).one()
    assert record.status == "FAILED"
