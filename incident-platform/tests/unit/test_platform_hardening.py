"""Tests for report ownership, SQL storage, deduplication, credentials, webhooks,
execution adapters, and trace evidence."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

import pytest

from incident_agents import app_identity
from incident_agents.app_identity import (
    ApplicationAccessError,
    ApplicationIdentity,
    RateLimiter,
    assert_incident_id_allowed,
    load_application_registry,
    resolve_bearer_application,
    stamp_event_metadata,
)
from incident_agents.config import AgentConfig
from incident_agents.fingerprint import incident_fingerprint
from incident_agents.models import IncidentEvent, IncidentReport
from incident_agents import report_store
from incident_agents.report_store import (
    ReportOwnershipError,
    SQLReportRepository,
    find_recent_duplicate,
    get_report,
    import_json_reports,
    list_reports,
    save_report,
)

SERVICE_A = ApplicationIdentity(id="service-a", name="Service A", incident_id_prefix="INC-ServiceA-")
SERVICE_B = ApplicationIdentity(id="service-b", name="Service B", incident_id_prefix="INC-ServiceB-")


def _report(incident_id: str, application_id: str | None, **overrides: Any) -> IncidentReport:
    values = {
        "incident_id": incident_id,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "SUCCESS",
        "incident_type": "Application Failure",
        "source": "test",
        "application_id": application_id,
        "component": "service",
        "severity": "HIGH",
        "confidence": "HIGH",
        "incident_timestamp": "2026-01-15T10:00:00Z",
        "summary": f"Summary for {incident_id}",
        "root_cause": "root",
    }
    values.update(overrides)
    return IncidentReport(**values)


@pytest.fixture
def file_config(tmp_path: Path) -> AgentConfig:
    return replace(AgentConfig(), report_dir=str(tmp_path / "reports"))


@pytest.fixture
def sql_config(tmp_path: Path) -> AgentConfig:
    return replace(
        AgentConfig(),
        report_dir=str(tmp_path / "reports"),
        report_database_url=f"sqlite:///{tmp_path / 'reports.db'}",
    )


@pytest.fixture(params=["file", "sql"])
def store_config(request, file_config, sql_config) -> AgentConfig:
    return file_config if request.param == "file" else sql_config


# ------------------------------------------------------------------
# Report ownership and storage
# ------------------------------------------------------------------


def test_report_from_another_application_cannot_overwrite(store_config):
    save_report(_report("INC-Shared-1", "service-a"), store_config)
    with pytest.raises(ReportOwnershipError):
        save_report(_report("INC-Shared-1", "service-b"), store_config)
    stored = get_report("INC-Shared-1", store_config, enforce_authorization=False)
    assert stored is not None and stored.application_id == "service-a"
    # The owner may update its own report.
    save_report(_report("INC-Shared-1", "service-a", status="PENDING_APPROVAL"), store_config)
    assert get_report("INC-Shared-1", store_config, enforce_authorization=False).status == "PENDING_APPROVAL"


def test_listing_and_reading_are_scoped_to_the_caller(store_config):
    save_report(_report("INC-ServiceA-1", "service-a"), store_config)
    save_report(_report("INC-ServiceB-1", "service-b", status="PENDING_APPROVAL"), store_config)

    a_items = list_reports(config=store_config, application=SERVICE_A)
    assert [item["incident_id"] for item in a_items] == ["INC-ServiceA-1"]
    assert list_reports(config=store_config, application=SERVICE_B, status="pending_approval")[0][
        "incident_id"
    ] == "INC-ServiceB-1"
    assert list_reports(config=store_config, application=SERVICE_A, application_id="service-b") == []
    with pytest.raises(ApplicationAccessError):
        get_report("INC-ServiceB-1", store_config, application=SERVICE_A)


def test_sql_store_keeps_json_backup_and_imports_existing_files(sql_config, file_config):
    legacy = _report("INC-ServiceA-legacy", "service-a")
    save_report(legacy, file_config)  # written before the database existed

    counts = import_json_reports(sql_config)
    assert counts == {"imported": 1, "skipped": 0, "invalid": 0}
    assert import_json_reports(sql_config)["skipped"] == 1

    save_report(_report("INC-ServiceA-new", "service-a"), sql_config)
    assert (Path(sql_config.report_dir) / "INC-ServiceA-new.json").is_file()
    repository = report_store.get_repository(sql_config)
    assert isinstance(repository, SQLReportRepository)
    ids = {item["incident_id"] for item in list_reports(config=sql_config, application=SERVICE_A)}
    assert ids == {"INC-ServiceA-legacy", "INC-ServiceA-new"}


def test_sql_listing_supports_search_and_pagination(sql_config):
    for index in range(5):
        save_report(_report(f"INC-ServiceA-{index}", "service-a", component=f"part-{index}"), sql_config)
    page = list_reports(config=sql_config, application=SERVICE_A, limit=2, offset=1)
    assert len(page) == 2
    found = list_reports(config=sql_config, application=SERVICE_A, search="part-3")
    assert [item["incident_id"] for item in found] == ["INC-ServiceA-3"]


# ------------------------------------------------------------------
# Deduplication
# ------------------------------------------------------------------


def test_fingerprint_ignores_line_numbers_and_ids():
    first = incident_fingerprint(
        application_id="service-a", component="api", error_type="KeyError",
        error_file="handlers.py", error_function="create", error_endpoint="/orders/123",
        incident_type=None, message=None,
    )
    second = incident_fingerprint(
        application_id="service-a", component="api", error_type="KeyError",
        error_file="handlers.py", error_function="create", error_endpoint="/orders/456",
        incident_type=None, message=None,
    )
    other_app = incident_fingerprint(
        application_id="service-b", component="api", error_type="KeyError",
        error_file="handlers.py", error_function="create", error_endpoint="/orders/123",
        incident_type=None, message=None,
    )
    assert first == second
    assert first != other_app


def test_repeated_failure_is_merged_into_recent_incident(monkeypatch, file_config):
    import incident_agents.mcp.server as server

    monkeypatch.setenv("INCIDENT_REPORT_DIR", file_config.report_dir)
    monkeypatch.setenv("INCIDENT_DEDUPLICATE_WINDOW_SECONDS", "300")
    error = {"type": "KeyError", "file": "handlers.py", "function": "create", "endpoint": "POST /orders"}
    first_event = IncidentEvent(
        incident_id="INC-ServiceA-1",
        incident_timestamp="2026-01-15T10:00:00Z",
        component="api",
        metadata={"application_id": "service-a", "error": error},
    )
    fingerprint = server._event_fingerprint(first_event)
    save_report(_report("INC-ServiceA-1", "service-a", fingerprint=fingerprint), AgentConfig())

    repeat = first_event.model_copy(update={"incident_id": "INC-ServiceA-2"})
    merged = server._merge_duplicate(repeat)
    assert merged is not None and merged.incident_id == "INC-ServiceA-1"
    stored = get_report("INC-ServiceA-1", AgentConfig(), enforce_authorization=False)
    assert stored.occurrence_count == 2
    assert stored.duplicate_incident_ids == ["INC-ServiceA-2"]
    # Re-submitting the same duplicate does not count twice.
    server._merge_duplicate(repeat)
    assert get_report("INC-ServiceA-1", AgentConfig(), enforce_authorization=False).occurrence_count == 2

    monkeypatch.setenv("INCIDENT_DEDUPLICATE_WINDOW_SECONDS", "0")
    assert server._merge_duplicate(repeat.model_copy(update={"incident_id": "INC-ServiceA-3"})) is None


def test_old_incidents_are_not_deduplicated(file_config):
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    save_report(_report("INC-ServiceA-old", "service-a", fingerprint="abc", generated_at=old), file_config)
    assert find_recent_duplicate(
        application_id="service-a", fingerprint="abc", exclude_incident_id="INC-ServiceA-new",
        window_seconds=300, config=file_config,
    ) is None


# ------------------------------------------------------------------
# Application credentials
# ------------------------------------------------------------------


def test_incident_id_prefix_is_enforced_for_applications_only():
    assert_incident_id_allowed("INC-ServiceA-1", SERVICE_A)
    with pytest.raises(ApplicationAccessError):
        assert_incident_id_allowed("INC-ServiceB-1", SERVICE_A)
    operator = ApplicationIdentity(id="platform-operator", name="Operator", access_all=True)
    assert_incident_id_allowed("INC-ServiceB-1", operator)


def test_operator_keeps_supplied_owner_but_applications_cannot_spoof():
    operator = ApplicationIdentity(id="platform-operator", name="Operator", access_all=True)
    assert stamp_event_metadata({"application_id": "service-a"}, operator)["application_id"] == "service-a"
    assert stamp_event_metadata({"application_id": "service-b"}, SERVICE_A)["application_id"] == "service-a"


def test_token_rotation_expiry_and_duplicates(tmp_path):
    expired = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    config = tmp_path / "apps.json"
    config.write_text(
        json.dumps(
            {
                "applications": [
                    {
                        "id": "service-a",
                        "incident_id_prefix": "INC-ServiceA-",
                        "tokens": ["new-token", {"token": "old-token", "expires_at": expired}],
                        "rate_limit_per_minute": 30,
                        "webhook_url": "https://service-a.example/hooks",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    env = {"MCP_APPLICATIONS_FILE": str(config), "MCP_TRANSPORT": "streamable-http"}
    current = resolve_bearer_application("Bearer new-token", environ=env)
    assert current is not None and current.id == "service-a" and current.rate_limit_per_minute == 30
    assert resolve_bearer_application("Bearer old-token", environ=env) is None

    compact = {"MCP_APPLICATIONS": "service-a:one|two:INC-ServiceA-"}
    assert resolve_bearer_application("Bearer two", environ=compact).id == "service-a"
    with pytest.raises(ValueError):
        load_application_registry({"MCP_APPLICATIONS": "a:same,b:same"})


def test_registry_is_cached_until_settings_change(monkeypatch):
    calls = []
    original = app_identity._build_registry
    monkeypatch.setattr(app_identity, "_registry_cache", None)
    monkeypatch.setattr(app_identity, "_build_registry", lambda values: calls.append(1) or original(values))
    monkeypatch.setenv("MCP_APPLICATIONS", "service-a:token:INC-ServiceA-")
    load_application_registry()
    load_application_registry()
    assert len(calls) == 1
    monkeypatch.setenv("MCP_APPLICATIONS", "service-a:rotated:INC-ServiceA-")
    load_application_registry()
    assert len(calls) == 2


def test_rate_limiter_refills_over_time():
    limiter = RateLimiter()
    assert all(limiter.allow("service-a", 2, now=0.0) for _ in range(2))
    assert not limiter.allow("service-a", 2, now=0.0)
    assert limiter.allow("service-a", 2, now=31.0)
    assert limiter.allow("service-b", 0, now=0.0)


@pytest.mark.anyio
async def test_middleware_rate_limits_and_leaves_metrics_open(monkeypatch):
    from incident_agents.mcp.auth_middleware import ApplicationAuthMiddleware

    monkeypatch.setattr(app_identity, "_registry_cache", None)
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_APPLICATIONS", "service-a:token-a:INC-ServiceA-")
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "1")

    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = ApplicationAuthMiddleware(downstream)

    async def call(path: str, token: str | None) -> int:
        statuses: list[int] = []
        headers = [(b"authorization", f"Bearer {token}".encode())] if token else []

        async def send(message):
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        await middleware({"type": "http", "path": path, "headers": headers}, None, send)
        return statuses[0]

    assert await call("/metrics", None) == 200
    assert await call("/mcp", None) == 401
    assert await call("/mcp", "token-a") == 200
    assert await call("/mcp", "token-a") == 429


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


# ------------------------------------------------------------------
# Webhooks
# ------------------------------------------------------------------


def test_webhook_is_signed_and_contains_no_report_body(monkeypatch):
    from incident_agents import notifications

    monkeypatch.setattr(app_identity, "_registry_cache", None)
    monkeypatch.setenv(
        "MCP_APPLICATIONS_JSON",
        json.dumps([{
            "id": "service-a", "token": "t", "incident_id_prefix": "INC-ServiceA-",
            "webhook_url": "https://service-a.example/hooks", "webhook_secret": "s3cret",
        }]),
    )
    sent: dict[str, Any] = {}

    class Response:
        status_code = 200

    def fake_post(url, data, headers, timeout, allow_redirects):
        sent.update(url=url, data=data, headers=headers)
        return Response()

    monkeypatch.setattr(notifications.requests, "post", fake_post)
    assert notifications.notify_report(_report("INC-ServiceA-1", "service-a", status="PENDING_APPROVAL"))
    body = json.loads(sent["data"])
    assert body["phase"] == "awaiting_human_approval"
    assert "root_cause" not in body
    timestamp = sent["headers"]["X-Incident-Timestamp"]
    assert sent["headers"]["X-Incident-Signature"] == notifications.sign("s3cret", timestamp, sent["data"])
    assert not notifications.notify_report(_report("INC-ServiceB-1", "service-b"))


# ------------------------------------------------------------------
# Execution adapters
# ------------------------------------------------------------------


def test_health_check_action_requires_enabled_adapter_and_allowed_host(monkeypatch):
    from incident_agents.execution import health_check_action

    event = IncidentEvent(
        incident_id="INC-ServiceA-1",
        incident_timestamp="2026-01-15T10:00:00Z",
        metadata={"health_check_url": "https://service-a.internal/health"},
    )
    assert health_check_action(event, AgentConfig()) is None
    enabled = replace(
        AgentConfig(),
        execution_adapters="http_health_check",
        health_check_allowed_hosts="service-a.internal",
    )
    action = health_check_action(event, enabled)
    assert action is not None and action["executable"] is True
    blocked = replace(enabled, health_check_allowed_hosts="other.internal")
    assert health_check_action(event, blocked) is None


@pytest.mark.anyio
async def test_approved_executable_actions_run_and_manual_actions_do_not(monkeypatch):
    from incident_agents import execution
    from incident_agents.approval import action_set_hash
    from incident_agents.temporal.activities import execute_approved_recovery, verify_approved_recovery

    monkeypatch.setenv("INCIDENT_EXECUTION_ADAPTERS", "http_health_check")
    monkeypatch.setenv("INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS", "service-a.internal")
    requested: list[str] = []

    class Response:
        status_code = 200

    def fake_get(url, timeout, allow_redirects):
        requested.append(url)
        return Response()

    monkeypatch.setattr(execution.requests, "get", fake_get)
    actions = [
        {"action_id": "manual", "title": "Fix code", "description": "Fix code", "risk": "HIGH",
         "action_type": "MANUAL", "executable": False, "parameters": {}},
        {"action_id": "check", "title": "Check", "description": "Check", "risk": "LOW",
         "action_type": "HTTP_HEALTH_CHECK", "executable": True,
         "parameters": {"url": "https://service-a.internal/health"}},
    ]
    approval = {
        "approval_id": "approval-1", "incident_id": "INC-ServiceA-1", "workflow_id": "wf-1",
        "action_set_version": 1, "action_set_hash": action_set_hash(actions), "status": "APPROVED",
        "requested_at": "2026-01-15T10:00:00Z",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    }
    result = await execute_approved_recovery(
        {
            "approval": approval, "approval_id": "approval-1", "action_set_version": 1,
            "recommended_actions": actions, "approved_action_ids": ["manual", "check"],
        }
    )
    assert result["status"] == "EXECUTION_SUCCEEDED"
    assert [item["action_id"] for item in result["executed_actions"]] == ["check"]
    assert "1 manual action" in result["message"]

    verification = await verify_approved_recovery(
        {"incident_id": "INC-ServiceA-1", "approval_id": "approval-1",
         "execution_status": result["execution_status"], "executed_actions": result["executed_actions"]}
    )
    assert verification["status"] == "SUCCESS"
    assert requested == ["https://service-a.internal/health"] * 2


# ------------------------------------------------------------------
# OpenTelemetry traces
# ------------------------------------------------------------------


OTLP = {
    "resourceSpans": [
        {
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
            "scopeSpans": [
                {
                    "spans": [
                        {
                            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                            "spanId": "00f067aa0ba902b7",
                            "name": "POST /api/checkout",
                            "startTimeUnixNano": "1768471200000000000",
                            "endTimeUnixNano": "1768471200250000000",
                            "status": {"code": 2, "message": "boom"},
                            "attributes": [{"key": "http.route", "value": {"stringValue": "/api/checkout"}}],
                            "events": [
                                {
                                    "name": "exception",
                                    "attributes": [
                                        {"key": "exception.type", "value": {"stringValue": "ValueError"}},
                                        {"key": "exception.message", "value": {"stringValue": "bad total"}},
                                    ],
                                }
                            ],
                        },
                        {
                            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                            "spanId": "00f067aa0ba902b8",
                            "name": "SELECT orders",
                            "startTimeUnixNano": "1768471200010000000",
                            "endTimeUnixNano": "1768471200020000000",
                        },
                    ]
                }
            ],
        }
    ]
}


def test_otlp_traces_become_evidence():
    from incident_agents.traces import otlp_to_evidence

    items = otlp_to_evidence(OTLP)
    assert [item.kind for item in items] == ["span_error", "span"]
    error = items[0]
    assert error.component == "checkout"
    assert error.timestamp == "2026-01-15T10:00:00Z"
    assert error.metadata["error"]["type"] == "ValueError"
    assert error.metadata["endpoint"] == "/api/checkout"
    assert error.value == 250.0


def test_trace_evidence_from_metadata_and_trace_backend(monkeypatch):
    from incident_agents import traces
    from incident_agents.evidence_collector import EvidenceCollector

    fetched: list[str] = []

    class Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"trace": OTLP}

    def fake_get(url, headers, timeout):
        fetched.append(url)
        return Response()

    monkeypatch.setattr(traces.requests, "get", fake_get)
    config = replace(AgentConfig(), trace_query_url="http://tempo:3200/api/traces")
    event = IncidentEvent(
        incident_id="INC-ServiceA-1",
        incident_timestamp="2026-01-15T10:00:00Z",
        metadata={"otlp_traces": OTLP, "request_context": {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"}},
    )
    items = EvidenceCollector(config).collect_trace_evidence(event, [])
    assert fetched == ["http://tempo:3200/api/traces/4bf92f3577b34da6a3ce929d0e0e4736"]
    assert len(items) == 2  # spans from both sources are de-duplicated by span ID


def test_published_mcp_schema_is_current():
    from incident_agents.mcp.schema_export import build_contract, render

    path = Path(__file__).resolve().parents[2] / "schemas" / "mcp-tools.json"
    assert path.read_text(encoding="utf-8") == render(build_contract()), (
        "Run: PYTHONPATH=agents python -m incident_agents.mcp.schema_export schemas/mcp-tools.json"
    )
