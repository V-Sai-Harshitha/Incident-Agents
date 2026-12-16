"""GitHub, webhooks, alerts, log ingestion, telemetry access, and database diagnosis."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import hmac
import json
from typing import Any

import pytest

from incident_agents import app_identity
from incident_agents.config import AgentConfig
from incident_agents.models import (
    ComponentFinding,
    EvidenceFinding,
    IncidentEvent,
    IncidentReport,
    RawEvidence,
)

APPS = [
    {
        "id": "service-a",
        "token": "token-a",
        "incident_id_prefix": "INC-ServiceA-",
        "github_repository": "acme/service-a",
        "github_token": "gh-token-a",
        "github_webhook_secret": "gh-secret-a",
        "telemetry_key": "pk_service_a",
        "telemetry_origins": ["https://app.service-a.test"],
        "webhook_url": "https://service-a.test/hooks",
        "webhook_secret": "hook-secret",
        "webhook_statuses": ["PENDING_APPROVAL", "RESOLVED"],
        "webhook_min_severity": "HIGH",
    },
    {"id": "service-b", "token": "token-b", "incident_id_prefix": "INC-ServiceB-"},
]


@pytest.fixture
def registry(monkeypatch):
    monkeypatch.setattr(app_identity, "_registry_cache", None)
    monkeypatch.setenv("MCP_APPLICATIONS_JSON", json.dumps(APPS))
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    yield
    monkeypatch.setattr(app_identity, "_registry_cache", None)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _event(**metadata: Any) -> IncidentEvent:
    return IncidentEvent(
        incident_id="INC-ServiceA-1",
        incident_timestamp="2026-01-15T10:00:00Z",
        component="api",
        message="boom",
        metadata=metadata,
    )


# ------------------------------------------------------------------
# GitHub commit evidence
# ------------------------------------------------------------------


def test_github_target_prefers_application_repository(registry, monkeypatch):
    from incident_agents.github_evidence import resolve_target

    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/platform")
    monkeypatch.setenv("GITHUB_TOKEN", "global-token")
    assert resolve_target("service-a", AgentConfig()) is None  # GITHUB_ENABLED=false in tests
    monkeypatch.setenv("GITHUB_ENABLED", "true")
    assert resolve_target("service-a").repository == "acme/service-a"
    assert resolve_target("service-a").token == "gh-token-a"
    assert resolve_target("service-b").repository == "acme/platform"
    assert resolve_target(None).token == "global-token"


def test_commit_evidence_is_collected_skipped_or_reported(registry, monkeypatch):
    from incident_agents.github_evidence import collect_commit_evidence

    monkeypatch.setenv("GITHUB_ENABLED", "true")
    calls: list[dict] = []

    class FakeAdapter:
        def __init__(self, **kwargs):
            calls.append(kwargs)

        def collect(self, incident, window_minutes):
            return [RawEvidence(source="github", kind="code_change", message="commit abc")]

    event = _event(application_id="service-a")
    items = collect_commit_evidence(event, [], adapter_class=FakeAdapter)
    assert [item.kind for item in items] == ["code_change"]
    assert calls[0]["repository"] == "acme/service-a"
    assert collect_commit_evidence(event, items, adapter_class=FakeAdapter) == []

    class Broken(FakeAdapter):
        def collect(self, incident, window_minutes):
            raise RuntimeError("rate limited")

    failed = collect_commit_evidence(event, [], adapter_class=Broken)
    assert failed[0].kind == "collector_error" and "rate limited" in failed[0].message


# ------------------------------------------------------------------
# GitHub webhooks
# ------------------------------------------------------------------


def _signed(secret: str, payload: dict) -> tuple[bytes, str]:
    body = json.dumps(payload).encode()
    return body, "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


FAILED_RUN = {
    "action": "completed",
    "repository": {"full_name": "acme/service-a"},
    "workflow_run": {
        "id": 987,
        "run_attempt": 2,
        "name": "CI",
        "conclusion": "failure",
        "head_branch": "main",
        "head_sha": "abcdef1234567890",
        "html_url": "https://github.com/acme/service-a/actions/runs/987",
        "updated_at": "2026-01-15T10:00:00Z",
        "event": "push",
        "actor": {"login": "jane"},
    },
}


def test_failed_workflow_run_becomes_owned_incident(registry):
    from incident_agents.github_evidence import parse_webhook

    body, signature = _signed("gh-secret-a", FAILED_RUN)
    incident = parse_webhook("workflow_run", body, json.loads(body), signature)
    event = incident["event"]
    assert event["incident_id"] == "INC-ServiceA-2026-01-15-gh-run-987-2"
    assert event["metadata"]["application_id"] == "service-a"
    assert event["metadata"]["category"] == "GitHub"
    assert "GitHub Actions workflow 'CI' failed" in event["message"]


def test_webhook_rejects_forged_unsigned_and_unregistered(registry, monkeypatch):
    from incident_agents.github_evidence import GitHubWebhookError, parse_webhook

    body, _ = _signed("gh-secret-a", FAILED_RUN)
    with pytest.raises(GitHubWebhookError) as forged:
        parse_webhook("workflow_run", body, json.loads(body), "sha256=deadbeef")
    assert forged.value.status == 401

    other = {**FAILED_RUN, "repository": {"full_name": "acme/unknown"}}
    body, signature = _signed("global", other)
    with pytest.raises(GitHubWebhookError) as unsigned:
        parse_webhook("workflow_run", body, other, signature)
    assert unsigned.value.status == 503  # no secret configured for this repository

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "global")
    with pytest.raises(GitHubWebhookError) as unknown:
        parse_webhook("workflow_run", body, other, signature)
    assert unknown.value.status == 404


def test_successful_runs_pings_and_deployments(registry):
    from incident_agents.github_evidence import parse_webhook

    ok = json.loads(json.dumps(FAILED_RUN))
    ok["workflow_run"]["conclusion"] = "success"
    body, signature = _signed("gh-secret-a", ok)
    assert parse_webhook("workflow_run", body, ok, signature) is None
    assert parse_webhook("ping", body, ok, signature) is None

    deployment = {
        "repository": {"full_name": "acme/service-a"},
        "deployment": {"id": 5, "sha": "abc123", "environment": "production"},
        "deployment_status": {
            "id": 9, "state": "failure", "environment": "production",
            "description": "Health check failed", "updated_at": "2026-01-15T10:00:00Z",
        },
    }
    body, signature = _signed("gh-secret-a", deployment)
    incident = parse_webhook("deployment_status", body, deployment, signature)
    assert incident["event"]["event_type"] == "github_deployment_failure"
    assert incident["event"]["incident_id"] == "INC-ServiceA-2026-01-15-gh-deploy-5-9"


def test_workflow_evidence_includes_failed_steps_and_redacted_log_tail(registry, monkeypatch):
    from incident_agents.github_evidence import parse_webhook, workflow_run_evidence

    monkeypatch.setenv("GITHUB_ENABLED", "true")
    body, signature = _signed("gh-secret-a", FAILED_RUN)
    incident = parse_webhook("workflow_run", body, json.loads(body), signature)

    class Response:
        def __init__(self, payload=None, text=""):
            self.payload, self.text = payload, text

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    class Session:
        def __init__(self):
            self.urls: list[str] = []

        def get(self, url, **kwargs):
            self.urls.append(url)
            if url.endswith("/jobs"):
                return Response({"jobs": [
                    {"id": 1, "name": "test", "conclusion": "failure",
                     "steps": [{"name": "Run pytest", "conclusion": "failure"}]},
                    {"id": 2, "name": "lint", "conclusion": "success", "steps": []},
                ]})
            return Response(text="setup\n\x1b[31mAssertionError: expected 200\x1b[0m\nAPI_KEY=supersecret\nError: Process completed with exit code 1.")

    session = Session()
    items = workflow_run_evidence(incident, session=session)
    assert [item.kind for item in items] == ["workflow_run", "ci_log"]
    log = items[1]
    assert "Run pytest" in log.message
    assert "supersecret" not in log.message and "\x1b" not in log.message
    assert log.metadata["error"]["message"].startswith("Error: Process completed")
    assert session.urls[0].endswith("/repos/acme/service-a/actions/runs/987/jobs")


# ------------------------------------------------------------------
# HTTP routes: /github/webhook and /v1/logs
# ------------------------------------------------------------------


@pytest.fixture
def routes_client(registry, monkeypatch):
    from starlette.applications import Starlette
    from starlette.testclient import TestClient

    from incident_agents.mcp import http_routes
    from incident_agents.mcp.auth_middleware import ApplicationAuthMiddleware

    pushed: list[dict] = []
    started: list[dict] = []
    monkeypatch.setattr(http_routes, "push_to_loki", lambda payload, url=None: pushed.append(payload))

    async def fake_start(incident):
        started.append(incident)

    monkeypatch.setattr(http_routes, "_start_github_incident", fake_start)
    app = Starlette(routes=http_routes.extra_routes())
    app.add_middleware(ApplicationAuthMiddleware)
    return TestClient(app), pushed, started


def test_log_ingestion_is_authenticated_and_scoped(routes_client):
    client, pushed, _ = routes_client
    body = {"logs": [{"message": "db timeout", "level": "error", "trace_id": "t1",
                      "labels": {"service": "api", "application": "service-b", "user": "42"}}]}
    assert client.post("/v1/logs", json=body).status_code == 401
    response = client.post("/v1/logs", json=body, headers={"Authorization": "Bearer token-a"})
    assert response.status_code == 202 and response.json() == {"accepted": 1}
    stream = pushed[0]["streams"][0]
    assert stream["stream"] == {"application": "service-a", "source": "app", "level": "error", "service": "api"}
    line = json.loads(stream["values"][0][1])
    assert line["trace_id"] == "t1" and line["labels"] == {"application": "service-b", "user": "42"}
    assert client.post("/v1/logs", json={"logs": []}, headers={"Authorization": "Bearer token-a"}).status_code == 400


def test_github_webhook_route_accepts_signed_failures_without_bearer(routes_client):
    client, _, started = routes_client
    body, signature = _signed("gh-secret-a", FAILED_RUN)
    response = client.post(
        "/github/webhook",
        content=body,
        headers={"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": signature,
                 "Content-Type": "application/json"},
    )
    assert response.status_code == 202
    assert response.json()["incident_id"] == "INC-ServiceA-2026-01-15-gh-run-987-2"
    assert started and started[0]["run_id"] == 987
    forged = client.post("/github/webhook", content=body,
                         headers={"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": "sha256=0"})
    assert forged.status_code == 401


def test_application_logql_is_scoped_and_correlated():
    from incident_agents.evidence_collector import application_logql

    event = _event(application_id="service-a", request_context={"trace_id": "abc"})
    assert application_logql(event) == '{application="service-a", source="app"} |= "abc"'


def test_application_logs_are_added_only_for_known_owner():
    from incident_agents.evidence_collector import EvidenceCollector

    collector = EvidenceCollector(AgentConfig())
    queries: list[str] = []

    class FakeLoki:
        def query(self, logql, start, end, limit):
            queries.append(logql)
            return [RawEvidence(source="loki", kind="log", message="ERROR db timeout")]

    collector.loki = FakeLoki()
    assert len(collector.collect_application_logs(_event(application_id="service-a"), [])) == 1
    assert collector.collect_application_logs(_event(application_id="platform-operator"), []) == []
    assert collector.collect_application_logs(_event(), []) == []
    assert queries == ['{application="service-a", source="app"}']


# ------------------------------------------------------------------
# Webhook delivery
# ------------------------------------------------------------------


def _report(**overrides) -> IncidentReport:
    values = dict(
        incident_id="INC-ServiceA-1", generated_at="2026-01-15T10:00:00Z", status="PENDING_APPROVAL",
        incident_type="Database Schema or Constraint Error", category="Database", application_id="service-a",
        component="database", severity="HIGH", confidence="HIGH", incident_timestamp="2026-01-15T10:00:00Z",
        error_type="ProgrammingError",
    )
    values.update(overrides)
    return IncidentReport(**values)


def test_webhook_filters_retries_and_rich_body(registry, monkeypatch):
    from incident_agents import notifications

    statuses = [503, 200]
    sent: list[dict] = []

    class Response:
        def __init__(self, status):
            self.status_code = status

    def fake_post(url, data, headers, timeout, allow_redirects):
        sent.append({"body": json.loads(data), "attempt": headers["X-Incident-Delivery-Attempt"]})
        return Response(statuses.pop(0))

    monkeypatch.setattr(notifications.requests, "post", fake_post)
    assert notifications.notify_report(_report(), backoff_seconds=0, reason="duplicate_occurrence")
    assert [item["attempt"] for item in sent] == ["1", "2"]
    body = sent[-1]["body"]
    assert body["reason"] == "duplicate_occurrence"
    assert (body["category"], body["error_type"], body["component"]) == ("Database", "ProgrammingError", "database")

    sent.clear()
    assert not notifications.notify_report(_report(status="SUCCESS"))  # status filter
    assert not notifications.notify_report(_report(severity="MEDIUM"))  # severity filter
    assert sent == []

    statuses[:] = [400]
    assert not notifications.notify_report(_report(), backoff_seconds=0)
    assert len(sent) == 1  # client errors are not retried


def test_duplicate_occurrence_sends_a_webhook(registry, monkeypatch, tmp_path):
    import incident_agents.mcp.server as server
    from incident_agents.report_store import save_report

    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    notified: list[tuple[str, str]] = []
    monkeypatch.setattr(server, "notify_report_in_background", lambda report, reason: notified.append((report.incident_id, reason)))
    event = _event(application_id="service-a", error={"type": "KeyError", "file": "a.py", "function": "f"})
    from datetime import datetime, timezone

    save_report(
        _report(
            incident_id="INC-ServiceA-1",
            fingerprint=server._event_fingerprint(event),
            generated_at=datetime.now(timezone.utc).isoformat(),
        ),
        AgentConfig(),
    )
    server._merge_duplicate(event.model_copy(update={"incident_id": "INC-ServiceA-2"}))
    assert notified == [("INC-ServiceA-1", "duplicate_occurrence")]


# ------------------------------------------------------------------
# Prometheus alerts
# ------------------------------------------------------------------


ALERT = {
    "labels": {"alertname": "MySQLDown", "severity": "critical", "category": "Database", "service": "mysql"},
    "annotations": {"summary": "MySQL is not responding", "description": "mysql_up is 0"},
    "state": "firing",
    "activeAt": "2026-01-15T10:00:00Z",
    "value": "0e+00",
}


def test_alert_becomes_operator_or_application_incident(registry):
    from incident_agents.alert_watcher import alert_to_incident

    incident = alert_to_incident(ALERT)
    event = incident["event"]
    assert event["incident_id"].startswith("INC-Alert-2026-01-15-MySQLDown-")
    assert event["severity"] == "CRITICAL"
    assert event["metadata"]["application_id"] == "platform-operator"
    assert event["metadata"]["category"] == "Database"
    assert alert_to_incident(ALERT)["event"]["incident_id"] == event["incident_id"]

    owned = alert_to_incident({**ALERT, "labels": {**ALERT["labels"], "application": "service-a"}})
    assert owned["event"]["incident_id"].startswith("INC-ServiceA-")
    assert owned["event"]["metadata"]["application_id"] == "service-a"


@pytest.mark.anyio
async def test_alert_watcher_starts_each_firing_alert_once(registry, monkeypatch, tmp_path):
    from incident_agents import alert_watcher

    monkeypatch.setattr(alert_watcher, "fetch_firing_alerts", lambda url: [ALERT])
    submitted: list[str] = []

    async def submit(incident):
        submitted.append(incident["event"]["incident_id"])

    config = replace(AgentConfig(), report_dir=str(tmp_path))
    seen: set[str] = set()
    assert len(await alert_watcher.poll_once(config, submit, seen)) == 1
    assert await alert_watcher.poll_once(config, submit, seen) == []
    assert len(submitted) == 1


def test_component_agent_recognizes_new_sources():
    from incident_agents.component import detect_component

    def kind(message: str) -> str:
        return detect_component(
            _event(), [RawEvidence(source="x", message=message, timestamp="2026-01-15T10:00:00Z")]
        ).incident_type

    assert kind("Prometheus alert MySQLDown is firing: MySQL is down") == "Prometheus Alert Firing"
    assert kind("GitHub Actions workflow 'CI' failed (conclusion: failure)") == "GitHub Workflow Failure"
    assert kind("ProgrammingError: (1146, \"Table 'shop.orders' doesn't exist\")") == "Database Schema or Constraint Error"


# ------------------------------------------------------------------
# Database diagnosis in root-cause analysis
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ('(pymysql.err.ProgrammingError) (1146, "Table \'order_db.missing\' doesn\'t exist")', "TABLE_NOT_FOUND"),
        ("(1054, \"Unknown column 'tier' in 'field list'\")", "COLUMN_NOT_FOUND"),
        ('relation "orders" does not exist', "TABLE_NOT_FOUND"),
        ("(1045, \"Access denied for user 'app'@'10.0.0.5' (using password: YES)\")", "ACCESS_DENIED"),
        ("(1062, \"Duplicate entry 'a@b.c' for key 'users.email'\")", "UNIQUE_VIOLATION"),
        ("(1213, 'Deadlock found when trying to get lock; try restarting transaction')", "DEADLOCK"),
        ("(2003, \"Can't connect to MySQL server on 'mysql' ([Errno 111] Connection refused)\")", "CONNECTION_REFUSED"),
        ("KeyError: 'required_customer_tier'", None),
        ("upstream Connection refused by payment-api", None),
    ],
)
def test_database_errors_are_diagnosed_only_from_explicit_text(message, code):
    from incident_agents.database_errors import diagnose

    result = diagnose(message)
    assert (result.code if result else None) == code


@pytest.mark.anyio
async def test_rac_states_root_cause_for_missing_table():
    from incident_agents.rac import RACAgent

    message = '(pymysql.err.ProgrammingError) (1146, "Table \'order_db.incident_demo_missing_table\' doesn\'t exist")'
    event = IncidentEvent(
        incident_id="INC-ServiceA-1",
        incident_timestamp="2026-01-15T10:00:00Z",
        component="database",
        event_type="ProgrammingError",
        message=message,
        metadata={"query": "SELECT * FROM incident_demo_missing_table",
                  "error": {"type": "ProgrammingError", "message": message, "endpoint": "POST /api/test/database-error",
                            "file": "/usr/local/lib/python3.12/site-packages/pymysql/err.py", "line": 150,
                            "function": "raise_mysql_exception"}},
    )
    primary = RawEvidence(source="database", timestamp="2026-01-15T10:00:00Z", message=message, kind="exception",
                          metadata={"error": {"type": "ProgrammingError", "message": message}})
    finding = await RACAgent(AgentConfig(llm_enabled=False)).run(
        event,
        ComponentFinding(component="database", incident_type="Database Schema or Constraint Error",
                         severity="HIGH", confidence="HIGH"),
        EvidenceFinding(primary=[primary], validation="VALIDATED"),
    )
    assert not finding.root_cause.startswith("Root cause could not be conclusively determined")
    assert "`order_db.incident_demo_missing_table`, which does not exist" in finding.root_cause
    assert "SELECT * FROM incident_demo_missing_table" in finding.root_cause
    assert any("schema migration" in action for action in finding.recovery_actions)
    assert not any("site-packages" in action for action in finding.recovery_actions)
    assert finding.confidence == "HIGH"
    assert finding.executed_actions == []


# ------------------------------------------------------------------
# Public browser telemetry
# ------------------------------------------------------------------


@pytest.fixture
def telemetry_api(registry, monkeypatch):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from incident_platform_api.api.incidents import get_mcp_client
    from incident_platform_api.core.database import Base, create_tables, get_db
    from incident_platform_api.main import app
    from incident_platform_api.models.incident import IncidentAnalysis
    from incident_platform_api.services import telemetry_access

    monkeypatch.setattr(telemetry_access, "_limiter", app_identity.RateLimiter())
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    create_tables(engine)
    session = sessionmaker(bind=engine)

    def override_db():
        db = session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_mcp_client] = lambda: None
    try:
        yield TestClient(app), session, IncidentAnalysis
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)


def _telemetry(event_id: str) -> dict:
    return {"event_id": event_id, "event_type": "custom_event", "application": "web", "message": "page viewed"}


def test_telemetry_key_sets_owner_and_limits_apply(telemetry_api, monkeypatch):
    client, session, IncidentAnalysis = telemetry_api
    url = "/api/telemetry/frontend?analyze=false"
    ok = client.post(url, json=_telemetry("e1"), headers={"X-Incident-Telemetry-Key": "pk_service_a",
                                                         "Origin": "https://app.service-a.test"})
    assert ok.status_code == 202, ok.text
    with session() as db:
        record = db.query(IncidentAnalysis).one()
        assert record.application_id == "service-a"

    assert client.post(url, json=_telemetry("e2"), headers={"X-Incident-Telemetry-Key": "nope"}).status_code == 401
    assert client.post(url, json=_telemetry("e3"), headers={"X-Incident-Telemetry-Key": "pk_service_a",
                                                            "Origin": "https://evil.test"}).status_code == 403
    monkeypatch.setenv("TELEMETRY_REQUIRE_KEY", "true")
    assert client.post(url, json=_telemetry("e4")).status_code == 401
    monkeypatch.setenv("TELEMETRY_REQUIRE_KEY", "false")
    monkeypatch.setenv("TELEMETRY_RATE_LIMIT_PER_MINUTE", "1")
    from incident_platform_api.services import telemetry_access

    monkeypatch.setattr(telemetry_access, "_limiter", app_identity.RateLimiter())
    assert client.post(url, json=_telemetry("e5")).status_code == 202
    assert client.post(url, json=_telemetry("e6")).status_code == 429
