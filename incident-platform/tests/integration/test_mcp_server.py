from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
from typing import Any

import pytest
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

import incident_agents.mcp.server as server
from incident_agents.config import AgentConfig
from incident_agents.models import (
    ComponentFinding,
    EvidenceBundle,
    EvidenceFinding,
    IncidentEvent,
    IncidentReport,
    RACFinding,
    RawEvidence,
)
from incident_agents.pipeline import ReportAgent
from incident_agents.rac import RACAgent as PackagedRACAgent


EXPECTED_TOOLS = {
    "identify_component",
    "analyze_incident",
    "submit_incident_analysis",
    "collect_incident_evidence",
    "collect_github_evidence",
    "analyze_root_cause",
    "generate_incident_report",
    "get_incident_report",
    "list_incident_reports",
    "get_incident_status",
}
ERROR_MESSAGE = "'str' object has no attribute 'non_existing_method'"
ERROR_TIMESTAMP = "2026-08-17T10:00:05Z"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def incident_event() -> IncidentEvent:
    return IncidentEvent(
        incident_id="INC-MCP-001",
        incident_timestamp="2026-08-17T10:00:00Z",
        source="test",
        event_type="application_error",
        component="order-service",
        severity="HIGH",
        message=ERROR_MESSAGE,
    )


@pytest.fixture
def evidence_bundle() -> EvidenceBundle:
    return EvidenceBundle(
        items=[
            RawEvidence(
                source="loki",
                timestamp=ERROR_TIMESTAMP,
                message=(
                    "Traceback (most recent call last):\n"
                    '  File "orderservice.py", line 53, in create_order\n'
                    "    value.non_existing_method()\n"
                    f"AttributeError: {ERROR_MESSAGE}"
                ),
                component="order-service",
                kind="traceback",
                labels={"service": "order-service"},
                metadata={
                    "error": {
                        "type": "AttributeError",
                        "message": ERROR_MESSAGE,
                        "file": "orderservice.py",
                        "line": 53,
                        "function": "create_order",
                        "code": "value.non_existing_method()",
                        "layer": "application",
                        "endpoint": None,
                    }
                },
            )
        ],
        source_health={"loki": "SUCCESS"},
        window_start="2026-08-17T09:50:00Z",
        window_end="2026-08-17T10:00:30Z",
    )


def _tool_data(result: Any) -> dict[str, Any]:
    assert not result.is_error
    data = result.structured_content
    assert data is not None
    if set(data) == {"result"} and isinstance(data["result"], dict):
        return data["result"]
    return data


def _stamped(event: IncidentEvent) -> IncidentEvent:
    """Events as seen by agents after the server stamps the caller identity."""
    return event.model_copy(
        update={
            "metadata": {
                **event.metadata,
                "application_id": "local-dev",
                "application_name": "Local Development",
            }
        }
    )


def _stdio_server_parameters(
    env: dict[str, str] | None = None,
) -> StdioServerParameters:
    executable = Path(sys.executable).parent / "incident-agents-mcp"
    if executable.exists():
        return StdioServerParameters(command=str(executable), env=env)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "incident_agents.mcp.server"],
        env=env,
    )


def _component() -> ComponentFinding:
    return ComponentFinding(
        component="order-service",
        incident_type="Application Runtime Exception",
        category="application",
        severity="HIGH",
        confidence="HIGH",
        evidence_ids=[0],
        explanation="Existing component finding",
    )


def _finding(bundle: EvidenceBundle) -> EvidenceFinding:
    return EvidenceFinding(
        primary=bundle.items,
        validation="VALIDATED",
        explanation="Existing evidence finding",
    )


def _rac() -> RACFinding:
    return RACFinding(
        incident_type="Application Runtime Exception",
        component="order-service",
        severity="HIGH",
        confidence="HIGH",
        root_cause=f"AttributeError: {ERROR_MESSAGE}",
        summary="Order creation failed.",
        technical_explanation="The supplied traceback identifies the failure.",
        business_impact="Order creation requests failed.",
    )


def _report(event: IncidentEvent, bundle: EvidenceBundle) -> IncidentReport:
    return IncidentReport(
        incident_id=event.incident_id,
        generated_at="2026-08-17T10:01:00Z",
        status="SUCCESS",
        incident_type="Application Runtime Exception",
        component="order-service",
        severity="HIGH",
        confidence="HIGH",
        incident_timestamp=event.incident_timestamp,
        error_type="AttributeError",
        error_message=ERROR_MESSAGE,
        error_file="orderservice.py",
        error_line=53,
        error_function="create_order",
        error_location="orderservice.py:53",
        raw_error=bundle.items[0].message,
        evidence=bundle.items,
        root_cause=f"AttributeError: {ERROR_MESSAGE}",
    )


@pytest.mark.anyio
async def test_server_starts_and_tools_are_discoverable() -> None:
    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.list_tools()

    assert {tool.name for tool in result.tools} == EXPECTED_TOOLS

    tools = {tool.name: tool for tool in result.tools}
    expected_inputs = {
        "identify_component": {"event", "evidence"},
        "analyze_incident": {
            "event",
            "evidence",
            "logql",
            "promql_queries",
            "action_set_version",
        },
        "submit_incident_analysis": {
            "event",
            "evidence",
            "logql",
            "promql_queries",
            "action_set_version",
        },
        "collect_incident_evidence": {
            "event",
            "evidence",
            "logql",
            "promql_queries",
        },
        "collect_github_evidence": {"event", "window_minutes", "max_commits"},
        "analyze_root_cause": {"event", "component", "evidence"},
        "generate_incident_report": {"event", "component", "evidence", "rac"},
    }
    expected_outputs = {
        "identify_component": set(ComponentFinding.model_fields),
        "analyze_incident": set(IncidentReport.model_fields),
        "submit_incident_analysis": {"incident_id", "workflow_id", "status"},
        "collect_incident_evidence": {"bundle", "component", "evidence"},
        "collect_github_evidence": set(EvidenceBundle.model_fields),
        "analyze_root_cause": set(RACFinding.model_fields),
        "generate_incident_report": set(IncidentReport.model_fields),
    }

    for name, expected in expected_inputs.items():
        assert set(tools[name].input_schema["properties"]) == expected
    for name, expected in expected_outputs.items():
        assert set(tools[name].output_schema["properties"]) == expected


def test_server_supports_configured_streamable_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import uvicorn

    calls: list[dict[str, Any]] = []
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_SERVER_HOST", "0.0.0.0")
    monkeypatch.setenv("MCP_SERVER_PORT", "9001")
    monkeypatch.setenv("MCP_SERVER_PATH", "/incident-mcp")
    monkeypatch.setattr(
        uvicorn,
        "run",
        lambda app, **kwargs: calls.append({"app": app, **kwargs}),
    )

    server.main()

    assert len(calls) == 1
    assert calls[0]["host"] == "0.0.0.0"
    assert calls[0]["port"] == 9001
    paths = {getattr(route, "path", None) for route in calls[0]["app"].routes}
    assert "/incident-mcp" in paths


@pytest.mark.anyio
async def test_server_starts_over_stdio() -> None:
    async with Client(stdio_client(_stdio_server_parameters())) as client:
        result = await client.list_tools()

    assert {tool.name for tool in result.tools} == EXPECTED_TOOLS


@pytest.mark.anyio
@pytest.mark.parametrize(
    "service_name",
    ["payment-service", "amazon-product-service", "inventory-api"],
)
async def test_identify_component_accepts_dynamic_services(service_name: str) -> None:
    event = IncidentEvent(
        incident_id=f"INC-{service_name}",
        incident_timestamp="2026-08-17T10:00:00Z",
        source="test",
        event_type="http_error",
        message="A dynamic service returned an error.",
    )
    evidence = EvidenceBundle(
        items=[
            RawEvidence(
                source="loki",
                timestamp="2026-08-17T10:00:01Z",
                message=f"HTTP 500 returned by {service_name}",
                component=service_name,
                kind="log",
            )
        ]
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "identify_component",
            {
                "event": event.model_dump(),
                "evidence": evidence.model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["component"] == service_name
    assert data["incident_type"] == "HTTP 5xx Failure"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("message", "expected_type"),
    [
        ("react component crash in checkout-panel", "Frontend Component Crash"),
        ("javascript_error: unhandled exception", "Frontend JavaScript Exception"),
        ("API request failed: POST /checkout returned 500", "Frontend API Request Failure"),
        ("resource_error: bundle.js failed to load", "Frontend Resource Failure"),
        ("route failure while loading checkout", "Frontend UI Failure"),
        ("performance_navigation exceeded 3000 ms", "Frontend Performance Degradation"),
    ],
)
async def test_identify_component_supports_frontend_telemetry(
    message: str,
    expected_type: str,
) -> None:
    event = IncidentEvent(
        incident_id=f"FE-{expected_type}",
        incident_timestamp="2026-08-28T10:00:00Z",
        source="frontend-telemetry",
        event_type="frontend_event",
        component="dynamic-ui-component",
        severity="HIGH",
        message=message,
    )
    evidence = EvidenceBundle(
        items=[
            RawEvidence(
                source="frontend",
                timestamp="2026-08-28T10:00:01Z",
                message=message,
                component="dynamic-ui-component",
                kind="error",
            )
        ]
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "identify_component",
            {"event": event.model_dump(), "evidence": evidence.model_dump()},
        )

    data = _tool_data(result)
    assert data["component"] == "dynamic-ui-component"
    assert data["incident_type"] == expected_type
    assert data["category"] == "frontend"


def test_github_deployment_failure_is_detected_as_github_incident() -> None:
    event = IncidentEvent(
        incident_id="INC-GitHub-20260908-001",
        incident_timestamp="2026-09-08T06:10:00Z",
        source="github",
        event_type="deployment_change_failure",
        component="github-integration",
        severity="HIGH",
        message="GitHub deployment change failed after commit abc123",
    )
    evidence = RawEvidence(
        source="github",
        timestamp=event.incident_timestamp,
        message="Deployment change failed after commit abc123",
        component="github-integration",
        kind="deployment_failure",
    )

    finding = server.identify_component(event, EvidenceBundle(items=[evidence]))

    assert finding.incident_type == "GitHub Change Failure"
    assert finding.category == "github"
    assert finding.component == "github-integration"


@pytest.mark.anyio
async def test_backend_evidence_wins_over_frontend_symptom() -> None:
    event = IncidentEvent(
        incident_id="INC-CORRELATION-001",
        incident_timestamp="2026-08-31T10:00:00Z",
        source="frontend",
        event_type="api_failure",
        component="orders-api",
        severity="HIGH",
        message="POST /orders returned HTTP 500",
    )
    frontend = RawEvidence(
        source="frontend",
        timestamp="2026-08-31T10:00:00Z",
        message="api_failure: POST /orders returned HTTP 500",
        component="orders-api",
        kind="error",
        metadata={
            "error": {
                "type": "HTTPError",
                "message": "POST /orders returned HTTP 500",
                "layer": "frontend",
            }
        },
    )
    backend = RawEvidence(
        source="application",
        timestamp="2026-08-31T10:00:02Z",
        message="AttributeError: customer has no attribute missing_method",
        component="orders-api",
        kind="traceback",
        metadata={
            "error": {
                "type": "AttributeError",
                "message": "customer has no attribute missing_method",
                "file": "order_service.py",
                "line": 46,
                "function": "create_order",
                "layer": "application",
            }
        },
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "identify_component",
            {
                "event": event.model_dump(),
                "evidence": EvidenceBundle(items=[frontend, backend]).model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["incident_type"] == "Application Runtime Exception"
    assert data["evidence_ids"] == [1]


@pytest.mark.anyio
async def test_analyze_incident_delegates_to_temporal_workflow(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    calls: list[dict[str, Any]] = []

    async def fake_workflow(payload: dict[str, Any]) -> dict[str, Any]:
        calls.append(payload)
        return _report(incident_event, evidence_bundle).model_dump()

    monkeypatch.setattr(server, "execute_incident_workflow", fake_workflow)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "analyze_incident",
            {
                "event": incident_event.model_dump(),
                "evidence": evidence_bundle.model_dump(),
            },
        )

    data = _tool_data(result)
    assert calls[0]["event"] == _stamped(incident_event).model_dump()
    assert calls[0]["evidence"] == evidence_bundle.model_dump()
    assert data["error_message"] == ERROR_MESSAGE
    assert data["error_file"] == "orderservice.py"
    assert data["error_line"] == 53


@pytest.mark.anyio
async def test_submit_incident_analysis_delegates_to_temporal(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    calls: list[dict[str, Any]] = []

    async def fake_submit(payload: dict[str, Any]) -> str:
        calls.append(payload)
        return f"incident-workflow-{incident_event.incident_id}"

    monkeypatch.setattr(server, "submit_incident", fake_submit)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "submit_incident_analysis",
            {
                "event": incident_event.model_dump(),
                "evidence": evidence_bundle.model_dump(),
            },
        )

    data = _tool_data(result)
    assert calls[0]["event"] == _stamped(incident_event).model_dump()
    assert calls[0]["evidence"] == evidence_bundle.model_dump()
    assert data == {
        "incident_id": incident_event.incident_id,
        "workflow_id": f"incident-workflow-{incident_event.incident_id}",
        "status": "SUBMITTED",
    }


@pytest.mark.anyio
async def test_collect_incident_evidence_calls_existing_agents(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    component = _component()
    finding = _finding(evidence_bundle)
    detected: list[tuple[IncidentEvent, list[RawEvidence]]] = []
    analyzed: list[tuple[IncidentEvent, EvidenceBundle, ComponentFinding]] = []

    def fake_detect(event: IncidentEvent, items: list[RawEvidence]) -> ComponentFinding:
        detected.append((event, items))
        return component

    class FakeEvidenceAgent:
        def run(
            self,
            event: IncidentEvent,
            bundle: EvidenceBundle,
            component: ComponentFinding,
        ) -> EvidenceFinding:
            analyzed.append((event, bundle, component))
            return finding

    monkeypatch.setattr(server, "detect_component", fake_detect)
    monkeypatch.setattr(server, "EvidenceAgent", FakeEvidenceAgent)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_incident_evidence",
            {
                "event": incident_event.model_dump(),
                "evidence": evidence_bundle.model_dump(),
            },
        )

    data = _tool_data(result)
    assert detected[0][1][0].message == evidence_bundle.items[0].message
    assert analyzed[0][0] == _stamped(incident_event)
    assert analyzed[0][1].items[0] == evidence_bundle.items[0]
    assert analyzed[0][2] == component
    assert data["evidence"]["primary"][0]["timestamp"] == ERROR_TIMESTAMP
    assert data["evidence"]["primary"][0]["metadata"]["error"]["line"] == 53


@pytest.mark.anyio
async def test_collect_incident_evidence_uses_existing_collector_when_omitted(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeEvidenceCollector:
        def __init__(self, config: AgentConfig) -> None:
            calls.append({"config": config})

        def collect(self, **kwargs: Any) -> list[RawEvidence]:
            calls.append(kwargs)
            return evidence_bundle.items

        def collect_supplemental_evidence(
            self,
            event: IncidentEvent,
            items: list[RawEvidence],
            tracker: object | None = None,
        ) -> list[RawEvidence]:
            calls.append({"repository_event": event, "repository_items": items})
            return []

    monkeypatch.setattr(server, "EvidenceCollector", FakeEvidenceCollector)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_incident_evidence",
            {"event": incident_event.model_dump()},
        )

    data = _tool_data(result)
    assert calls[1]["incident_timestamp"].isoformat() == (
        "2026-08-17T10:00:00+00:00"
    )
    assert data["component"]["component"] == "order-service"
    assert data["evidence"]["primary"][0]["message"] == (
        evidence_bundle.items[0].message
    )
    assert data["evidence"]["primary"][0]["metadata"]["error"]["line"] == 53


@pytest.mark.anyio
async def test_evidence_without_timestamp_has_no_invalid_correlation_distance(
    incident_event: IncidentEvent,
) -> None:
    bundle = EvidenceBundle(
        items=[
            RawEvidence(
                source="prometheus",
                timestamp=None,
                message="up=1",
                component="order-service",
                kind="metric",
            )
        ]
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_incident_evidence",
            {"event": incident_event.model_dump(), "evidence": bundle.model_dump()},
        )

    data = _tool_data(result)
    assert data["evidence"]["correlation_seconds"] == {}


def test_concrete_database_error_takes_priority_over_monitoring_evidence(
    incident_event: IncidentEvent,
) -> None:
    evidence = EvidenceFinding(
        supporting=[
            RawEvidence(
                source="prometheus",
                message="up=1",
                kind="metric",
            )
        ]
    )

    category = ReportAgent._determine_category(
        event=incident_event,
        evidence=evidence,
        error_info={
            "error_type": "DatabaseConnectionTimeout",
            "error_layer": "database",
        },
    )

    assert category == "Database"
    github_category = ReportAgent._determine_category(
        event=incident_event.model_copy(
            update={"metadata": {"category": "GitHub"}}
        ),
        evidence=EvidenceFinding(
            primary=[
                RawEvidence(
                    source="application",
                    message="GitHub deployment failed",
                    kind="error",
                )
            ]
        ),
        error_info={"error_type": "RuntimeError", "error_layer": "application"},
    )
    assert github_category == "GitHub"


@pytest.mark.anyio
async def test_unavailable_evidence_source_is_reported_as_missing(
    incident_event: IncidentEvent,
) -> None:
    collector_error = EvidenceBundle(
        items=[
            RawEvidence(
                source="loki",
                timestamp=incident_event.incident_timestamp,
                message="Connection refused",
                component="loki",
                kind="collector_error",
                metadata={"collector": "loki", "collector_error": "unavailable"},
            )
        ]
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_incident_evidence",
            {
                "event": incident_event.model_dump(),
                "evidence": collector_error.model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["component"]["incident_type"] == "No Current Incident Detected"
    assert data["evidence"]["validation"] == "INSUFFICIENT"
    assert "loki evidence source is unavailable." in data["evidence"]["missing"]
    assert data["evidence"]["unrelated"][0]["kind"] == "collector_error"


@pytest.mark.anyio
async def test_collect_github_evidence_uses_existing_adapter(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
) -> None:
    config = replace(
        AgentConfig(),
        github_enabled=True,
        github_repository="example/dynamic-service",
        github_token="test-token",
        github_lookback_minutes=45,
    )
    calls: list[dict[str, Any]] = []
    expected = RawEvidence(
        source="github",
        timestamp="2026-08-17T09:50:00Z",
        message="Dynamic commit evidence",
        kind="code_change",
        metadata={"repository": config.github_repository, "commit_sha": "abc123"},
    )

    class FakeGitHubEvidenceAdapter:
        def __init__(self, **kwargs: Any) -> None:
            calls.append(kwargs)

        def collect(self, **kwargs: Any) -> list[RawEvidence]:
            calls.append(kwargs)
            return [expected]

    monkeypatch.setattr(server, "AgentConfig", lambda: config)
    monkeypatch.setattr(server, "GitHubEvidenceAdapter", FakeGitHubEvidenceAdapter)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_github_evidence",
            {
                "event": incident_event.model_dump(),
                "window_minutes": 30,
                "max_commits": 5,
            },
        )

    data = _tool_data(result)
    assert calls[0]["repository"] == "example/dynamic-service"
    assert calls[1]["incident"] == _stamped(incident_event)
    assert calls[1]["window_minutes"] == 30
    assert calls[1]["max_commits"] == 5
    assert data["items"][0] == expected.model_dump()


@pytest.mark.anyio
async def test_collect_github_evidence_respects_disabled_configuration(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
) -> None:
    config = replace(
        AgentConfig(),
        github_enabled=False,
        github_repository="example/dynamic-service",
        github_token="test-token",
    )
    monkeypatch.setattr(server, "AgentConfig", lambda: config)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_github_evidence",
            {"event": incident_event.model_dump()},
        )

    assert result.is_error
    assert "GitHub evidence collection is disabled" in result.content[0].text


@pytest.mark.anyio
async def test_collect_github_evidence_requires_configuration(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
) -> None:
    config = replace(
        AgentConfig(),
        github_enabled=True,
        github_repository=None,
        github_token=None,
    )
    monkeypatch.setattr(server, "AgentConfig", lambda: config)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "collect_github_evidence",
            {"event": incident_event.model_dump()},
        )

    assert result.is_error
    assert "GITHUB_REPOSITORY and GITHUB_TOKEN" in result.content[0].text


@pytest.mark.anyio
async def test_analyze_root_cause_calls_existing_rac_agent(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    component = _component()
    finding = _finding(evidence_bundle)
    expected = _rac()
    calls: list[tuple[IncidentEvent, ComponentFinding, EvidenceFinding]] = []

    class FakeRACAgent:
        async def run(
            self,
            event: IncidentEvent,
            component: ComponentFinding,
            evidence: EvidenceFinding,
        ) -> RACFinding:
            calls.append((event, component, evidence))
            return expected

    monkeypatch.setattr(server, "RACAgent", FakeRACAgent)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "analyze_root_cause",
            {
                "event": incident_event.model_dump(),
                "component": component.model_dump(),
                "evidence": finding.model_dump(),
            },
        )

    data = _tool_data(result)
    assert calls[0] == (_stamped(incident_event), component, finding)
    assert data == expected.model_dump()


@pytest.mark.anyio
async def test_missing_evidence_does_not_fabricate_root_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = replace(
        AgentConfig(),
        llm_enabled=False,
        gemini_api_key=None,
    )
    monkeypatch.setattr(server, "RACAgent", lambda: PackagedRACAgent(config))
    event = IncidentEvent(
        incident_id="INC-DYNAMIC-MISSING",
        incident_timestamp="2026-08-17T10:00:00Z",
        source="external-client",
        event_type="unknown_failure",
        component="catalog-service",
        message="Investigation requested without evidence.",
    )
    component = ComponentFinding(component="catalog-service")
    evidence = EvidenceFinding(
        validation="INSUFFICIENT",
        missing=["No observability evidence was supplied."],
    )

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "analyze_root_cause",
            {
                "event": event.model_dump(),
                "component": component.model_dump(),
                "evidence": evidence.model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["component"] == "catalog-service"
    assert data["incident_type"] == "No Current Incident Detected"
    assert data["severity"] == "NONE"
    assert data["confidence"] == "LOW"
    assert data["root_cause"].startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert data["missing_evidence"] == [
        "No observability evidence was supplied.",
        "Timestamped application or service evidence",
        "Relevant metrics, traces, logs, or health signals",
    ]


@pytest.mark.anyio
async def test_partial_source_failure_propagates_to_rac_missing_evidence(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    config = replace(
        AgentConfig(),
        llm_enabled=False,
        gemini_api_key=None,
    )
    monkeypatch.setattr(server, "RACAgent", lambda: PackagedRACAgent(config))
    finding = _finding(evidence_bundle)
    finding.missing = ["github evidence source is unavailable."]

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "analyze_root_cause",
            {
                "event": incident_event.model_dump(),
                "component": _component().model_dump(),
                "evidence": finding.model_dump(),
            },
        )

    data = _tool_data(result)
    assert "github evidence source is unavailable." in data["missing_evidence"]
    assert (
        "Correlated supporting evidence from the affected operation or component."
        in data["missing_evidence"]
    )


@pytest.mark.anyio
async def test_generate_incident_report_calls_existing_report_agent(
    monkeypatch: pytest.MonkeyPatch,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    component = _component()
    finding = _finding(evidence_bundle)
    rac = _rac()
    expected = _report(incident_event, evidence_bundle)
    calls: list[tuple[IncidentEvent, ComponentFinding, EvidenceFinding, RACFinding]] = []

    class FakeReportAgent:
        def run(
            self,
            event: IncidentEvent,
            component: ComponentFinding,
            evidence: EvidenceFinding,
            rac: RACFinding,
        ) -> IncidentReport:
            calls.append((event, component, evidence, rac))
            return expected

    monkeypatch.setattr(server, "ReportAgent", FakeReportAgent)

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "generate_incident_report",
            {
                "event": incident_event.model_dump(),
                "component": component.model_dump(),
                "evidence": finding.model_dump(),
                "rac": rac.model_dump(),
            },
        )

    data = _tool_data(result)
    assert calls[0] == (_stamped(incident_event), component, finding, rac)
    assert data["error_message"] == ERROR_MESSAGE
    assert data["error_location"] == "orderservice.py:53"


@pytest.mark.anyio
async def test_generate_report_preserves_github_repository_commit_and_files(
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    github = RawEvidence(
        source="github",
        timestamp="2026-08-17T09:55:00Z",
        message="Dynamic repository change",
        kind="code_change",
        labels={"repository": "example/dynamic-repository"},
        metadata={
            "repository": "example/dynamic-repository",
            "commit_sha": "abc123def456",
            "changed_files": ["src/dynamic_component.py"],
            "author": "Test Author",
        },
    )
    database = RawEvidence(
        source="mysql",
        timestamp="2026-08-17T09:59:00Z",
        message="Table inventory_items was not found",
        component="inventory-database",
        kind="error",
        metadata={
            "database": "inventory",
            "table": "inventory_items",
            "query": "SELECT * FROM inventory_items",
            "error": "Table inventory_items was not found",
        },
    )
    cloud = RawEvidence(
        source="cloud-monitoring",
        timestamp="2026-08-17T09:58:00Z",
        message="CPU threshold exceeded",
        component="dynamic-compute-resource",
        kind="metric",
        metadata={
            "resource": "dynamic-compute-resource",
            "region": "test-region-1",
            "metric": "cpu_utilization",
        },
        value=97.5,
    )
    finding = _finding(evidence_bundle)
    finding.supporting.extend([github, database, cloud])

    async with Client(server.mcp, raise_exceptions=True) as client:
        result = await client.call_tool(
            "generate_incident_report",
            {
                "event": incident_event.model_dump(),
                "component": _component().model_dump(),
                "evidence": finding.model_dump(),
                "rac": _rac().model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["github"]["most_relevant_commit"]["repository"] == (
        "example/dynamic-repository"
    )
    assert data["github"]["most_relevant_commit"]["sha"] == "abc123def456"
    assert data["github"]["changed_files"] == ["src/dynamic_component.py"]
    supporting = {item["source"]: item for item in data["supporting_findings"]}
    assert supporting["mysql"]["metadata"]["database"] == "inventory"
    assert supporting["mysql"]["metadata"]["table"] == "inventory_items"
    assert supporting["mysql"]["metadata"]["query"] == (
        "SELECT * FROM inventory_items"
    )
    assert supporting["cloud-monitoring"]["metadata"]["resource"] == (
        "dynamic-compute-resource"
    )
    assert supporting["cloud-monitoring"]["metadata"]["region"] == (
        "test-region-1"
    )
    assert supporting["cloud-monitoring"]["value"] == 97.5


@pytest.mark.anyio
async def test_end_to_end_mcp_analysis_preserves_exact_evidence(
    tmp_path: Path,
    incident_event: IncidentEvent,
    evidence_bundle: EvidenceBundle,
) -> None:
    parameters = _stdio_server_parameters(
        env={
            "INCIDENT_LLM_ENABLED": "false",
            "INCIDENT_REPORT_DIR": str(tmp_path),
            "MCP_ANALYZE_VIA_TEMPORAL": "false",
        }
    )

    async with Client(stdio_client(parameters)) as client:
        result = await client.call_tool(
            "analyze_incident",
            {
                "event": incident_event.model_dump(),
                "evidence": evidence_bundle.model_dump(),
            },
        )

    data = _tool_data(result)
    assert data["error_type"] == "AttributeError"
    assert data["error_message"] == ERROR_MESSAGE
    assert data["error_file"] == "orderservice.py"
    assert data["error_line"] == 53
    assert data["error_function"] == "create_order"
    assert data["error_location"] == "orderservice.py:53"
    assert data["incident_timestamp"] == incident_event.incident_timestamp
    assert data["evidence"][0]["timestamp"] == ERROR_TIMESTAMP
    assert data["evidence"][0]["message"] == evidence_bundle.items[0].message
