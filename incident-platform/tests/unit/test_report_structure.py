from dataclasses import replace

import pytest

from incident_agents.config import AgentConfig
from incident_agents.evidence import EvidenceAgent
from incident_agents.models import (
    ComponentFinding,
    EvidenceBundle,
    IncidentEvent,
    IncidentReport,
    RACFinding,
    RawEvidence,
)
from incident_agents.pipeline import ReportAgent
from incident_agents.rac import RACAgent


@pytest.fixture
def zero_division_backend_evidence() -> RawEvidence:
    return RawEvidence(
        source="application",
        timestamp="2026-09-08T16:07:54Z",
        message="ZeroDivisionError: division by zero",
        component="order-service",
        kind="traceback",
        metadata={
            "cause": (
                "the statement `test_calculation = 100 / 0` uses a zero divisor "
                "and cannot produce a calculation result"
            ),
            "error": {
                "type": "ZeroDivisionError",
                "message": "division by zero",
                "file": "/app/app/services/order_service.py",
                "line": 43,
                "function": "create_order",
                "code": "test_calculation = 100 / 0",
                "endpoint": "/api/orders",
                "layer": "application",
            },
            "request_context": {
                "correlation_id": "corr-order-123",
            },
        },
    )


@pytest.fixture
def correlated_frontend_evidence() -> RawEvidence:
    return RawEvidence(
        source="frontend",
        timestamp="2026-09-08T16:07:55Z",
        message="POST /api/orders returned 500",
        component="incident-demo-frontend",
        kind="api_failure",
        metadata={
            "http_status": 500,
            "request_context": {
                "correlation_id": "corr-order-123",
            },
        },
    )


@pytest.fixture
def unrelated_frontend_evidence() -> RawEvidence:
    return RawEvidence(
        source="frontend",
        timestamp="2026-09-08T16:07:56Z",
        message="GET /other returned 500",
        component="incident-demo-frontend",
        kind="api_failure",
        metadata={
            "http_status": 500,
            "request_context": {
                "correlation_id": "corr-other-999",
            },
        },
    )


@pytest.fixture
def zero_division_event() -> IncidentEvent:
    return IncidentEvent(
        incident_id="INC-Backend-20260908-010",
        incident_timestamp="2026-09-08T16:07:55Z",
        source="order-service",
        event_type="ZeroDivisionError",
        component="order-service",
        severity="HIGH",
        message="Order creation failed",
        metadata={
            "request_context": {
                "correlation_id": "corr-order-123",
            },
        },
    )


@pytest.fixture
def zero_division_component() -> ComponentFinding:
    return ComponentFinding(
        component="order-service",
        incident_type="Application Runtime Exception",
        category="application",
        severity="HIGH",
        confidence="HIGH",
        evidence_ids=[0],
    )


@pytest.fixture
def rac_config() -> AgentConfig:
    return replace(
        AgentConfig(),
        llm_enabled=False,
        gemini_api_key=None,
    )


def test_backend_runtime_exception_report(
    zero_division_backend_evidence: RawEvidence,
    correlated_frontend_evidence: RawEvidence,
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    bundle = EvidenceBundle(
        items=[
            zero_division_backend_evidence,
            correlated_frontend_evidence,
        ]
    )
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=bundle,
        component=zero_division_component,
    )

    rac = asyncio_run(
        RACAgent(config=rac_config).run(
            event=zero_division_event,
            component=zero_division_component,
            evidence=evidence,
        )
    )

    report = ReportAgent(config=rac_config).run(
        event=zero_division_event,
        component=zero_division_component,
        evidence=evidence,
        rac=rac,
    )

    assert report.error_type == "ZeroDivisionError"
    assert report.error_message == "division by zero"
    assert report.error_file == "/app/app/services/order_service.py"
    assert report.error_line == 43
    assert report.error_function == "create_order"
    assert report.error_endpoint == "/api/orders"

    assert "ZeroDivisionError" in report.root_cause
    assert "division by zero" in report.root_cause
    assert "create_order" in report.root_cause
    assert "100 / 0" in report.root_cause
    assert "/api/orders" in report.root_cause

    assert "create_order" in report.summary
    assert "ZeroDivisionError" in report.summary
    assert "division by zero" in report.summary

    assert "100 / 0" in report.technical_explanation
    assert "create_order" in report.technical_explanation
    assert "/api/orders" in report.technical_explanation
    assert "ZeroDivisionError" in report.technical_explanation

    assert any(
        "100 / 0" in action or "test_calculation" in action
        for action in report.recovery_actions
    )
    assert any(
        "/api/orders" in action
        for action in report.verification_actions
    )
    assert any(
        "create_order" in action or "regression" in action.lower()
        for action in report.preventive_actions
    )

    assert report.business_impact
    assert "Potential service degradation" not in report.business_impact
    assert any(
        "frontend" in event.source.lower()
        for event in report.related_frontend_events
    )
    assert "No supporting evidence" not in " ".join(report.missing_evidence)


def test_frontend_backend_correlation_classified_as_supporting(
    zero_division_backend_evidence: RawEvidence,
    correlated_frontend_evidence: RawEvidence,
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    bundle = EvidenceBundle(
        items=[
            zero_division_backend_evidence,
            correlated_frontend_evidence,
        ]
    )
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=bundle,
        component=zero_division_component,
    )

    frontend_sources = [
        item.source
        for item in evidence.supporting
        if item.source.lower() in {"frontend", "frontend-telemetry"}
    ]
    assert "frontend" in frontend_sources
    assert any(
        item.source.lower() == "frontend"
        for item in evidence.supporting
    )


def test_unrelated_frontend_remains_unrelated(
    zero_division_backend_evidence: RawEvidence,
    unrelated_frontend_evidence: RawEvidence,
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    bundle = EvidenceBundle(
        items=[
            zero_division_backend_evidence,
            unrelated_frontend_evidence,
        ]
    )
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=bundle,
        component=zero_division_component,
    )

    assert any(
        item.source.lower() == "frontend"
        for item in evidence.unrelated
    )
    assert not any(
        item.source.lower() == "frontend"
        for item in evidence.supporting
    )

    rac = asyncio_run(
        RACAgent(config=rac_config).run(
            event=zero_division_event,
            component=zero_division_component,
            evidence=evidence,
        )
    )
    report = ReportAgent(config=rac_config).run(
        event=zero_division_event,
        component=zero_division_component,
        evidence=evidence,
        rac=rac,
    )
    assert not any(
        event.source.lower() == "frontend"
        for event in report.related_frontend_events
    )


def test_insufficient_evidence_does_not_hallucinate(
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=EvidenceBundle(items=[]),
        component=zero_division_component,
    )
    rac = asyncio_run(
        RACAgent(config=rac_config).run(
            event=zero_division_event,
            component=zero_division_component,
            evidence=evidence,
        )
    )

    assert rac.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert rac.confidence == "LOW"
    assert "database" not in rac.root_cause.lower()
    assert "github" not in rac.root_cause.lower()
    assert "network" not in rac.root_cause.lower()


def test_deterministic_fallback_meaningful(
    zero_division_backend_evidence: RawEvidence,
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=EvidenceBundle(items=[zero_division_backend_evidence]),
        component=zero_division_component,
    )
    rac = asyncio_run(
        RACAgent(config=rac_config).run(
            event=zero_division_event,
            component=zero_division_component,
            evidence=evidence,
        )
    )

    assert "ZeroDivisionError" in rac.root_cause
    assert "division by zero" in rac.root_cause
    assert rac.technical_explanation
    assert rac.recovery_actions
    assert rac.verification_actions
    assert rac.preventive_actions


def test_report_field_order_and_compatibility(
    zero_division_backend_evidence: RawEvidence,
    zero_division_event: IncidentEvent,
    zero_division_component: ComponentFinding,
    rac_config: AgentConfig,
) -> None:
    evidence = EvidenceAgent(config=rac_config).run(
        event=zero_division_event,
        bundle=EvidenceBundle(items=[zero_division_backend_evidence]),
        component=zero_division_component,
    )
    rac = asyncio_run(
        RACAgent(config=rac_config).run(
            event=zero_division_event,
            component=zero_division_component,
            evidence=evidence,
        )
    )
    report = ReportAgent(config=rac_config).run(
        event=zero_division_event,
        component=zero_division_component,
        evidence=evidence,
        rac=rac,
    )

    keys = list(report.model_dump().keys())
    expected_prefix = [
        "incident_id",
        "generated_at",
        "status",
        "incident_type",
        "category",
        "incident_date",
        "source",
        "application_id",
        "component",
        "severity",
        "confidence",
        "incident_timestamp",
        "error_type",
        "error_message",
        "error_file",
        "error_line",
        "error_function",
        "error_code",
        "error_location",
        "error_layer",
        "error_endpoint",
        "raw_error",
        "root_cause",
        "summary",
        "technical_explanation",
        "business_impact",
        "recovery_actions",
        "verification_actions",
        "preventive_actions",
        "recommended_commands",
        "executed_actions",
    ]
    for expected_key in expected_prefix:
        assert expected_key in keys, f"Missing key: {expected_key}"

    rca_start = keys.index("root_cause")
    evidence_start = keys.index("evidence")
    assert rca_start < evidence_start

    expected_fields = {
        "incident_id",
        "generated_at",
        "status",
        "incident_type",
        "category",
        "incident_date",
        "source",
        "application_id",
        "component",
        "severity",
        "confidence",
        "incident_timestamp",
        "error_type",
        "error_message",
        "error_file",
        "error_line",
        "error_function",
        "error_code",
        "error_location",
        "error_layer",
        "error_endpoint",
        "raw_error",
        "evidence",
        "supporting_findings",
        "primary_evidence",
        "related_frontend_events",
        "github",
        "root_cause",
        "summary",
        "technical_explanation",
        "business_impact",
        "recovery_actions",
        "verification_actions",
        "preventive_actions",
        "recommended_commands",
        "recommended_actions",
        "approval",
        "approved_actions",
        "executed_actions",
        "execution_status",
        "execution_message",
        "execution_error",
        "verification_result",
        "workflow_id",
        "missing_evidence",
        "hypotheses",
        "analysis_limitations",
        "evidence_collection",
        "fingerprint",
        "occurrence_count",
        "duplicate_incident_ids",
        "agent_results",
    }
    assert set(keys) == expected_fields


def asyncio_run(coroutine):
    import asyncio
    return asyncio.run(coroutine)
