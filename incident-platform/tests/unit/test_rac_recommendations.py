from dataclasses import replace

import pytest

from incident_agents.config import AgentConfig
from incident_agents.evidence_collector import RepositoryEvidenceCollector
from incident_agents.models import (
    ComponentFinding,
    EvidenceFinding,
    IncidentEvent,
    RACFinding,
    RawEvidence,
)
from incident_agents.rac import RACAgent


def test_llm_initialization_is_not_tied_to_one_provider(monkeypatch) -> None:
    import pydantic_ai

    created = []

    class FakeAgent:
        def __init__(self, **kwargs):
            created.append(kwargs)

    monkeypatch.setattr(pydantic_ai, "Agent", FakeAgent)
    rac = RACAgent(
        config=replace(
            AgentConfig(),
            llm_enabled=True,
            llm_model="provider:enterprise-reasoning-model",
            gemini_api_key=None,
        )
    )

    assert rac._agent is not None
    assert created[0]["model"] == "provider:enterprise-reasoning-model"
    system_prompt = created[0]["system_prompt"]
    assert "THIS specific incident" in system_prompt
    assert "earliest causally supported application-owned failure" in system_prompt
    assert "first recovery action" in system_prompt
    assert "repository_commands" in system_prompt
    assert "Keep executed_actions empty" in system_prompt


@pytest.fixture
def agent() -> RACAgent:
    return RACAgent(
        config=replace(AgentConfig(), llm_enabled=False, gemini_api_key=None)
    )


def make_event(
    *,
    event_type: str,
    component: str,
    message: str,
) -> IncidentEvent:
    return IncidentEvent(
        incident_id=f"INC-{component}-001",
        incident_timestamp="2026-09-11T10:00:00Z",
        source=component,
        event_type=event_type,
        component=component,
        severity="HIGH",
        message=message,
        metadata={"request_context": {"correlation_id": "corr-001"}},
    )


def make_component(
    *,
    component: str,
    incident_type: str,
    category: str,
) -> ComponentFinding:
    return ComponentFinding(
        component=component,
        incident_type=incident_type,
        category=category,
        severity="HIGH",
        confidence="HIGH",
        evidence_ids=[0],
    )


@pytest.mark.anyio
async def test_application_location_without_causal_condition_remains_uncertain(
    agent: RACAgent,
) -> None:
    event = make_event(
        event_type="RuntimeFailure",
        component="catalog-api",
        message="Catalog update failed",
    )
    component = make_component(
        component="catalog-api",
        incident_type="Application Runtime Failure",
        category="application",
    )
    primary = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="RuntimeFailure: supplied value violates the model contract",
        component="catalog-api",
        kind="traceback",
        metadata={
            "error": {
                "type": "RuntimeFailure",
                "message": "supplied value violates the model contract",
                "file": "app/services/catalog.py",
                "line": 72,
                "function": "update_catalog",
                "code": "record.apply(payload)",
                "endpoint": "PATCH /api/catalog/7",
                "layer": "application",
            },
            "request_context": {"correlation_id": "corr-001"},
        },
    )
    supporting = RawEvidence(
        source="frontend",
        timestamp="2026-09-11T10:00:02Z",
        message="PATCH /api/catalog/7 returned 500",
        component="admin-ui",
        kind="api_failure",
        metadata={"request_context": {"correlation_id": "corr-001"}},
    )

    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=[supporting],
            stale=[
                RawEvidence(
                    source="unrelated-service",
                    timestamp="2026-09-10T10:00:00Z",
                    message="Unrelated historical failure",
                    component="unrelated-service",
                    kind="log",
                    metadata={"cause": "unrelated dependency outage"},
                )
            ],
            validation="VALIDATED",
        ),
    )

    assert result.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert "app/services/catalog.py:72" in result.technical_explanation
    assert "unrelated dependency outage" not in result.root_cause
    assert "PATCH /api/catalog/7 returned 500" in result.technical_explanation
    assert result.confidence == "LOW"
    assert "app/services/catalog.py:72" in result.recovery_actions[0]
    assert "surrounding application source" in result.recovery_actions[0]
    assert result.verification_actions == []
    assert result.executed_actions == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    (
        "category",
        "incident_type",
        "component_name",
        "kind",
        "observed_error",
        "established_cause",
    ),
    [
        (
            "startup",
            "Component Startup Failure",
            "billing-worker",
            "startup_log",
            "worker initialization stopped",
            "required runtime configuration was absent during initialization",
        ),
        (
            "database",
            "Database Operation Failure",
            "inventory-api",
            "database_event",
            "transaction could not commit",
            "the collected database evidence reports a violated storage constraint",
        ),
        (
            "temporal",
            "Workflow Activity Failure",
            "shipment-worker",
            "workflow_event",
            "activity execution failed",
            "the activity input did not satisfy the recorded workflow contract",
        ),
        (
            "infrastructure",
            "Resource Availability Failure",
            "image-processor",
            "metric",
            "processing capacity unavailable",
            "the correlated resource metric reached its configured limit",
        ),
        (
            "startup",
            "Module Loading Failure",
            "forecast-runner",
            "startup_log",
            "module loading stopped",
            "the referenced module is absent from the recorded runtime dependency set",
        ),
        (
            "application",
            "Runtime Contract Failure",
            "document-transformer",
            "traceback",
            "runtime value did not match the consumer contract",
            "the producer output and consumer input contracts conflict in the supplied evidence",
        ),
        (
            "application",
            "Reference Resolution Failure",
            "policy-compiler",
            "traceback",
            "a referenced symbol was unavailable",
            "the referenced symbol is not defined by the supplied scope, imports, or contracts",
        ),
        (
            "application",
            "Object Contract Failure",
            "media-indexer",
            "traceback",
            "the runtime object lacks the requested member",
            "the requested member is absent from the runtime type definition in repository evidence",
        ),
        (
            "application",
            "Data Contract Failure",
            "shipment-planner",
            "traceback",
            "required manifest data was unavailable",
            "the supplied producer contract omits data required by the consumer operation",
        ),
        (
            "application",
            "Input Condition Failure",
            "pricing-engine",
            "traceback",
            "calculation input violated its precondition",
            "the recorded input does not satisfy the calculation's documented valid range",
        ),
        (
            "integration",
            "Tool Invocation Failure",
            "compliance-orchestrator",
            "tool_result",
            "tool invocation was rejected",
            "the supplied invocation arguments do not satisfy the discovered tool schema",
        ),
        (
            "frontend",
            "Client Server Contract Failure",
            "workspace-ui",
            "api_failure",
            "client response handling failed",
            "the correlated response shape differs from the client contract in repository evidence",
        ),
    ],
)
async def test_explicit_correlated_cause_drives_category_independent_analysis(
    agent: RACAgent,
    category: str,
    incident_type: str,
    component_name: str,
    kind: str,
    observed_error: str,
    established_cause: str,
) -> None:
    event = make_event(
        event_type=incident_type,
        component=component_name,
        message=observed_error,
    )
    component = make_component(
        component=component_name,
        incident_type=incident_type,
        category=category,
    )
    primary = RawEvidence(
        source=component_name,
        timestamp="2026-09-11T10:00:01Z",
        message=observed_error,
        component=component_name,
        kind=kind,
        metadata={
            "cause": established_cause,
            "trace_context": {"trace_id": "trace-001"},
        },
    )
    supporting = RawEvidence(
        source="observability",
        timestamp="2026-09-11T10:00:02Z",
        message=f"correlated observation for {component_name}",
        component=component_name,
        kind="log",
        metadata={"trace_context": {"trace_id": "trace-001"}},
    )

    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=[supporting],
            validation="VALIDATED",
        ),
    )

    assert established_cause in result.root_cause
    assert observed_error in result.root_cause
    assert "trace_id=trace-001" in result.technical_explanation
    assert "correlated observation" in result.technical_explanation
    assert any(established_cause in action for action in result.recovery_actions)
    assert not any("restart" in action.lower() for action in result.recovery_actions)
    assert result.preventive_actions == []
    assert result.confidence == "HIGH"
    assert result.executed_actions == []


@pytest.mark.anyio
async def test_frontend_reporting_point_is_not_promoted_to_root_cause(
    agent: RACAgent,
) -> None:
    event = make_event(
        event_type="api_failure",
        component="customer-ui",
        message="API request failed",
    )
    component = make_component(
        component="customer-ui",
        incident_type="Frontend API Failure",
        category="frontend",
    )
    primary = RawEvidence(
        source="frontend",
        timestamp="2026-09-11T10:00:01Z",
        message="GET /api/profile returned 401",
        component="customer-ui",
        kind="api_failure",
        metadata={
            "http_status": 401,
            "url": "/api/profile",
            "error": {
                "type": "api_failure",
                "message": "GET /api/profile returned 401",
                "file": "src/profile.ts",
                "line": 44,
                "function": "loadProfile",
                "code": "throw error",
                "layer": "frontend",
            },
        },
    )

    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=[],
            validation="VALIDATED",
        ),
    )

    assert result.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert "HTTP status 401" in result.root_cause
    assert "reporting point" in result.technical_explanation
    assert "throw error" not in result.root_cause
    assert result.confidence == "LOW"
    assert any("backend response body" in action for action in result.recovery_actions)
    assert not any("restart" in action.lower() for action in result.recovery_actions)
    assert result.verification_actions == []
    assert result.executed_actions == []


@pytest.mark.anyio
async def test_unstructured_symptom_remains_uncertain_without_fabrication(
    agent: RACAgent,
) -> None:
    event = make_event(
        event_type="ServiceFailure",
        component="unknown-component",
        message="operation failed",
    )
    component = make_component(
        component="unknown-component",
        incident_type="Service Failure",
        category="unknown",
    )
    primary = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="operation failed",
        component="unknown-component",
        kind="log",
    )

    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=[],
            validation="INSUFFICIENT",
        ),
    )

    assert result.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert result.confidence == "LOW"
    assert "database" not in result.root_cause.lower()
    assert "network" not in result.root_cause.lower()
    assert any("complete causal trace" in item for item in result.missing_evidence)
    assert result.recommended_commands == []
    assert result.executed_actions == []


@pytest.mark.anyio
async def test_available_repository_source_informs_correction(
    agent: RACAgent,
    monkeypatch,
    tmp_path,
) -> None:
    source = tmp_path / "processor.py"
    source.write_text(
        "def transform(value):\n    return value.convert()\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    event = make_event(
        event_type="ExecutionFailure",
        component="processor",
        message="Transformation failed",
    )
    component = make_component(
        component="processor",
        incident_type="Application Failure",
        category="application",
    )
    primary = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="ExecutionFailure: input cannot be converted",
        component="processor",
        kind="traceback",
        metadata={
            "error": {
                "type": "ExecutionFailure",
                "message": "input cannot be converted",
                "file": "processor.py",
                "line": 2,
                "function": "transform",
                "code": "return value.convert()",
                "layer": "application",
            }
        },
    )

    repository_evidence = RepositoryEvidenceCollector(agent.config).collect(
        event,
        [primary],
    )
    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=repository_evidence,
            validation="VALIDATED",
        ),
    )

    assert repository_evidence
    assert repository_evidence[0].metadata["artifact_role"] == "failing_source"
    assert result.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert "processor.py:2" in result.recovery_actions[0]
    assert "definition or contract" in result.recovery_actions[0]


@pytest.mark.anyio
async def test_llm_receives_incident_scoped_repository_evidence_and_structures_actions(
    agent: RACAgent,
) -> None:
    event = make_event(
        event_type="TransformationFailure",
        component="document-engine",
        message="Document transformation failed",
    )
    component = make_component(
        component="document-engine",
        incident_type="Application Failure",
        category="application",
    )
    primary = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="TransformationFailure: incompatible document state",
        component="document-engine",
        kind="traceback",
        metadata={
            "error": {
                "type": "TransformationFailure",
                "message": "incompatible document state",
                "file": "/workspace/engine/transform.rs",
                "line": 18,
                "function": "transform_document",
                "code": "document.transition(target)",
                "layer": "application",
            }
        },
    )
    repository = RawEvidence(
        source="repository",
        timestamp="2026-09-11T10:00:01Z",
        message="18: document.transition(target)",
        component="document-engine",
        kind="source_code",
        metadata={
            "artifact_role": "failing_source",
            "path": "/workspace/engine/transform.rs",
            "line": 18,
        },
    )
    prompts = []

    class FakeResult:
        output = RACFinding(
            incident_type="Application Failure",
            component="document-engine",
            severity="HIGH",
            confidence="MEDIUM",
            root_cause="The supplied source and runtime state establish the failed transition.",
            technical_explanation="The operation received an incompatible state.",
            recovery_actions=[
                "Correct the transition according to the supplied state contract."
            ],
            verification_actions=[
                "Repeat the incident transition and confirm it reaches the expected state."
            ],
            recommended_commands=["invented-command --force"],
            executed_actions=["unsupported execution claim"],
        )

    class FakeAgent:
        async def run(self, prompt):
            prompts.append(prompt)
            return FakeResult()

    agent._agent = FakeAgent()
    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=[repository],
            validation="VALIDATED",
        ),
        repository_commands=["project-test --affected", "project-test --affected"],
    )

    assert "document.transition(target)" in prompts[0]
    assert "failing_source" in prompts[0]
    assert "project-test --affected" in prompts[0]
    assert result.recovery_actions
    assert result.verification_actions
    assert result.recommended_commands == ["project-test --affected"]
    assert result.executed_actions == []
    assert all(isinstance(action, str) for action in result.recovery_actions)


@pytest.mark.anyio
async def test_llm_refines_generic_actions_using_source_contract_and_test(
    agent: RACAgent,
) -> None:
    event = make_event(
        event_type="SubmissionFailure",
        component="dispatch-api",
        message="Submission failed",
    )
    component = make_component(
        component="dispatch-api",
        incident_type="Application Failure",
        category="application",
    )
    primary = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="SubmissionFailure: runtime value does not support the attempted access",
        component="dispatch-api",
        kind="traceback",
        metadata={
            "error": {
                "type": "SubmissionFailure",
                "message": "runtime value does not support the attempted access",
                "file": "/workspace/app/submit.py",
                "line": 31,
                "function": "submit_dispatch",
                "code": "destination = request['destination']",
                "endpoint": "POST /dispatch",
                "layer": "application",
            }
        },
    )
    artifacts = [
        RawEvidence(
            source="repository",
            timestamp="2026-09-11T10:00:01Z",
            message="30: def submit_dispatch(request: DispatchSpec):\n31:     destination = request['destination']",
            component="dispatch-api",
            kind="source_code",
            metadata={
                "artifact_role": "failing_source",
                "path": "/workspace/app/submit.py",
                "line": 31,
                "matched_symbols": ["submit_dispatch", "request", "destination"],
            },
        ),
        RawEvidence(
            source="repository",
            timestamp="2026-09-11T10:00:01Z",
            message="4: class DispatchSpec:\n5:     destination: str",
            component="dispatch-api",
            kind="source_code",
            metadata={
                "artifact_role": "related_definition",
                "path": "/workspace/app/contracts.py",
                "line": 4,
                "matched_symbols": ["DispatchSpec", "destination"],
            },
        ),
        RawEvidence(
            source="repository",
            timestamp="2026-09-11T10:00:01Z",
            message="8: def test_submit_dispatch(): ...",
            component="dispatch-api",
            kind="source_code",
            metadata={
                "artifact_role": "test",
                "path": "/workspace/tests/test_submit.py",
                "line": 8,
                "matched_symbols": ["test_submit_dispatch"],
            },
        ),
    ]
    generic = RACFinding(
        incident_type="Application Failure",
        component="dispatch-api",
        severity="HIGH",
        confidence="LOW",
        root_cause=(
            "Root cause could not be conclusively determined from the available evidence."
        ),
        recovery_actions=[
            "At the failing line, capture the complete calling path and actual inputs."
        ],
        verification_actions=[],
    )
    concrete = RACFinding(
        incident_type="Application Failure",
        component="dispatch-api",
        severity="HIGH",
        confidence="HIGH",
        root_cause=(
            "At /workspace/app/submit.py:31, submit_dispatch uses dictionary subscription "
            "on request, while the supplied DispatchSpec definition exposes destination as "
            "an object field; that interface mismatch prevents the field read."
        ),
        recovery_actions=[
            "Change `request['destination']` in submit_dispatch at "
            "/workspace/app/submit.py:31 to use the field-access interface established by "
            "DispatchSpec.",
            "Run the supplied test_submit_dispatch coverage in test_submit.py with the "
            "incident input and assert the destination is read without the original failure.",
        ],
        verification_actions=[
            "Repeat POST /dispatch with the incident input and confirm the expected response."
        ],
    )
    prompts = []

    class FakeResult:
        def __init__(self, output):
            self.output = output

    class FakeAgent:
        async def run(self, prompt):
            prompts.append(prompt)
            return FakeResult(generic if len(prompts) == 1 else concrete)

    agent._agent = FakeAgent()
    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[primary],
            supporting=artifacts,
            validation="VALIDATED",
        ),
    )

    assert len(prompts) == 2
    assert "repository_evidence" in prompts[0]
    assert "quality_failures" in prompts[1]
    assert result.root_cause == concrete.root_cause
    assert result.recovery_actions == concrete.recovery_actions
    assert "capture the complete calling path" not in " ".join(
        result.recovery_actions
    ).lower()
    assert result.executed_actions == []


def test_repository_evidence_discovers_related_contract_and_test(
    monkeypatch,
    tmp_path,
) -> None:
    source_dir = tmp_path / "navigation"
    contract_dir = tmp_path / "contracts"
    test_dir = tmp_path / "spec"
    source_dir.mkdir()
    contract_dir.mkdir()
    test_dir.mkdir()
    failing = source_dir / "route_engine.go"
    failing.write_text(
        "package navigation\nfunc PlanRoute(manifest CargoManifest) error {\n    return manifest.ValidateRoute()\n}\n",
        encoding="utf-8",
    )
    (contract_dir / "cargo_manifest.go").write_text(
        "package contracts\ntype CargoManifest struct { Destination string }\nfunc (m CargoManifest) ValidateRoute() error { return nil }\n",
        encoding="utf-8",
    )
    (test_dir / "route_engine_spec.go").write_text(
        "package spec\nfunc TestPlanRoute() { PlanRoute(CargoManifest{}) }\n",
        encoding="utf-8",
    )
    (tmp_path / "unrelated.go").write_text(
        "package unrelated\nfunc ArchiveLedger() {}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    event = make_event(
        event_type="RoutePlanningFailure",
        component="navigation-engine",
        message="Route planning failed",
    )
    evidence = RawEvidence(
        source="application",
        timestamp="2026-09-11T10:00:01Z",
        message="route validation failed",
        component="navigation-engine",
        kind="traceback",
        metadata={
            "error": {
                "type": "RoutePlanningFailure",
                "message": "manifest cannot produce a valid route",
                "file": str(failing),
                "line": 3,
                "function": "PlanRoute",
                "code": "return manifest.ValidateRoute()",
                "layer": "application",
            }
        },
    )

    artifacts = RepositoryEvidenceCollector(
        replace(
            AgentConfig(),
            llm_enabled=False,
            source_roots=str(tmp_path),
            source_max_files=6,
        )
    ).collect(event, [evidence])

    roles = {item.metadata["artifact_role"] for item in artifacts}
    paths = {item.metadata["path"] for item in artifacts}
    assert "failing_source" in roles
    assert "related_definition" in roles
    assert "test" in roles
    assert str(tmp_path / "unrelated.go") not in paths
    assert all(item.component == "navigation-engine" for item in artifacts)


@pytest.mark.anyio
async def test_no_evidence_returns_explicit_uncertainty(agent: RACAgent) -> None:
    event = make_event(
        event_type="UnknownFailure",
        component="service-a",
        message="unknown failure",
    )
    component = make_component(
        component="service-a",
        incident_type="Unknown Failure",
        category="unknown",
    )

    result = await agent.run(
        event,
        component,
        EvidenceFinding(
            primary=[],
            supporting=[],
            validation="INSUFFICIENT",
            missing=["No observability evidence was supplied."],
        ),
    )

    assert result.root_cause.startswith(
        "Root cause could not be conclusively determined from the available evidence."
    )
    assert result.confidence == "LOW"
    assert "Collect timestamped evidence" in result.recovery_actions[0]
    assert result.executed_actions == []
