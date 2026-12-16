from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
from typing import Annotated, Any

from mcp.server import MCPServer
from pydantic import Field

from incident_agents import __version__
from incident_agents.adapters.github import GitHubEvidenceAdapter
from incident_agents.app_identity import (
    ApplicationAccessError,
    assert_incident_id_allowed,
    infer_application_id,
    require_application,
    require_permission,
    stamp_event_metadata,
)
from incident_agents.component import detect_component
from incident_agents.config import AgentConfig
from incident_agents.evidence import EvidenceAgent
from incident_agents.collection_status import CollectionTracker
from incident_agents.evidence_collector import EvidenceCollector
from incident_agents.fingerprint import incident_fingerprint
from incident_agents.github_evidence import resolve_target as resolve_github_target
from incident_agents.notifications import notify_report_in_background
from incident_agents.metrics import DEDUPLICATED
from incident_agents.models import (
    ComponentFinding,
    EvidenceBundle,
    EvidenceFinding,
    IncidentEvent,
    IncidentReport,
    RACFinding,
)
from incident_agents.pipeline import ReportAgent
from incident_agents.rac import RACAgent
from incident_agents.temporal.activities import run_incident_pipeline
from incident_agents.temporal.client import execute_incident_workflow, submit_incident

from incident_agents.mcp.schemas import (
    CollectedIncidentEvidence,
    IncidentReportSummary,
    IncidentStatusView,
    IncidentWorkflowSubmission,
)
from incident_agents.report_store import (
    find_recent_duplicate,
    get_incident_status_view,
    get_report,
    list_reports,
    save_report,
)


mcp = MCPServer(
    "Incident Response",
    version=__version__,
    instructions=(
        "Expose the existing packaged incident-response agents without "
        "reimplementing their analysis logic. Report retrieval is scoped to "
        "the authenticated external application."
    ),
)


def _incident_datetime(event: IncidentEvent) -> datetime:
    value = event.incident_timestamp.strip().replace("Z", "+00:00")
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _require(permission: str):
    try:
        return require_permission(permission)
    except ApplicationAccessError as exc:
        raise PermissionError(str(exc)) from exc


def _authorized_event(event: IncidentEvent) -> IncidentEvent:
    """Caller identity and ownership for tools that analyze incidents (incidents:submit)."""
    application = _require("incidents:submit")
    try:
        assert_incident_id_allowed(event.incident_id, application)
    except ApplicationAccessError as exc:
        raise PermissionError(str(exc)) from exc
    stamped = event.model_copy(deep=True)
    metadata = dict(stamped.metadata or {})
    if application.access_all and not metadata.get("application_id"):
        # Operator re-analysis keeps the owning application of a known incident.
        owner = infer_application_id(incident_id=stamped.incident_id, source=stamped.source)
        if owner:
            metadata["application_id"] = owner
    stamped.metadata = stamp_event_metadata(metadata, application)
    return stamped


def _event_fingerprint(event: IncidentEvent) -> str | None:
    error = (event.metadata or {}).get("error")
    if not isinstance(error, dict) or not (
        error.get("type") or error.get("file") or error.get("function")
    ):
        return None
    return incident_fingerprint(
        application_id=event.metadata.get("application_id"),
        component=event.component,
        error_type=error.get("type"),
        error_file=error.get("file"),
        error_function=error.get("function"),
        error_endpoint=error.get("endpoint"),
        incident_type=None,
        message=event.message,
    )


def _merge_duplicate(event: IncidentEvent) -> IncidentReport | None:
    """Fold a repeated failure into the recent incident with the same fingerprint."""
    config = AgentConfig()
    fingerprint = _event_fingerprint(event)
    application_id = (event.metadata or {}).get("application_id")
    if not fingerprint or not application_id:
        return None
    existing = find_recent_duplicate(
        application_id=application_id,
        fingerprint=fingerprint,
        exclude_incident_id=event.incident_id,
        window_seconds=config.deduplicate_window_seconds,
        config=config,
    )
    if existing is None:
        return None
    if event.incident_id not in existing.duplicate_incident_ids:
        existing.duplicate_incident_ids = [
            *existing.duplicate_incident_ids,
            event.incident_id,
        ][-100:]
        existing.occurrence_count += 1
        save_report(existing, config)
        notify_report_in_background(existing, reason="duplicate_occurrence")
    DEDUPLICATED.labels(application=application_id).inc()
    return existing


async def _resolve_bundle(
    event: IncidentEvent,
    evidence: EvidenceBundle | None,
    logql: str,
    promql_queries: list[str] | None,
    tracker: CollectionTracker | None = None,
) -> EvidenceBundle:
    config = AgentConfig()
    collector = EvidenceCollector(config=config)
    if evidence is not None and evidence.items:
        bundle = evidence.model_copy(deep=True)
        if tracker is not None:
            tracker.record("supplied", "collected", item_count=len(evidence.items))
    else:
        items = await asyncio.to_thread(
            collector.collect,
            incident_timestamp=_incident_datetime(event),
            logql=logql,
            promql_queries=promql_queries or [],
            tracker=tracker,
        )
        bundle = EvidenceBundle(
            items=items,
            source_health={
                "loki": "queried",
                "prometheus": "queried" if promql_queries else "not_requested",
            },
        )
    supplemental = await asyncio.to_thread(
        collector.collect_supplemental_evidence,
        event,
        bundle.items,
        tracker,
    )
    bundle.items.extend(supplemental)
    event.metadata.pop("otlp_traces", None)
    return bundle


@mcp.tool()
def identify_component(
    event: IncidentEvent,
    evidence: EvidenceBundle | None = None,
) -> ComponentFinding:
    """Identify the affected component from dynamic incident evidence."""
    _require("incidents:submit")
    return detect_component(
        event,
        (evidence or EvidenceBundle()).items,
    )


@mcp.tool()
async def analyze_incident(
    event: IncidentEvent,
    evidence: EvidenceBundle | None = None,
    logql: str = '{job=~".+"}',
    promql_queries: list[str] | None = None,
    action_set_version: Annotated[int, Field(ge=1)] = 1,
) -> IncidentReport:
    """Run the Component, Evidence, RAC, and Report agent pipeline and wait for the report.

    A failure matching a recent incident from the same application (same
    fingerprint within INCIDENT_DEDUPLICATE_WINDOW_SECONDS) returns that
    incident's report with an increased ``occurrence_count`` instead of
    starting a new analysis.
    """
    authorized = _authorized_event(event)
    duplicate = await asyncio.to_thread(_merge_duplicate, authorized)
    if duplicate is not None:
        return duplicate
    payload = {
        "event": authorized.model_dump(),
        "evidence": (evidence or EvidenceBundle()).model_dump(),
        "logql": logql,
        "promql_queries": promql_queries or [],
        "action_set_version": action_set_version,
    }
    use_temporal = os.getenv("MCP_ANALYZE_VIA_TEMPORAL", "true").strip().lower() == "true"
    result = (
        await execute_incident_workflow(payload)
        if use_temporal
        else await run_incident_pipeline(payload)
    )
    report = IncidentReport.model_validate(result)
    if not report.application_id:
        report.application_id = require_application().id
    return report


@mcp.tool()
async def submit_incident_analysis(
    event: IncidentEvent,
    evidence: EvidenceBundle | None = None,
    logql: str = '{job=~".+"}',
    promql_queries: list[str] | None = None,
    action_set_version: Annotated[int, Field(ge=1)] = 1,
) -> IncidentWorkflowSubmission:
    """Start a durable analysis and return immediately.

    Poll ``get_incident_status`` (or receive a webhook) to know when the report
    is ready. A repeated failure returns ``status=DEDUPLICATED`` with the
    existing incident's ID.
    """
    authorized = _authorized_event(event)
    duplicate = await asyncio.to_thread(_merge_duplicate, authorized)
    if duplicate is not None:
        return IncidentWorkflowSubmission(
            incident_id=duplicate.incident_id,
            workflow_id=duplicate.workflow_id or "",
            status="DEDUPLICATED",
        )
    payload = {
        "event": authorized.model_dump(),
        "evidence": (evidence or EvidenceBundle()).model_dump(),
        "logql": logql,
        "promql_queries": promql_queries or [],
        "action_set_version": action_set_version,
    }
    workflow_id = await submit_incident(payload)
    return IncidentWorkflowSubmission(
        incident_id=authorized.incident_id,
        workflow_id=workflow_id,
    )


@mcp.tool()
async def collect_incident_evidence(
    event: IncidentEvent,
    evidence: EvidenceBundle | None = None,
    logql: str = '{job=~".+"}',
    promql_queries: list[str] | None = None,
) -> CollectedIncidentEvidence:
    """Collect and correlate evidence with the existing packaged agents."""
    authorized = _authorized_event(event)
    bundle = await _resolve_bundle(
        event=authorized,
        evidence=evidence,
        logql=logql,
        promql_queries=promql_queries,
    )
    component = detect_component(authorized, bundle.items)
    evidence_finding = EvidenceAgent().run(
        event=authorized,
        bundle=bundle,
        component=component,
    )
    return CollectedIncidentEvidence(
        bundle=bundle,
        component=component,
        evidence=evidence_finding,
    )


@mcp.tool()
async def collect_github_evidence(
    event: IncidentEvent,
    window_minutes: Annotated[int, Field(ge=1, le=10080)] | None = None,
    max_commits: Annotated[int, Field(ge=1, le=100)] = 20,
) -> EvidenceBundle:
    """Collect recent commits and pull requests from the caller's GitHub repository.

    Uses the application's registered ``github_repository`` when set, otherwise
    the platform-wide ``GITHUB_REPOSITORY``.
    """
    authorized = _authorized_event(event)
    config = AgentConfig()
    if not config.github_enabled:
        raise ValueError("GitHub evidence collection is disabled")
    target = resolve_github_target(authorized.metadata.get("application_id"), config)
    if target is None:
        raise ValueError(
            "GitHub evidence collection requires GITHUB_REPOSITORY and GITHUB_TOKEN"
        )
    adapter = GitHubEvidenceAdapter(
        repository=target.repository,
        token=target.token,
        api_url=target.api_url,
    )
    items = await asyncio.to_thread(
        adapter.collect,
        incident=authorized,
        window_minutes=window_minutes or config.github_lookback_minutes,
        max_commits=max_commits,
    )
    return EvidenceBundle(
        items=items,
        source_health={"github": "queried"},
    )


@mcp.tool()
async def analyze_root_cause(
    event: IncidentEvent,
    component: ComponentFinding,
    evidence: EvidenceFinding,
) -> RACFinding:
    """Run root-cause analysis with the existing RAC agent."""
    authorized = _authorized_event(event)
    return await RACAgent().run(
        event=authorized,
        component=component,
        evidence=evidence,
    )


@mcp.tool()
async def generate_incident_report(
    event: IncidentEvent,
    component: ComponentFinding,
    evidence: EvidenceFinding,
    rac: RACFinding,
) -> IncidentReport:
    """Generate an incident report with the existing report agent."""
    authorized = _authorized_event(event)
    report = ReportAgent().run(
        event=authorized,
        component=component,
        evidence=evidence,
        rac=rac,
    )
    if not report.application_id:
        report.application_id = require_application().id
    return report


@mcp.tool()
def get_incident_report(
    incident_id: Annotated[str, Field(min_length=3, max_length=200)],
) -> IncidentReport:
    """Fetch a previously generated incident report owned by the caller."""
    _require("incidents:read")
    try:
        report = get_report(incident_id)
    except ApplicationAccessError as exc:
        raise PermissionError(str(exc)) from exc
    if report is None:
        raise ValueError(f"Incident report not found: {incident_id}")
    return report


@mcp.tool()
def list_incident_reports(
    limit: Annotated[int, Field(ge=1, le=200)] = 50,
    offset: Annotated[int, Field(ge=0)] = 0,
    source: str | None = None,
    incident_id_prefix: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    incident_type: str | None = None,
    search: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
    fingerprint: str | None = None,
) -> list[IncidentReportSummary]:
    """List stored incident reports for the authenticated application."""
    application = _require("incidents:read")
    prefix = incident_id_prefix or (
        None if application.access_all else application.incident_id_prefix or None
    )
    return [
        IncidentReportSummary.model_validate(item)
        for item in list_reports(
            limit=limit,
            offset=offset,
            source=source,
            incident_id_prefix=prefix,
            status=status,
            severity=severity,
            incident_type=incident_type,
            search=search,
            created_after=created_after,
            created_before=created_before,
            fingerprint=fingerprint,
            application=application,
        )
    ]


@mcp.tool()
def get_incident_status(
    incident_id: Annotated[str, Field(min_length=3, max_length=200)],
) -> IncidentStatusView:
    """Return current analysis and recovery status for an owned incident."""
    _require("incidents:status")
    try:
        view = get_incident_status_view(incident_id)
    except ApplicationAccessError as exc:
        raise PermissionError(str(exc)) from exc
    if view is None:
        raise ValueError(f"Incident report not found: {incident_id}")
    return IncidentStatusView.model_validate(view)


@mcp.resource("incident://reports/{incident_id}")
def incident_report_resource(incident_id: str) -> str:
    """Expose an owned incident report as an MCP resource."""
    _require("incidents:read")
    try:
        report = get_report(incident_id)
    except ApplicationAccessError as exc:
        raise PermissionError(str(exc)) from exc
    if report is None:
        raise ValueError(f"Incident report not found: {incident_id}")
    return report.model_dump_json(indent=2)


def main() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio").strip().lower()
    if transport == "stdio":
        mcp.run()
        return
    if transport != "streamable-http":
        raise ValueError("MCP_TRANSPORT must be 'stdio' or 'streamable-http'.")

    import uvicorn

    from incident_agents.mcp.auth_middleware import ApplicationAuthMiddleware

    host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
    port = int(os.getenv("MCP_SERVER_PORT", "8001"))
    path = os.getenv("MCP_SERVER_PATH", "/mcp")
    from incident_agents.mcp.http_routes import extra_routes

    app = mcp.streamable_http_app(
        streamable_http_path=path,
        host=host,
    )
    # /metrics stays internal; the gateway forwards only /mcp, /v1/logs and /github/webhook.
    app.router.routes.extend(extra_routes())
    app.add_middleware(ApplicationAuthMiddleware)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
