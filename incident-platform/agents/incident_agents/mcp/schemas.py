from __future__ import annotations

from pydantic import BaseModel

from incident_agents.models import (
    ComponentFinding,
    EvidenceBundle,
    EvidenceFinding,
)


class CollectedIncidentEvidence(BaseModel):
    bundle: EvidenceBundle
    component: ComponentFinding
    evidence: EvidenceFinding


class IncidentWorkflowSubmission(BaseModel):
    """Result of a durable submission.

    ``status`` is ``SUBMITTED`` for a new workflow, or ``DEDUPLICATED`` when the
    failure matches a recent incident from the same application; ``incident_id``
    then refers to that existing incident.
    """

    incident_id: str
    workflow_id: str
    status: str = "SUBMITTED"


class IncidentReportSummary(BaseModel):
    """Compact report listing item for external MCP consumers."""

    incident_id: str
    status: str | None = None
    summary: str | None = None
    title: str | None = None
    source: str | None = None
    application_id: str | None = None
    component: str | None = None
    severity: str | None = None
    confidence: str | None = None
    incident_type: str | None = None
    error_type: str | None = None
    generated_at: str | None = None
    root_cause: str | None = None
    fingerprint: str | None = None
    occurrence_count: int = 1


class IncidentStatusView(BaseModel):
    """Current analysis/recovery status for an incident."""

    incident_id: str
    status: str
    application_id: str | None = None
    workflow_id: str | None = None
    approval_status: str | None = None
    execution_status: str | None = None
    verification_status: str | None = None
    generated_at: str | None = None
    updated_at: str | None = None
    phase: str
    occurrence_count: int = 1
    duplicate_incident_ids: list[str] = []
