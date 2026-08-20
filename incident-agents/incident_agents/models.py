from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


# ============================================================
# TIME
# ============================================================

def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


# ============================================================
# RAW EVIDENCE
# ============================================================

class RawEvidence(BaseModel):
    """
    Represents a single raw evidence item collected from
    Loki, Prometheus, GitHub, traces, health checks, etc.
    """

    source: str = "unknown"

    timestamp: str | None = None

    message: str = ""

    component: str | None = None

    kind: str = "unknown"

    labels: dict[str, Any] = Field(
        default_factory=dict
    )

    metadata: dict[str, Any] = Field(
        default_factory=dict
    )

    value: Any = None


# ============================================================
# EVIDENCE BUNDLE
# ============================================================

class EvidenceBundle(BaseModel):
    items: list[RawEvidence] = Field(
        default_factory=list
    )

    source_health: dict[str, Any] = Field(
        default_factory=dict
    )

    window_start: str | None = None

    window_end: str | None = None


# ============================================================
# INCIDENT EVENT
# ============================================================

class IncidentEvent(BaseModel):
    """
    Represents the incident that triggered the pipeline.
    """

    incident_id: str

    incident_timestamp: str

    source: str = "unknown"

    event_type: str = "unknown"

    component: str | None = None

    severity: str = "UNKNOWN"

    message: str = ""

    metadata: dict[str, Any] = Field(
        default_factory=dict
    )


# ============================================================
# COMPONENT FINDING
# ============================================================

class ComponentFinding(BaseModel):
    """
    Result produced by the Component Agent.
    """

    component: str = "Unknown"

    incident_type: str = (
        "No Current Incident Detected"
    )

    category: str = "unknown"

    severity: str = "NONE"

    confidence: str = "LOW"

    evidence_ids: list[int] = Field(
        default_factory=list
    )

    explanation: str = ""


# ============================================================
# EVIDENCE FINDING
# ============================================================

class EvidenceFinding(BaseModel):
    """
    Result produced by EvidenceAgent after correlating
    the raw EvidenceBundle.

    IMPORTANT:
    This is NOT the raw evidence bundle.

    EvidenceBundle:
        Raw evidence collected from external sources.

    EvidenceFinding:
        Evidence classified as primary, supporting,
        stale, or unrelated.
    """

    primary: list[RawEvidence] = Field(
        default_factory=list
    )

    supporting: list[RawEvidence] = Field(
        default_factory=list
    )

    stale: list[RawEvidence] = Field(
        default_factory=list
    )

    unrelated: list[RawEvidence] = Field(
        default_factory=list
    )

    correlation_seconds: dict[int, float] = Field(
        default_factory=dict
    )

    validation: str = "INSUFFICIENT"

    missing: list[str] = Field(
        default_factory=list
    )

    explanation: str = ""


# ============================================================
# RAC FINDING
# ============================================================

class RACFinding(BaseModel):
    """
    Result produced by the Root Cause Analysis Agent.
    """

    incident_type: str = (
        "No Current Incident Detected"
    )

    component: str = "Unknown"

    severity: str = "NONE"

    confidence: str = "LOW"

    root_cause: str = ""

    summary: str = ""

    technical_explanation: str = ""

    business_impact: str = ""

    recovery_actions: list[str] = Field(
        default_factory=list
    )

    verification_actions: list[str] = Field(
        default_factory=list
    )

    preventive_actions: list[str] = Field(
        default_factory=list
    )

    missing_evidence: list[str] = Field(
        default_factory=list
    )


# ============================================================
# GITHUB PULL REQUEST
# ============================================================

class GitHubPullRequest(BaseModel):
    """
    Represents a GitHub pull request related to an incident.
    """

    number: int

    title: str = ""

    url: str | None = None

    state: str | None = None

    merged_at: str | None = None

    user: str | None = None

    changed_files: list[str] = Field(
        default_factory=list
    )


# ============================================================
# GITHUB COMMIT
# ============================================================

class GitHubCommit(BaseModel):
    """
    Represents a GitHub commit related to an incident.
    """

    repository: str

    sha: str

    message: str = ""

    author: str | None = None

    author_email: str | None = None

    timestamp: str | None = None

    url: str | None = None

    pull_requests: list[
        GitHubPullRequest
    ] = Field(
        default_factory=list
    )

    changed_files: list[str] = Field(
        default_factory=list
    )

    change_before_incident_minutes: float | None = None


# ============================================================
# GITHUB SUMMARY
# ============================================================

class GitHubSummary(BaseModel):
    """
    Aggregated GitHub evidence for the incident report.
    """

    recent_changes_detected: bool = False

    commit_count: int = 0

    pull_request_count: int = 0

    most_relevant_commit: GitHubCommit | None = None

    most_relevant_pr: GitHubPullRequest | None = None

    changed_files: list[str] = Field(
        default_factory=list
    )

    change_before_incident_minutes: float | None = None

    correlation: str = "NONE"

    explanation: str = ""


# ============================================================
# INCIDENT REPORT
# ============================================================

class IncidentReport(BaseModel):
    """
    Final report generated by ReportAgent.
    """

    # --------------------------------------------------------
    # Incident identity
    # --------------------------------------------------------

    incident_id: str

    generated_at: str

    status: str

    incident_type: str

    component: str

    severity: str

    confidence: str

    incident_timestamp: str

    # --------------------------------------------------------
    # ACTUAL ERROR
    # --------------------------------------------------------

    error_type: str | None = None

    error_message: str | None = None

    error_file: str | None = None

    error_line: int | None = None

    error_function: str | None = None

    error_code: str | None = None

    error_location: str | None = None

    error_layer: str | None = None

    error_endpoint: str | None = None

    # --------------------------------------------------------
    # COMPLETE RAW ERROR
    # --------------------------------------------------------

    raw_error: str | None = None

    # --------------------------------------------------------
    # Evidence
    # --------------------------------------------------------

    evidence: list[RawEvidence] = Field(
        default_factory=list
    )

    supporting_findings: list[RawEvidence] = Field(
        default_factory=list
    )

    # --------------------------------------------------------
    # GitHub
    # --------------------------------------------------------

    github: GitHubSummary | None = None

    # --------------------------------------------------------
    # RCA
    # --------------------------------------------------------

    root_cause: str = ""

    summary: str = ""

    technical_explanation: str = ""

    business_impact: str = ""

    # --------------------------------------------------------
    # Recovery
    # --------------------------------------------------------

    recovery_actions: list[str] = Field(
        default_factory=list
    )

    verification_actions: list[str] = Field(
        default_factory=list
    )

    preventive_actions: list[str] = Field(
        default_factory=list
    )

    # --------------------------------------------------------
    # Missing evidence
    # --------------------------------------------------------

    missing_evidence: list[str] = Field(
        default_factory=list
    )

    # --------------------------------------------------------
    # Agent outputs
    # --------------------------------------------------------

    agent_results: dict[str, Any] = Field(
        default_factory=dict
    )