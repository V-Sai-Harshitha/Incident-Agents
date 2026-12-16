from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EnterpriseIncidentCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    incident_id: str | None = None
    incident_timestamp: datetime = Field(default_factory=utc_now)
    environment: str = "unknown"
    source: str = "enterprise-application"
    component: str | None = None
    incident_type: str = "unknown"
    severity: str = "UNKNOWN"
    message: str
    operation: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    user_context: dict[str, Any] = Field(default_factory=dict)
    request_context: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    request_id: str | None = None
    trace_id: str | None = None
    correlation_id: str | None = None
    page: str | None = None
    url: str | None = None
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    logql: str | None = None
    promql_queries: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def normalize_aliases(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        result = dict(value)
        for target, alias in (
            ("incident_timestamp", "timestamp"),
            ("component", "service"),
            ("message", "error"),
            ("operation", "request"),
        ):
            if target not in result and alias in result:
                result[target] = result[alias]
        return result


class IncidentAnalyzeRequest(BaseModel):
    evidence: list[dict[str, Any]] | None = None
    logql: str | None = None
    promql_queries: list[str] | None = None
    include_github: bool = False
    github_window_minutes: int | None = Field(default=None, ge=1, le=10080)
    github_max_commits: int = Field(default=20, ge=1, le=100)


class RecoveryDecisionRequest(BaseModel):
    approval_id: str = Field(
        min_length=1,
        max_length=240,
        description="Immutable approval checkpoint shown in the incident dashboard",
    )
    action_set_version: int = Field(
        ge=1,
        description="Version of the exact reviewed recovery action set",
    )
    action_set_hash: str = Field(
        min_length=64,
        max_length=64,
        description="SHA-256 hash of the exact reviewed recovery action set",
    )
    approved_action_ids: list[str] | None = Field(
        default=None,
        description="Exact ordered action IDs approved; required for approval",
    )
    reason: str | None = Field(
        default=None,
        max_length=2000,
        description="Decision reason; required when rejecting recovery",
    )


class IncidentApprovalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    approval_id: str
    incident_id: str
    workflow_id: str
    action_set_version: int
    action_set_hash: str
    status: str
    recommended_actions: list[dict[str, Any]]
    approved_actions: list[str]
    requested_at: datetime
    expires_at: datetime
    decided_at: datetime | None
    decided_by: str | None
    rejection_reason: str | None
    signal_status: str
    execution_status: str | None
    verification_status: str | None
    audit_events: list[dict[str, Any]]


class RecoveryDecisionResponse(BaseModel):
    incident_id: str
    status: str
    approval_status: str
    approval: IncidentApprovalResponse


class EnterpriseIncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    incident_timestamp: datetime
    environment: str
    source: str
    component: str | None
    incident_type: str
    category: str = "Backend"
    incident_date: str = ""
    severity: str
    message: str
    operation: str | None
    status: str
    metadata: dict[str, Any] = Field(validation_alias="incident_metadata")
    evidence: list[dict[str, Any]]
    report: dict[str, Any] | None
    workflow_id: str | None
    approval: IncidentApprovalResponse | None = None
    error: str | None
    created_at: datetime
    updated_at: datetime


class FrontendTelemetryEvent(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="allow")

    event_id: str | None = None
    timestamp: datetime = Field(default_factory=utc_now)
    source: str = "frontend"
    event_type: str
    application: str
    environment: str = "unknown"
    component: str | None = None
    severity: str = "HIGH"
    message: str
    exception_name: str | None = None
    stack: str | None = None
    component_stack: str | None = None
    file: str | None = None
    line: int | None = None
    column: int | None = None
    function: str | None = None
    code: str | None = None
    url: str | None = None
    route: str | None = None
    operation: str | None = None
    duration_ms: float | None = None
    http_status: int | None = None
    release: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    user_context: dict[str, Any] = Field(default_factory=dict)
    request_context: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    request_id: str | None = None
    trace_id: str | None = None
    correlation_id: str | None = None
    page: str | None = None
    url: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_aliases(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        result = dict(value)
        for target, alias in (
            ("component", "service"),
            ("exception_name", "name"),
            ("file", "filename"),
            ("operation", "method"),
            ("http_status", "status"),
        ):
            if target not in result and alias in result:
                result[target] = result[alias]
        return result


class FrontendTelemetryResponse(BaseModel):
    incident: EnterpriseIncidentResponse
    analyzed: bool


class RuntimeFailureRequest(BaseModel):
    service: str
    environment: str = "test"
    message: str
    operation: str = "runtime-failure-demo"
    metadata: dict[str, Any] = Field(default_factory=dict)
