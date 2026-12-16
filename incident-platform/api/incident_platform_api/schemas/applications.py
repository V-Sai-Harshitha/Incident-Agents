from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Permission = Literal["incidents:submit", "incidents:read", "incidents:status", "logs:write"]

TOKEN_WARNING = (
    "Copy this token now and store it in a secret manager. It is shown only once and "
    "cannot be retrieved again; if it is lost, issue a new token and revoke this one."
)


class TokenView(BaseModel):
    id: str
    name: str
    token_prefix: str
    status: Literal["active", "expired", "revoked"]
    created_by: str | None = None
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    last_used_at: datetime | None = None


class ApplicationView(BaseModel):
    id: str
    name: str
    description: str | None = None
    incident_id_prefix: str
    permissions: list[str]
    status: Literal["active", "inactive"]
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime
    deactivated_at: datetime | None = None
    tokens: list[TokenView] = Field(default_factory=list)
    active_token_count: int = 0


class IssuedToken(BaseModel):
    """Raw bearer token, returned exactly once."""

    token: str
    token_type: Literal["bearer"] = "bearer"
    token_details: TokenView
    warning: str = TOKEN_WARNING


class ApplicationCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    permissions: list[Permission] | None = None
    incident_id_prefix: str | None = Field(default=None, max_length=64)
    token_name: str | None = Field(default=None, max_length=120)
    token_expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class ApplicationCreatedResponse(BaseModel):
    application: ApplicationView
    credentials: IssuedToken
    mcp_url_hint: str = "https://<incident-domain>/mcp"


class ApplicationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    permissions: list[Permission] | None = None


class TokenCreateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class TokenRotateRequest(BaseModel):
    grace_hours: int = Field(default=24, ge=0, le=720)
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class TokenRotatedResponse(BaseModel):
    credentials: IssuedToken
    previous_token: TokenView


RequestStatus = Literal["pending", "approved", "rejected", "cancelled"]


class AccessRequestCreate(BaseModel):
    """What an application team asks for. Never carries or yields a token."""

    application_name: str = Field(min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    owning_team: str | None = Field(default=None, max_length=160)
    contact: str | None = Field(default=None, max_length=320)
    environment: Literal["dev", "staging", "prod"] | None = None
    permissions: list[Permission] | None = None
    incident_id_prefix: str | None = Field(default=None, max_length=64)
    access_days: int | None = Field(default=90, ge=1, le=3650)


class AccessRequestView(BaseModel):
    id: str
    application_name: str
    description: str | None = None
    owning_team: str | None = None
    contact: str | None = None
    environment: str | None = None
    permissions: list[str]
    incident_id_prefix: str | None = None
    access_days: int | None = None
    status: RequestStatus
    requested_by: str
    requested_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_reason: str | None = None
    application_id: str | None = None
    channel: str = "portal"
    email: str | None = None
    email_verified: bool = False
    verification_pending: bool = False
    retrieval_issued: bool = False
    retrieval_expires_at: datetime | None = None
    retrieved_at: datetime | None = None


class AccessRequestApprove(BaseModel):
    """Admin may adjust the requested values before registering."""

    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    permissions: list[Permission] | None = None
    incident_id_prefix: str | None = Field(default=None, max_length=64)
    token_expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    note: str | None = Field(default=None, max_length=1000)


class AccessRequestReject(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


class CredentialDelivery(BaseModel):
    channel: Literal["email_link"] = "email_link"
    email: str
    email_sent: bool
    link_expires_at: str
    note: str
    dev_retrieval_link: str | None = None


class AccessRequestApprovedResponse(BaseModel):
    """Portal requests yield the token to the admin; public requests yield
    delivery metadata instead — the token is issued at retrieval time."""

    request: AccessRequestView
    application: ApplicationView
    credentials: IssuedToken | None = None
    delivery: CredentialDelivery | None = None
    mcp_url_hint: str = "https://<incident-domain>/mcp"
