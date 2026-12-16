from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.sql import func

from incident_platform_api.core.database import Base


class IncidentAnalysis(Base):
    __tablename__ = "incident_analyses"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(120), unique=True, nullable=False, index=True)
    incident_timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    environment = Column(String(80), nullable=False, default="unknown")
    source = Column(String(120), nullable=False, default="enterprise-application")
    application_id = Column(String(120), nullable=True, index=True)
    component = Column(String(200), nullable=True, index=True)
    incident_type = Column(String(200), nullable=False, default="unknown")
    severity = Column(String(40), nullable=False, default="UNKNOWN")
    message = Column(Text, nullable=False)
    operation = Column(String(300), nullable=True)
    status = Column(String(40), nullable=False, default="NEW", index=True)
    incident_metadata = Column("metadata", JSON, nullable=False, default=dict)
    evidence = Column(JSON, nullable=False, default=list)
    logql = Column(Text, nullable=True)
    promql_queries = Column(JSON, nullable=False, default=list)
    report = Column(JSON, nullable=True)
    workflow_id = Column(String(200), nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class IncidentApproval(Base):
    __tablename__ = "incident_approvals"
    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "action_set_version",
            "action_set_hash",
            name="uq_incident_approval_action_set",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    approval_id = Column(String(240), unique=True, nullable=False, index=True)
    incident_id = Column(
        String(120),
        ForeignKey("incident_analyses.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    workflow_id = Column(String(240), nullable=False, index=True)
    action_set_version = Column(Integer, nullable=False)
    action_set_hash = Column(String(64), nullable=False)
    status = Column(String(40), nullable=False, default="PENDING_APPROVAL", index=True)
    recommended_actions = Column(JSON, nullable=False, default=list)
    approved_actions = Column(JSON, nullable=False, default=list)
    requested_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decided_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    decided_by = Column(String(320), nullable=True)
    rejection_reason = Column(Text, nullable=True)
    signal_status = Column(String(40), nullable=False, default="PENDING")
    execution_status = Column(String(40), nullable=True)
    verification_status = Column(String(40), nullable=True)
    audit_events = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
