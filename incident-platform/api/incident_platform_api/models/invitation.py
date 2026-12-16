"""Admin-issued invitation for a new portal operator.

An admin enters the operator's email and role; the platform emails a
single-use link. The account is created only when the recipient opens the
link and chooses their own name and password — no password or shared invite
code ever passes through a person. Only the SHA-256 hash of the link is
stored.
"""

from sqlalchemy import Column, DateTime, Integer, String

from incident_platform_api.core.database import Base


class OperatorInvitation(Base):
    __tablename__ = "operator_invitations"

    id = Column(String(32), primary_key=True)
    email = Column(String(320), nullable=False, index=True)
    role = Column(String(20), nullable=False)
    token_hash = Column(String(64), nullable=True, unique=True, index=True)
    invited_by = Column(String(320), nullable=False)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    accepted_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    user_id = Column(Integer, nullable=True)
