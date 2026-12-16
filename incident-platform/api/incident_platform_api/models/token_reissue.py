"""Self-service replacement of a lost or leaked application token.

An application owner signed in to ``/my-incidents`` asks for a new token. The
platform emails a single-use retrieval link to the verified request email; the
new token is created only when that link is revealed, exactly like first
onboarding. Environments listed in ``TOKEN_REISSUE_APPROVAL_ENVIRONMENTS``
wait for an admin first.

Statuses:
    awaiting_approval  waiting for an admin (approval environments only)
    link_sent          retrieval link emailed, not yet revealed
    completed          new token revealed; old tokens expired or revoked
    rejected           an admin refused it
    superseded         replaced by a newer request before it was used

Only the SHA-256 hash of the retrieval link is stored.
"""

from sqlalchemy import Column, DateTime, Integer, String, Text

from incident_platform_api.core.database import Base


class TokenReissueRequest(Base):
    __tablename__ = "mcp_token_reissues"

    id = Column(String(32), primary_key=True)
    application_id = Column(String(64), nullable=False, index=True)
    email = Column(String(320), nullable=False)
    reason = Column(String(16), nullable=False)
    status = Column(String(24), nullable=False, index=True)
    requester_ip = Column(String(64), nullable=True)
    requested_at = Column(DateTime, nullable=False, index=True)
    decided_by = Column(String(320), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    decision_reason = Column(Text, nullable=True)
    retrieval_token_hash = Column(String(64), nullable=True, unique=True, index=True)
    retrieval_expires_at = Column(DateTime, nullable=True)
    retrieved_at = Column(DateTime, nullable=True)
    new_token_prefix = Column(String(16), nullable=True)
    old_tokens_affected = Column(Integer, nullable=True)
