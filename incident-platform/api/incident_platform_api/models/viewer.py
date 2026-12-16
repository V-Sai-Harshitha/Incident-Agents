"""Read-only access for external application owners (``/my-incidents``).

People sign in with a single-use emailed link; no password exists. A session
is bound to an email address, not to an application: the applications it may
read are resolved live on every request (approved, verified, still active), so
deactivating an application cuts off its viewers immediately.

Both tables store SHA-256 hashes only. Raw link and session values exist only
in the email and in the browser tab.
"""

from sqlalchemy import Column, DateTime, Integer, String
from sqlalchemy.sql import func

from incident_platform_api.core.database import Base


class ViewerSignInLink(Base):
    __tablename__ = "viewer_sign_in_links"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(320), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)


class ViewerSession(Base):
    __tablename__ = "viewer_sessions"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(320), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
