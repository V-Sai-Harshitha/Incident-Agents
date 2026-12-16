"""Shared access to the platform database used by the report store and the
application registry (MCP server, worker, and operator API)."""

from __future__ import annotations

import os
import threading
from typing import Any

from incident_agents.config import AgentConfig

_ENGINES: dict[str, Any] = {}
_LOCK = threading.Lock()


def platform_database_url(config: AgentConfig | None = None) -> str | None:
    """SQLAlchemy URL of the platform database, or ``None`` when files are used.

    Enabled by ``INCIDENT_REPORT_DATABASE_URL`` or ``INCIDENT_REPORT_STORE=mysql``
    (which builds the URL from the ``MYSQL_*`` settings).
    """
    settings = config or AgentConfig()
    if settings.report_database_url:
        return settings.report_database_url
    if os.getenv("INCIDENT_REPORT_STORE", "file").strip().lower() not in {"mysql", "sql"}:
        return None
    from sqlalchemy.engine import URL

    return URL.create(
        "mysql+pymysql",
        username=os.getenv("MYSQL_USER", "incident_app"),
        password=os.getenv("MYSQL_PASSWORD", ""),
        host=os.getenv("MYSQL_HOST", "mysql"),
        port=int(os.getenv("MYSQL_PORT", "3306")),
        database=os.getenv("MYSQL_DATABASE", "incident_platform"),
    ).render_as_string(hide_password=False)


def shared_engine(url: str):
    """One pooled engine per URL for the whole process."""
    from sqlalchemy import create_engine

    with _LOCK:
        engine = _ENGINES.get(url)
        if engine is None:
            engine = create_engine(url, pool_pre_ping=True, future=True)
            _ENGINES[url] = engine
        return engine
