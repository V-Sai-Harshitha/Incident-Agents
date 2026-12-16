from __future__ import annotations

import os
from dataclasses import dataclass, field


def _get_bool(
    name: str,
    default: bool,
) -> bool:

    value = os.getenv(name)

    if value is None:
        return default

    return value.strip().lower() in {
        "true",
        "1",
        "yes",
        "y",
        "on",
    }


def _get_int(
    name: str,
    default: int,
) -> int:

    value = os.getenv(name)

    if value is None:
        return default

    try:
        return int(value)

    except ValueError:
        return default


def _env_str(name: str, default: str) -> str:
    return field(default_factory=lambda: os.getenv(name, default))


def _env_optional(name: str) -> str | None:
    return field(default_factory=lambda: os.getenv(name) or None)


def _env_int(name: str, default: int) -> int:
    return field(default_factory=lambda: _get_int(name, default))


def _env_bool(name: str, default: bool) -> bool:
    return field(default_factory=lambda: _get_bool(name, default))


@dataclass(frozen=True)
class AgentConfig:
    """Agent settings, read from the environment when the object is created."""

    # ========================================================
    # INCIDENT
    # ========================================================

    lookback_seconds: int = _env_int("INCIDENT_LOOKBACK_SECONDS", 600)

    lookahead_seconds: int = _env_int("INCIDENT_LOOKAHEAD_SECONDS", 30)

    correlation_seconds: int = _env_int("INCIDENT_CORRELATION_SECONDS", 120)

    max_evidence: int = _env_int("INCIDENT_MAX_EVIDENCE", 200)

    source_roots: str = _env_str("INCIDENT_SOURCE_ROOTS", "")

    source_max_files: int = _env_int("INCIDENT_SOURCE_MAX_FILES", 8)

    source_max_chars: int = _env_int("INCIDENT_SOURCE_MAX_CHARS", 12000)

    source_scan_max_files: int = _env_int("INCIDENT_SOURCE_SCAN_MAX_FILES", 1500)

    # ========================================================
    # REPORT
    # ========================================================

    report_dir: str = _env_str("INCIDENT_REPORT_DIR", "reports")

    report_database_url: str | None = _env_optional("INCIDENT_REPORT_DATABASE_URL")

    report_json_backup: bool = _env_bool("INCIDENT_REPORT_JSON_BACKUP", True)

    deduplicate_window_seconds: int = _env_int("INCIDENT_DEDUPLICATE_WINDOW_SECONDS", 300)

    # ========================================================
    # LOKI
    # ========================================================

    loki_url: str = _env_str("LOKI_URL", "http://localhost:3100")

    loki_limit: int = _env_int("LOKI_LIMIT", 500)

    # ========================================================
    # PROMETHEUS
    # ========================================================

    prometheus_url: str = _env_str("PROMETHEUS_URL", "http://localhost:9090")

    # ========================================================
    # TRACES (OpenTelemetry / OTLP JSON)
    # ========================================================

    trace_query_url: str | None = _env_optional("TRACE_QUERY_URL")

    trace_query_timeout_seconds: int = _env_int("TRACE_QUERY_TIMEOUT_SECONDS", 10)

    # ========================================================
    # LLM
    # ========================================================

    llm_enabled: bool = _env_bool("INCIDENT_LLM_ENABLED", True)

    llm_model: str = _env_str("INCIDENT_LLM_MODEL", "google:gemini-2.5-flash")

    gemini_api_key: str | None = _env_optional("GEMINI_API_KEY")

    openai_api_key: str | None = _env_optional("OPENAI_API_KEY")

    # ========================================================
    # GITHUB
    # ========================================================

    github_token: str | None = _env_optional("GITHUB_TOKEN")

    github_repository: str | None = _env_optional("GITHUB_REPOSITORY")

    github_lookback_minutes: int = _env_int("GITHUB_LOOKBACK_MINUTES", 60)

    github_enabled: bool = _env_bool("GITHUB_ENABLED", True)

    github_api_url: str = _env_str("GITHUB_API_URL", "https://api.github.com")

    # ========================================================
    # RECOVERY EXECUTION
    # ========================================================

    execution_adapters: str = _env_str("INCIDENT_EXECUTION_ADAPTERS", "")

    health_check_allowed_hosts: str = _env_str("INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS", "")


def get_github_token() -> str | None:
    return AgentConfig().github_token


def get_github_repository() -> str | None:
    return AgentConfig().github_repository


def get_github_lookback_minutes() -> int:
    return AgentConfig().github_lookback_minutes


def is_github_enabled() -> bool:
    config = AgentConfig()
    return (
        config.github_enabled
        and config.github_token is not None
        and config.github_repository is not None
    )
