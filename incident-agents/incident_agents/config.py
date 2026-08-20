


from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


load_dotenv()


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


@dataclass(frozen=True)
class AgentConfig:

    # ========================================================
    # INCIDENT
    # ========================================================

    lookback_seconds: int = _get_int(
        "INCIDENT_LOOKBACK_SECONDS",
        600,
    )

    lookahead_seconds: int = _get_int(
        "INCIDENT_LOOKAHEAD_SECONDS",
        30,
    )

    correlation_seconds: int = _get_int(
        "INCIDENT_CORRELATION_SECONDS",
        120,
    )

    max_evidence: int = _get_int(
        "INCIDENT_MAX_EVIDENCE",
        200,
    )

    # ========================================================
    # REPORT
    # ========================================================

    report_dir: str = os.getenv(
        "INCIDENT_REPORT_DIR",
        "reports",
    )

    # ========================================================
    # LOKI
    # ========================================================

    loki_url: str = os.getenv(
        "LOKI_URL",
        "http://localhost:3100",
    )

    loki_limit: int = _get_int(
        "LOKI_LIMIT",
        500,
    )

    # ========================================================
    # PROMETHEUS
    # ========================================================

    prometheus_url: str = os.getenv(
        "PROMETHEUS_URL",
        "http://localhost:9090",
    )

    # ========================================================
    # LLM
    # ========================================================

    llm_enabled: bool = _get_bool(
        "INCIDENT_LLM_ENABLED",
        True,
    )

    llm_model: str = os.getenv(
        "INCIDENT_LLM_MODEL",
        "google:gemini-2.5-flash",
    )

    gemini_api_key: str | None = os.getenv(
        "GEMINI_API_KEY"
    )

    # ========================================================
    # GITHUB
    # ========================================================

    github_token: str | None = os.getenv(
        "GITHUB_TOKEN"
    )

    github_repository: str | None = os.getenv(
        "GITHUB_REPOSITORY"
    )

    github_lookback_minutes: int = _get_int(
        "GITHUB_LOOKBACK_MINUTES",
        60,
    )

    github_enabled: bool = _get_bool(
        "GITHUB_ENABLED",
        True,
    )

    github_api_url: str = os.getenv(
        "GITHUB_API_URL",
        "https://api.github.com",
    )


config = AgentConfig()


def get_github_token() -> str | None:
    return config.github_token


def get_github_repository() -> str | None:
    return config.github_repository


def get_github_lookback_minutes() -> int:
    return config.github_lookback_minutes


def is_github_enabled() -> bool:

    return (
        config.github_enabled
        and config.github_token is not None
        and config.github_repository is not None
    )