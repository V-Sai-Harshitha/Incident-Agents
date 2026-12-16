from __future__ import annotations

import os

import pytest

_ISOLATED_PREFIXES = (
    "MCP_",
    "INCIDENT_",
    "TEMPORAL_",
    "GITHUB_",
    "LOKI_",
    "PROMETHEUS_",
    "TRACE_",
    "OPERATOR_",
)


@pytest.fixture(autouse=True)
def isolated_platform_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests independent of the developer's shell and deployment settings."""
    for name in list(os.environ):
        if name.startswith(_ISOLATED_PREFIXES):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")
    monkeypatch.setenv("GITHUB_ENABLED", "false")
