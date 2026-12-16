"""Controlled execution adapters for approved recovery actions.

An action is only ever executed when all of these hold:

1. A human approved the exact action set (checked by the approval workflow).
2. The action is marked ``executable`` and has an ``action_type``.
3. An adapter for that ``action_type`` is enabled in
   ``INCIDENT_EXECUTION_ADAPTERS``.

``MANUAL`` actions are never executed; they remain instructions for people.

Enable adapters with a comma-separated list. Built-in names:

- ``http_health_check`` — read-only HTTP GET against hosts listed in
  ``INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS``.

Third-party adapters are referenced as ``package.module:ClassName``. The class
must provide ``action_type``, ``execute(action)`` and ``verify(action, execution)``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib
from typing import Any, Protocol
from urllib.parse import urlparse

import requests

from incident_agents.config import AgentConfig
from incident_agents.models import IncidentEvent

HTTP_HEALTH_CHECK = "HTTP_HEALTH_CHECK"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class ActionOutcome:
    success: bool
    details: list[str] = field(default_factory=list)


class ExecutionAdapter(Protocol):
    action_type: str

    def execute(self, action: dict[str, Any]) -> ActionOutcome: ...

    def verify(self, action: dict[str, Any], execution: dict[str, Any]) -> ActionOutcome: ...


def _allowed_hosts(config: AgentConfig) -> set[str]:
    return {
        host.strip().lower()
        for host in config.health_check_allowed_hosts.split(",")
        if host.strip()
    }


class HttpHealthCheckAdapter:
    """Read-only GET request that confirms a service responds as expected."""

    action_type = HTTP_HEALTH_CHECK

    def __init__(self, config: AgentConfig | None = None) -> None:
        self.config = config or AgentConfig()

    def validate_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Health check URL must be an absolute http(s) URL")
        if parsed.hostname.lower() not in _allowed_hosts(self.config):
            raise PermissionError(
                f"Health check host '{parsed.hostname}' is not in INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS"
            )

    def _check(self, action: dict[str, Any]) -> ActionOutcome:
        parameters = action.get("parameters") or {}
        url = str(parameters.get("url") or "")
        expected = int(parameters.get("expected_status") or 200)
        timeout = float(parameters.get("timeout_seconds") or 5)
        try:
            self.validate_url(url)
            response = requests.get(url, timeout=timeout, allow_redirects=False)
        except (ValueError, PermissionError, requests.RequestException) as exc:
            return ActionOutcome(False, [f"GET {url} failed: {exc}"])
        ok = response.status_code == expected
        return ActionOutcome(
            ok,
            [f"GET {url} returned HTTP {response.status_code} (expected {expected})"],
        )

    def execute(self, action: dict[str, Any]) -> ActionOutcome:
        return self._check(action)

    def verify(self, action: dict[str, Any], execution: dict[str, Any]) -> ActionOutcome:
        return self._check(action)


_BUILT_IN = {"http_health_check": HttpHealthCheckAdapter}


def load_adapters(config: AgentConfig | None = None) -> dict[str, ExecutionAdapter]:
    settings = config or AgentConfig()
    adapters: dict[str, ExecutionAdapter] = {}
    for name in (value.strip() for value in settings.execution_adapters.split(",")):
        if not name:
            continue
        if name in _BUILT_IN:
            adapter = _BUILT_IN[name](settings)
        else:
            module_name, _, class_name = name.partition(":")
            if not class_name:
                raise ValueError(f"Execution adapter must be 'module:Class' or a built-in name: {name}")
            adapter_class = getattr(importlib.import_module(module_name), class_name)
            try:
                adapter = adapter_class(settings)
            except TypeError:
                adapter = adapter_class()
        adapters[str(adapter.action_type).upper()] = adapter
    return adapters


def health_check_action(
    event: IncidentEvent,
    config: AgentConfig | None = None,
) -> dict[str, Any] | None:
    """Executable verification action from ``metadata.health_check_url``, when allowed."""
    settings = config or AgentConfig()
    url = str((event.metadata or {}).get("health_check_url") or "").strip()
    if not url:
        return None
    adapter = load_adapters(settings).get(HTTP_HEALTH_CHECK)
    if not isinstance(adapter, HttpHealthCheckAdapter):
        return None
    try:
        adapter.validate_url(url)
    except (ValueError, PermissionError):
        return None
    return {
        "action_id": "action-health-check",
        "title": "Confirm the service health check passes",
        "description": f"Send a read-only GET request to {url} and expect HTTP 200.",
        "risk": "LOW",
        "action_type": HTTP_HEALTH_CHECK,
        "executable": True,
        "parameters": {"url": url, "expected_status": 200},
    }


def execute_actions(
    actions: list[dict[str, Any]],
    config: AgentConfig | None = None,
) -> list[dict[str, Any]]:
    """Run executable approved actions through their adapters."""
    adapters = load_adapters(config)
    executed: list[dict[str, Any]] = []
    for action in actions:
        action_type = str(action.get("action_type") or "MANUAL").upper()
        adapter = adapters.get(action_type)
        if not action.get("executable") or action_type == "MANUAL" or adapter is None:
            continue
        started = _now()
        try:
            outcome = adapter.execute(action)
        except Exception as exc:
            outcome = ActionOutcome(False, [str(exc)])
        executed.append(
            {
                "action_id": action.get("action_id"),
                "action_type": action_type,
                "parameters": action.get("parameters") or {},
                "status": "SUCCESS" if outcome.success else "FAILED",
                "started_at": started,
                "completed_at": _now(),
                "error": None if outcome.success else "; ".join(outcome.details),
                "details": outcome.details,
            }
        )
    return executed


def verify_actions(
    executed: list[dict[str, Any]],
    config: AgentConfig | None = None,
) -> dict[str, Any]:
    adapters = load_adapters(config)
    details: list[str] = []
    success = bool(executed)
    for item in executed:
        adapter = adapters.get(str(item.get("action_type") or "").upper())
        if adapter is None:
            success = False
            details.append(f"No verification adapter for {item.get('action_type')}")
            continue
        try:
            outcome = adapter.verify(item, item)
        except Exception as exc:
            outcome = ActionOutcome(False, [str(exc)])
        success = success and outcome.success
        details.extend(outcome.details)
    return {
        "status": "SUCCESS" if success else "VERIFICATION_FAILED",
        "verified_at": _now() if success else None,
        "details": details,
    }
