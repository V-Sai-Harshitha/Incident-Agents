"""GitHub integration: commit evidence for incidents and incidents from GitHub events.

Repository resolution
    Each application can register its own ``github_repository`` (and optionally
    ``github_token``) in the JSON application registry. Otherwise the global
    ``GITHUB_REPOSITORY`` / ``GITHUB_TOKEN`` are used. Nothing is collected
    unless ``GITHUB_ENABLED=true``.

Incidents from GitHub
    ``/github/webhook`` on the MCP server receives GitHub webhooks signed with
    ``X-Hub-Signature-256``. Failed GitHub Actions runs (``workflow_run``) and
    failed deployments (``deployment_status``) become incidents; the failed jobs,
    failed steps, and the end of each failed job's log are attached as evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import os
import re
from typing import Any

import requests

from incident_agents.adapters.github import GitHubEvidenceAdapter
from incident_agents.app_identity import (
    ApplicationIdentity,
    find_application,
    find_application_by_repository,
)
from incident_agents.config import AgentConfig
from incident_agents.models import IncidentEvent, RawEvidence

_FAILED_RUN_CONCLUSIONS = {"failure", "timed_out", "startup_failure"}
_FAILED_DEPLOYMENT_STATES = {"failure", "error"}
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SECRET = re.compile(r"(?i)(password|secret|token|api[_-]?key|credential|authorization)(\s*[:=]\s*)([^\s,;]+)")
_LOG_TAIL_LINES = 150
_LOG_MAX_CHARS = 12000


@dataclass(frozen=True)
class GitHubTarget:
    repository: str
    token: str
    api_url: str


def resolve_target(
    application_id: str | None,
    config: AgentConfig | None = None,
) -> GitHubTarget | None:
    """Repository and token to use for an application, or ``None`` when not configured."""
    settings = config or AgentConfig()
    if not settings.github_enabled:
        return None
    application = find_application(application_id)
    repository = (application.github_repository if application else None) or settings.github_repository
    token = (application.github_token if application else None) or settings.github_token
    if not repository or not token:
        return None
    return GitHubTarget(repository=repository, token=token, api_url=settings.github_api_url)


def collect_commit_evidence(
    event: IncidentEvent,
    existing: list[RawEvidence],
    config: AgentConfig | None = None,
    *,
    adapter_class: type[GitHubEvidenceAdapter] = GitHubEvidenceAdapter,
) -> list[RawEvidence]:
    """Recent commits and pull requests for the event's application.

    Skipped when GitHub is not configured or the caller already supplied GitHub
    code-change evidence. Failures become a ``collector_error`` item instead of
    breaking the analysis.
    """
    settings = config or AgentConfig()
    if any(item.source == "github" and item.kind == "code_change" for item in existing):
        return []
    target = resolve_target((event.metadata or {}).get("application_id"), settings)
    if target is None:
        return []
    try:
        adapter = adapter_class(
            repository=target.repository,
            token=target.token,
            api_url=target.api_url,
        )
        return adapter.collect(
            incident=event,
            window_minutes=settings.github_lookback_minutes,
        )
    except Exception as exc:
        return [
            RawEvidence(
                source="github",
                timestamp=event.incident_timestamp,
                message=f"GitHub evidence collection failed: {exc}",
                component="github",
                kind="collector_error",
                metadata={"collector": "github", "collector_error": str(exc), "repository": target.repository},
            )
        ]


# ============================================================
# WEBHOOKS
# ============================================================


class GitHubWebhookError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _secret_for(application: ApplicationIdentity | None) -> str:
    return (
        (application.github_webhook_secret if application else None)
        or os.getenv("GITHUB_WEBHOOK_SECRET", "")
    ).strip()


def verify_signature(secret: str, body: bytes, signature: str | None) -> bool:
    if not secret or not signature:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


def _owner_for_repository(repository: str) -> tuple[str, str]:
    """(application_id, incident_id_prefix) that owns incidents for a repository."""
    application = find_application_by_repository(repository)
    if application is not None:
        return application.id, application.incident_id_prefix or "INC-GitHub-"
    if repository.lower() == (os.getenv("GITHUB_REPOSITORY") or "").strip().lower():
        return "platform-operator", "INC-GitHub-"
    raise GitHubWebhookError(404, f"Repository {repository} is not registered with the Incident Platform")


def _safe(value: Any) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "")).strip("-") or "0"


def _redact(text: str) -> str:
    return _SECRET.sub(r"\1\2<redacted>", _ANSI.sub("", text))


def _tail(text: str) -> str:
    lines = _redact(text).splitlines()[-_LOG_TAIL_LINES:]
    joined = "\n".join(lines)
    return joined[-_LOG_MAX_CHARS:]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_webhook(
    event_name: str,
    body: bytes,
    payload: dict[str, Any],
    signature: str | None,
) -> dict[str, Any] | None:
    """Validate a GitHub delivery and turn it into an incident skeleton.

    Returns ``None`` for events that are valid but do not describe a failure.
    Raises ``GitHubWebhookError`` for unsigned, forged, or unregistered deliveries.
    """
    repository = str(((payload.get("repository") or {}).get("full_name")) or "")
    if not repository:
        raise GitHubWebhookError(400, "Payload has no repository")
    application = find_application_by_repository(repository)
    secret = _secret_for(application)
    if not secret:
        raise GitHubWebhookError(503, "GitHub webhook secret is not configured")
    if not verify_signature(secret, body, signature):
        raise GitHubWebhookError(401, "Invalid GitHub webhook signature")
    if event_name == "ping":
        return None
    application_id, prefix = _owner_for_repository(repository)

    if event_name == "workflow_run":
        run = payload.get("workflow_run") or {}
        if payload.get("action") != "completed" or run.get("conclusion") not in _FAILED_RUN_CONCLUSIONS:
            return None
        timestamp = run.get("updated_at") or _now()
        workflow = run.get("name") or "workflow"
        return {
            "kind": "workflow_run",
            "repository": repository,
            "application_id": application_id,
            "run_id": run.get("id"),
            "event": {
                "incident_id": f"{prefix}{str(timestamp)[:10]}-gh-run-{_safe(run.get('id'))}-{_safe(run.get('run_attempt') or 1)}",
                "incident_timestamp": timestamp,
                "source": "github",
                "event_type": "github_workflow_failure",
                "component": workflow,
                "severity": "HIGH",
                "message": (
                    f"GitHub Actions workflow '{workflow}' failed (conclusion: {run.get('conclusion')}) "
                    f"on branch {run.get('head_branch')} at commit {str(run.get('head_sha') or '')[:12]}"
                ),
                "metadata": {
                    "application_id": application_id,
                    "category": "GitHub",
                    "github": {
                        "repository": repository,
                        "run_id": run.get("id"),
                        "run_attempt": run.get("run_attempt"),
                        "run_url": run.get("html_url"),
                        "workflow": workflow,
                        "trigger": run.get("event"),
                        "head_branch": run.get("head_branch"),
                        "head_sha": run.get("head_sha"),
                        "actor": (run.get("actor") or {}).get("login"),
                        "conclusion": run.get("conclusion"),
                    },
                    "error": {
                        "type": "GitHubWorkflowFailure",
                        "message": f"Workflow '{workflow}' concluded with {run.get('conclusion')}",
                        "endpoint": run.get("html_url"),
                        "layer": "ci",
                    },
                },
            },
        }

    if event_name == "deployment_status":
        status = payload.get("deployment_status") or {}
        deployment = payload.get("deployment") or {}
        if status.get("state") not in _FAILED_DEPLOYMENT_STATES:
            return None
        timestamp = status.get("updated_at") or status.get("created_at") or _now()
        environment = status.get("environment") or deployment.get("environment") or "deployment"
        return {
            "kind": "deployment_status",
            "repository": repository,
            "application_id": application_id,
            "event": {
                "incident_id": f"{prefix}{str(timestamp)[:10]}-gh-deploy-{_safe(deployment.get('id'))}-{_safe(status.get('id'))}",
                "incident_timestamp": timestamp,
                "source": "github",
                "event_type": "github_deployment_failure",
                "component": environment,
                "severity": "HIGH",
                "message": (
                    f"GitHub deployment to {environment} failed (state: {status.get('state')}) "
                    f"for commit {str(deployment.get('sha') or '')[:12]}: {status.get('description') or ''}".strip()
                ),
                "metadata": {
                    "application_id": application_id,
                    "category": "GitHub",
                    "github": {
                        "repository": repository,
                        "deployment_id": deployment.get("id"),
                        "environment": environment,
                        "ref": deployment.get("ref"),
                        "head_sha": deployment.get("sha"),
                        "state": status.get("state"),
                        "target_url": status.get("target_url"),
                        "log_url": status.get("log_url"),
                        "creator": (status.get("creator") or {}).get("login"),
                    },
                    "error": {
                        "type": "GitHubDeploymentFailure",
                        "message": status.get("description") or f"Deployment to {environment} {status.get('state')}",
                        "endpoint": status.get("log_url") or status.get("target_url"),
                        "layer": "deployment",
                    },
                },
            },
        }
    return None


def workflow_run_evidence(
    incident: dict[str, Any],
    config: AgentConfig | None = None,
    session: requests.Session | None = None,
) -> list[RawEvidence]:
    """Failed jobs, failed steps, and log tails for a failed workflow run."""
    event = incident["event"]
    github = event["metadata"]["github"]
    items = [
        RawEvidence(
            source="github",
            timestamp=event["incident_timestamp"],
            message=event["message"],
            component=event["component"],
            kind="workflow_run",
            metadata={**github, "error": event["metadata"]["error"]},
        )
    ]
    if incident.get("kind") != "workflow_run":
        if github.get("log_url") or github.get("target_url"):
            items[0].metadata["details_url"] = github.get("log_url") or github.get("target_url")
        return items
    target = resolve_target(incident.get("application_id"), config)
    if target is None:
        items[0].metadata["missing"] = "GitHub token not configured; job logs were not fetched"
        return items
    http = session or requests.Session()
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {target.token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    base = f"{target.api_url.rstrip('/')}/repos/{incident['repository']}"
    try:
        response = http.get(
            f"{base}/actions/runs/{incident['run_id']}/jobs",
            headers=headers,
            params={"filter": "latest", "per_page": 50},
            timeout=15,
        )
        response.raise_for_status()
        jobs = response.json().get("jobs") or []
    except Exception as exc:
        items.append(
            RawEvidence(
                source="github",
                timestamp=event["incident_timestamp"],
                message=f"Could not list workflow jobs: {exc}",
                component="github",
                kind="collector_error",
                metadata={"collector": "github", "collector_error": str(exc)},
            )
        )
        return items

    for job in jobs:
        if job.get("conclusion") not in _FAILED_RUN_CONCLUSIONS:
            continue
        failed_steps = [
            step.get("name")
            for step in job.get("steps") or []
            if step.get("conclusion") in _FAILED_RUN_CONCLUSIONS
        ]
        log_tail = ""
        try:
            log_response = http.get(
                f"{base}/actions/jobs/{job.get('id')}/logs",
                headers=headers,
                timeout=30,
                allow_redirects=True,
            )
            log_response.raise_for_status()
            log_tail = _tail(log_response.text)
        except Exception as exc:
            log_tail = f"(log unavailable: {exc})"
        error_line = next(
            (
                line.strip()
                for line in reversed(log_tail.splitlines())
                if re.search(r"(?i)\b(error|failed|exception|traceback)\b", line)
            ),
            None,
        )
        items.append(
            RawEvidence(
                source="github",
                timestamp=job.get("completed_at") or event["incident_timestamp"],
                message=(
                    f"Job '{job.get('name')}' failed"
                    + (f" at step(s): {', '.join(failed_steps)}" if failed_steps else "")
                    + (f". Last error line: {error_line}" if error_line else "")
                    + f"\n--- log tail ---\n{log_tail}"
                ),
                component=event["component"],
                kind="ci_log",
                metadata={
                    "job_id": job.get("id"),
                    "job_name": job.get("name"),
                    "job_url": job.get("html_url"),
                    "failed_steps": failed_steps,
                    "runner": job.get("runner_name"),
                    "error": {
                        "type": "GitHubJobFailure",
                        "message": error_line or f"Job '{job.get('name')}' failed",
                        "function": failed_steps[0] if failed_steps else job.get("name"),
                        "endpoint": job.get("html_url"),
                        "layer": "ci",
                    },
                },
            )
        )
    return items
