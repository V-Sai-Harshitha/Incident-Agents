"""Plain HTTP routes served next to the MCP endpoint.

- ``GET /metrics``: Prometheus metrics (internal only; never routed by the gateway).
- ``POST /v1/logs``: application log ingestion, authenticated with the MCP token.
- ``POST /github/webhook``: GitHub deliveries, authenticated by ``X-Hub-Signature-256``.
"""

from __future__ import annotations

import asyncio
import json
import logging

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from incident_agents.app_identity import ApplicationAccessError, ApplicationAuthError, require_permission
from incident_agents.config import AgentConfig
from incident_agents.github_evidence import GitHubWebhookError, parse_webhook, workflow_run_evidence
from incident_agents.log_ingest import LogIngestError, build_push_payload, push_to_loki
from incident_agents.metrics import GITHUB_EVENTS, LOGS_INGESTED, latest

logger = logging.getLogger(__name__)
MAX_BODY_BYTES = 2 * 1024 * 1024
_background: set[asyncio.Task] = set()


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise ValueError("Request body too large")
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("Request body too large")
    return body


async def metrics_endpoint(request: Request) -> Response:
    body, content_type = latest()
    return Response(body, media_type=content_type)


async def ingest_logs(request: Request) -> JSONResponse:
    try:
        application = require_permission("logs:write")
    except ApplicationAuthError:
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    except ApplicationAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    try:
        body = json.loads(await _read_body(request) or b"{}")
        payload, count = build_push_payload(application.id, body)
    except (ValueError, json.JSONDecodeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    try:
        await asyncio.to_thread(push_to_loki, payload, AgentConfig().loki_url)
    except Exception:
        logger.exception("Loki push failed")
        return JSONResponse({"error": "Log storage is unavailable"}, status_code=503)
    LOGS_INGESTED.labels(application=application.id).inc(count)
    return JSONResponse({"accepted": count}, status_code=202)


async def _start_github_incident(incident: dict) -> None:
    from incident_agents.temporal.client import submit_incident

    try:
        evidence = await asyncio.to_thread(workflow_run_evidence, incident, AgentConfig())
        await submit_incident(
            {
                "event": incident["event"],
                "evidence": {
                    "items": [item.model_dump() for item in evidence],
                    "source_health": {"github": "webhook"},
                },
            }
        )
    except Exception as exc:
        if "already" in str(exc).lower():
            return  # Redelivery of an event that already has a workflow.
        logger.exception("Could not start incident from GitHub webhook")


async def github_webhook(request: Request) -> JSONResponse:
    event_name = request.headers.get("x-github-event", "")
    try:
        body = await _read_body(request)
        payload = json.loads(body or b"{}")
        incident = parse_webhook(
            event_name,
            body,
            payload if isinstance(payload, dict) else {},
            request.headers.get("x-hub-signature-256"),
        )
    except GitHubWebhookError as exc:
        GITHUB_EVENTS.labels(event=event_name or "unknown", outcome="rejected").inc()
        return JSONResponse({"error": str(exc)}, status_code=exc.status)
    except (ValueError, json.JSONDecodeError) as exc:
        GITHUB_EVENTS.labels(event=event_name or "unknown", outcome="rejected").inc()
        return JSONResponse({"error": str(exc)}, status_code=400)
    if incident is None:
        GITHUB_EVENTS.labels(event=event_name or "unknown", outcome="ignored").inc()
        return JSONResponse({"status": "ignored"}, status_code=202)
    # GitHub expects a quick response; fetch job logs and start the workflow afterwards.
    task = asyncio.create_task(_start_github_incident(incident))
    _background.add(task)
    task.add_done_callback(_background.discard)
    GITHUB_EVENTS.labels(event=event_name, outcome="incident").inc()
    return JSONResponse(
        {"status": "accepted", "incident_id": incident["event"]["incident_id"]},
        status_code=202,
    )


def extra_routes() -> list[Route]:
    return [
        Route("/metrics", metrics_endpoint, methods=["GET"]),
        Route("/v1/logs", ingest_logs, methods=["POST"]),
        Route("/github/webhook", github_webhook, methods=["POST"]),
    ]
