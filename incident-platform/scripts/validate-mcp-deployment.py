#!/usr/bin/env python3
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
import socket
import urllib.parse

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


async def main() -> int:
    server_url = (
        os.getenv("INCIDENT_MCP_URL", "").strip()
        or os.getenv("MCP_PUBLIC_URL", "").strip()
        or os.getenv("MCP_SERVER_URL", "").strip()
    )
    if not server_url:
        return error("configuration", "INCIDENT_MCP_URL or MCP_PUBLIC_URL is required")
    parsed = urllib.parse.urlparse(server_url)
    if not parsed.hostname:
        return error("configuration", "Could not parse the MCP hostname")
    try:
        socket.gethostbyname(parsed.hostname)
    except socket.gaierror as exc:
        return error("dns", str(exc))

    verify = os.getenv("MCP_TLS_VERIFY", "true").strip().lower() in {"true", "1", "yes"}
    token = os.getenv("MCP_AUTH_TOKEN", "").strip()
    timeout = float(os.getenv("MCP_CLIENT_TIMEOUT_SECONDS", "180"))
    is_local = server_url.startswith(("http://127.0.0.1", "http://localhost"))
    if not is_local:
        health_url = urllib.parse.urlunparse(
            (parsed.scheme, parsed.netloc, "/healthz", "", "", "")
        )
        async with httpx2.AsyncClient(verify=verify, timeout=10) as health_client:
            response = await health_client.get(health_url)
            if response.status_code != 200:
                return error("health", f"Gateway returned {response.status_code}")

    headers = {"Authorization": f"Bearer {token}"} if token else {}
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    payload = {
        "event": {
            "incident_id": "INC-Validate-MCP-001",
            "incident_timestamp": timestamp,
            "source": "deployment-validator",
            "event_type": "validation_failure",
            "component": "validation-component",
            "severity": "HIGH",
            "message": "Controlled MCP deployment validation incident",
            "metadata": {"environment": "validation"},
        },
        "evidence": {
            "items": [
                {
                    "source": "deployment-validator",
                    "timestamp": timestamp,
                    "message": "Controlled MCP deployment validation incident",
                    "component": "validation-component",
                    "kind": "error",
                    "metadata": {"environment": "validation"},
                }
            ],
            "source_health": {"deployment-validator": "provided"},
        },
    }
    async with httpx2.AsyncClient(headers=headers, verify=verify, timeout=timeout) as http_client:
        transport = streamable_http_client(server_url, http_client=http_client)
        async with Client(transport) as client:
            tools = await client.list_tools()
            names = [tool.name for tool in tools.tools]
            if "analyze_incident" not in names:
                return error("tool_discovery", "analyze_incident is not advertised")
            result = await client.call_tool("analyze_incident", payload)
            if getattr(result, "is_error", False):
                return error("tool_invocation", "analyze_incident returned an MCP error")
            report = getattr(result, "structured_content", None)
    if not isinstance(report, dict):
        return error("tool_invocation", "No structured IncidentReport returned")
    required = {"incident_id", "status", "root_cause", "recovery_actions"}
    missing = sorted(required.difference(report))
    if missing:
        return error("tool_invocation", f"Report missing: {', '.join(missing)}")
    print(json.dumps({"status": "OK", "tools": names, "report": report}, indent=2, default=str))
    return 0


def error(stage: str, message: str) -> int:
    print(json.dumps({"status": "ERROR", "stage": stage, "message": message}))
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
