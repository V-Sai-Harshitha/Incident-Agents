from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
import uuid

from app.services.mcp_client import MCPClient, MCPClientConfig


def _timestamp(value: str | None) -> str:
    return value or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _arguments(args: argparse.Namespace) -> dict:
    timestamp = _timestamp(args.timestamp)
    incident_id = args.incident_id or (
        f"INC-LOCAL-{datetime.now(timezone.utc):%Y%m%d%H%M%S}-{uuid.uuid4().hex[:6]}"
    )
    return {
        "event": {
            "incident_id": incident_id,
            "incident_timestamp": timestamp,
            "source": "enterprise-demo-app",
            "event_type": "application_error",
            "component": args.service,
            "severity": "HIGH",
            "message": args.error,
            "metadata": {"environment": args.environment},
        },
        "evidence": {
            "items": [
                {
                    "source": "enterprise-demo-app",
                    "timestamp": timestamp,
                    "message": args.error,
                    "component": args.service,
                    "kind": "error",
                    "metadata": {"environment": args.environment},
                }
            ],
            "source_health": {"enterprise-demo-app": "provided"},
        },
    }


async def run(args: argparse.Namespace) -> dict:
    config = replace(
        MCPClientConfig.from_env(),
        server_url=args.server_url,
        server_command=None,
        server_args=(),
        timeout=args.timeout,
    )
    async with MCPClient(config) as client:
        tools = await client.discover_tools()
        analyze_tool = next(tool for tool in tools if tool.name == "analyze_incident")
        result = await client.invoke_tool("analyze_incident", _arguments(args))
    return {
        "server_url": args.server_url,
        "discovered_tools": [tool.name for tool in tools],
        "analyze_incident_schema": analyze_tool.input_schema,
        "report": result,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the enterprise demo through MCP, Temporal, and Incident Agents."
    )
    parser.add_argument("--service", default="order-service")
    parser.add_argument("--environment", default="development")
    parser.add_argument("--error", default="HTTP 500")
    parser.add_argument("--timestamp")
    parser.add_argument("--incident-id")
    parser.add_argument(
        "--server-url",
        default=os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8001/mcp"),
    )
    parser.add_argument("--timeout", type=float, default=600.0)
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run(args)), indent=2, default=str))


if __name__ == "__main__":
    main()
