from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import uuid

from incident_mcp_client import IncidentMCPClient


def arguments(service: str, message: str, endpoint: str, environment: str) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    incident_id = f"INC-Backend-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8]}"
    error = {
        "type": "ExternalApplicationError",
        "message": message,
        "endpoint": endpoint,
        "layer": "application",
    }
    return {
        "event": {
            "incident_id": incident_id,
            "incident_timestamp": timestamp,
            "source": "order-management-demo",
            "event_type": "application_error",
            "component": service,
            "severity": "HIGH",
            "message": message,
            "metadata": {"environment": environment, "error": error},
        },
        "evidence": {
            "items": [
                {
                    "source": "order-management-demo",
                    "timestamp": timestamp,
                    "message": message,
                    "component": service,
                    "kind": "error",
                    "metadata": {"environment": environment, "error": error},
                }
            ],
            "source_health": {"order-management-demo": "provided"},
        },
    }


async def run(args: argparse.Namespace) -> dict:
    async with IncidentMCPClient() as client:
        return await client.analyze_incident(
            arguments(args.service, args.message, args.endpoint, args.environment)
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--service", default="order-service")
    parser.add_argument("--message", default="Order operation failed")
    parser.add_argument("--endpoint", default="POST /api/orders")
    parser.add_argument("--environment", default="development")
    print(json.dumps(asyncio.run(run(parser.parse_args())), indent=2, default=str))


if __name__ == "__main__":
    main()
