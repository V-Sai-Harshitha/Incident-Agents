from __future__ import annotations

import argparse
import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import sys
from typing import Any
import uuid

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


class ExternalMCPClientError(Exception):
    stage = "client"


class ClientConfigurationError(ExternalMCPClientError):
    stage = "configuration"


class NetworkFailure(ExternalMCPClientError):
    stage = "network"


class HandshakeFailure(ExternalMCPClientError):
    stage = "handshake"


class ToolDiscoveryFailure(ExternalMCPClientError):
    stage = "tool_discovery"


class ToolInvocationFailure(ExternalMCPClientError):
    stage = "tool_invocation"


class ClientTimeout(ExternalMCPClientError):
    stage = "timeout"


def _is_local_http(server_url: str, tls_verify: bool | str) -> bool:
    return (
        tls_verify is False
        and server_url.startswith(("http://127.0.0.1", "http://localhost"))
    )


@dataclass(frozen=True, slots=True)
class ClientSettings:
    server_url: str
    auth_token: str
    timeout: float = 180.0
    tls_verify: bool | str = True

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ClientSettings:
        values = os.environ if environ is None else environ
        server_url = (
            values.get("MCP_PUBLIC_URL", "").strip()
            or values.get("MCP_SERVER_URL", "").strip()
        )
        auth_token = values.get("MCP_AUTH_TOKEN", "").strip()
        if not server_url:
            raise ClientConfigurationError(
                "MCP_PUBLIC_URL or MCP_SERVER_URL is required"
            )
        try:
            timeout = float(values.get("MCP_CLIENT_TIMEOUT_SECONDS", "180"))
        except ValueError:
            raise ClientConfigurationError(
                "MCP_CLIENT_TIMEOUT_SECONDS must be numeric"
            ) from None
        if timeout <= 0:
            raise ClientConfigurationError(
                "MCP_CLIENT_TIMEOUT_SECONDS must be positive"
            )
        ca_file = values.get("MCP_TLS_CA_FILE", "").strip()
        verify_value = values.get("MCP_TLS_VERIFY", "true").strip().lower()
        if verify_value not in {"true", "1", "yes", "false", "0", "no"}:
            raise ClientConfigurationError("MCP_TLS_VERIFY must be true or false")
        tls_verify: bool | str = ca_file or verify_value in {"true", "1", "yes"}
        is_local_http = _is_local_http(server_url, tls_verify)
        if not server_url.startswith("https://") and not is_local_http:
            raise ClientConfigurationError(
                "MCP_PUBLIC_URL/MCP_SERVER_URL must use HTTPS, "
                "or http://localhost/127.0.0.1 with MCP_TLS_VERIFY=false for local testing"
            )
        if not auth_token and not is_local_http:
            raise ClientConfigurationError(
                "MCP_AUTH_TOKEN is required for remote HTTPS endpoints"
            )
        return cls(server_url, auth_token, timeout, tls_verify)


@dataclass(frozen=True, slots=True)
class OrderIncident:
    incident_id: str
    service: str
    severity: str
    timestamp: str
    description: str
    error: str
    environment: str
    error_type: str = "DatabaseConnectionTimeout"
    endpoint: str = "POST /api/orders"

    @classmethod
    def example(cls) -> OrderIncident:
        return cls(
            incident_id=f"INC-Backend-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8]}",
            service="order-service",
            severity="HIGH",
            timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            description="Order creation requests are failing with HTTP 500 errors.",
            error="Database connection timeout",
            environment="production",
        )


def build_analyze_arguments(incident: OrderIncident) -> dict[str, Any]:
    error = {
        "type": incident.error_type,
        "message": incident.error,
        "layer": "database",
        "endpoint": incident.endpoint,
    }
    message = f"{incident.description} Cause observed: {incident.error}."
    return {
        "event": {
            "incident_id": incident.incident_id,
            "incident_timestamp": incident.timestamp,
            "source": "external-enterprise-application",
            "event_type": "application_error",
            "component": incident.service,
            "severity": incident.severity,
            "message": message,
            "metadata": {
                "environment": incident.environment,
                "http_status": 500,
                "error": error,
            },
        },
        "evidence": {
            "items": [
                {
                    "source": "external-enterprise-application",
                    "timestamp": incident.timestamp,
                    "message": message,
                    "component": incident.service,
                    "kind": "error",
                    "labels": {
                        "service": incident.service,
                        "environment": incident.environment,
                    },
                    "metadata": {
                        "environment": incident.environment,
                        "http_status": 500,
                        "error": error,
                    },
                }
            ],
            "source_health": {"external-enterprise-application": "provided"},
        },
    }


def _network_error(error: BaseException) -> bool:
    if isinstance(error, httpx2.RequestError):
        return True
    if isinstance(error, BaseExceptionGroup):
        return any(_network_error(item) for item in error.exceptions)
    return False


def _error_message(error: BaseException) -> str:
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_error_message(item) for item in error.exceptions)
    return str(error) or type(error).__name__


def _tool_result(result: Any) -> Any:
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        return structured
    content: Sequence[Any] = getattr(result, "content", ())
    return [item.model_dump(mode="json") if hasattr(item, "model_dump") else item for item in content]


async def run(
    settings: ClientSettings,
    incident: OrderIncident | None,
    *,
    collect_observability: bool = False,
    logql: str = '{job=~".+"}',
    promql_queries: list[str] | None = None,
) -> dict[str, Any]:
    headers: dict[str, str] = {}
    if settings.auth_token:
        headers["Authorization"] = f"Bearer {settings.auth_token}"
    http_client = httpx2.AsyncClient(
        headers=headers,
        verify=settings.tls_verify,
        timeout=settings.timeout,
    )
    try:
        async with asyncio.timeout(settings.timeout):
            transport = streamable_http_client(settings.server_url, http_client=http_client)
            context = Client(transport)
            try:
                client = await context.__aenter__()
            except Exception as error:
                if _network_error(error):
                    raise NetworkFailure(f"Unable to reach MCP server: {_error_message(error)}") from None
                raise HandshakeFailure(f"MCP handshake failed: {_error_message(error)}") from None
            try:
                tools: list[dict[str, Any]] = []
                cursor: str | None = None
                try:
                    while True:
                        page = await client.list_tools(cursor=cursor)
                        tools.extend(
                            {
                                "name": tool.name,
                                "description": getattr(tool, "description", None),
                                "input_schema": dict(getattr(tool, "input_schema", None) or {}),
                                "output_schema": (
                                    dict(tool.output_schema)
                                    if getattr(tool, "output_schema", None) is not None
                                    else None
                                ),
                            }
                            for tool in page.tools
                        )
                        cursor = getattr(page, "next_cursor", None)
                        if not cursor:
                            break
                except Exception as error:
                    raise ToolDiscoveryFailure(
                        f"MCP tool discovery failed: {_error_message(error)}"
                    ) from None

                response: dict[str, Any] = {
                    "server_url": settings.server_url,
                    "tools": tools,
                }
                if incident is None:
                    return response

                analyze_tool = next(
                    (tool for tool in tools if tool["name"] == "analyze_incident"),
                    None,
                )
                if analyze_tool is None:
                    raise ToolDiscoveryFailure("MCP server does not advertise analyze_incident")
                arguments = build_analyze_arguments(incident)
                if collect_observability:
                    collection_tool = next(
                        (
                            tool
                            for tool in tools
                            if tool["name"] == "collect_incident_evidence"
                        ),
                        None,
                    )
                    if collection_tool is None:
                        raise ToolDiscoveryFailure(
                            "MCP server does not advertise collect_incident_evidence"
                        )
                    try:
                        collection_result = await client.call_tool(
                            "collect_incident_evidence",
                            {
                                "event": arguments["event"],
                                "logql": logql,
                                "promql_queries": promql_queries or [],
                            },
                        )
                    except Exception as error:
                        raise ToolInvocationFailure(
                            f"collect_incident_evidence failed: {_error_message(error)}"
                        ) from None
                    if getattr(collection_result, "is_error", False):
                        raise ToolInvocationFailure(
                            "collect_incident_evidence returned an MCP tool error"
                        )
                    collected = _tool_result(collection_result)
                    if isinstance(collected, dict) and isinstance(collected.get("bundle"), dict):
                        bundle = collected["bundle"]
                        arguments["evidence"] = {
                            "items": [
                                *arguments["evidence"]["items"],
                                *list(bundle.get("items") or []),
                            ],
                            "source_health": {
                                **arguments["evidence"].get("source_health", {}),
                                **dict(bundle.get("source_health") or {}),
                            },
                            "window_start": bundle.get("window_start"),
                            "window_end": bundle.get("window_end"),
                        }
                    response["collected_evidence"] = collected

                required = set(analyze_tool["input_schema"].get("required", []))
                missing = required.difference(arguments)
                if missing:
                    raise ToolInvocationFailure(
                        f"Local payload is missing schema fields: {', '.join(sorted(missing))}"
                    )
                try:
                    result = await client.call_tool("analyze_incident", arguments)
                except Exception as error:
                    raise ToolInvocationFailure(
                        f"analyze_incident failed: {_error_message(error)}"
                    ) from None
                if getattr(result, "is_error", False):
                    raise ToolInvocationFailure("analyze_incident returned an MCP tool error")
                response["invoked_tool"] = "analyze_incident"
                response["arguments"] = arguments
                response["report"] = _tool_result(result)
                return response
            finally:
                await context.__aexit__(None, None, None)
    except TimeoutError:
        raise ClientTimeout(
            f"MCP operation exceeded {settings.timeout:g} seconds"
        ) from None
    finally:
        await http_client.aclose()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone external enterprise client for the central Incident Agents MCP endpoint."
    )
    parser.add_argument("--discover-only", action="store_true")
    parser.add_argument("--collect-observability", action="store_true")
    parser.add_argument("--logql", default='{job=~".+"}')
    parser.add_argument("--promql", action="append", default=[])
    parser.add_argument("--incident-id")
    parser.add_argument("--service", default="order-service")
    parser.add_argument("--severity", default="HIGH")
    parser.add_argument("--timestamp")
    parser.add_argument(
        "--description",
        default="Order creation requests are failing with HTTP 500 errors.",
    )
    parser.add_argument("--error", default="Database connection timeout")
    parser.add_argument("--error-type", default="DatabaseConnectionTimeout")
    parser.add_argument("--environment", default="production")
    parser.add_argument("--endpoint", default="POST /api/orders")
    return parser


def main() -> None:
    try:
        settings = ClientSettings.from_env()
        args = _parser().parse_args()
        incident = None if args.discover_only else OrderIncident(
            incident_id=args.incident_id or OrderIncident.example().incident_id,
            service=args.service,
            severity=args.severity,
            timestamp=args.timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            description=args.description,
            error=args.error,
            environment=args.environment,
            error_type=args.error_type,
            endpoint=args.endpoint,
        )
        result = asyncio.run(
            run(
                settings,
                incident,
                collect_observability=args.collect_observability,
                logql=args.logql,
                promql_queries=args.promql,
            )
        )
        print(json.dumps(result, indent=2, default=str))
    except ExternalMCPClientError as error:
        print(
            json.dumps(
                {"status": "ERROR", "stage": error.stage, "message": str(error)},
                indent=2,
            ),
            file=sys.stderr,
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
