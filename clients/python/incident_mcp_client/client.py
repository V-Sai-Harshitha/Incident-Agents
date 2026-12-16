from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


class IncidentMCPClientError(Exception):
    pass


class ClientConfigurationError(IncidentMCPClientError):
    pass


class MCPConnectionError(IncidentMCPClientError):
    pass


class MCPToolError(IncidentMCPClientError):
    pass


@dataclass(frozen=True, slots=True)
class ClientSettings:
    server_url: str
    auth_token: str | None = None
    timeout: float = 180.0
    tls_verify: bool | str = True

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ClientSettings:
        values = os.environ if environ is None else environ
        server_url = (
            values.get("INCIDENT_MCP_URL", "").strip()
            or values.get("MCP_PUBLIC_URL", "").strip()
            or values.get("MCP_SERVER_URL", "").strip()
        )
        if not server_url:
            raise ClientConfigurationError(
                "INCIDENT_MCP_URL, MCP_PUBLIC_URL, or MCP_SERVER_URL is required"
            )
        token = (
            values.get("INCIDENT_MCP_AUTH_TOKEN", "").strip()
            or values.get("MCP_AUTH_TOKEN", "").strip()
            or None
        )
        try:
            timeout = float(
                values.get(
                    "INCIDENT_MCP_TIMEOUT_SECONDS",
                    values.get("MCP_CLIENT_TIMEOUT_SECONDS", "180"),
                )
            )
        except ValueError:
            raise ClientConfigurationError("MCP timeout must be numeric") from None
        if timeout <= 0:
            raise ClientConfigurationError("MCP timeout must be positive")
        ca_file = (values.get("INCIDENT_MCP_TLS_CA_FILE", "").strip() or values.get("MCP_TLS_CA_FILE", "").strip())
        verify_value = (values.get("INCIDENT_MCP_TLS_VERIFY") or values.get("MCP_TLS_VERIFY") or "true").strip().lower()
        if verify_value not in {"true", "1", "yes", "false", "0", "no"}:
            raise ClientConfigurationError("MCP_TLS_VERIFY must be true or false")
        tls_verify: bool | str = ca_file or verify_value in {"true", "1", "yes"}
        is_local = server_url.startswith(("http://127.0.0.1", "http://localhost", "http://host.docker.internal"))
        if not server_url.startswith("https://") and not (is_local and tls_verify is False):
            raise ClientConfigurationError(
                "Remote MCP endpoints must use HTTPS; local HTTP requires MCP_TLS_VERIFY=false"
            )
        if not token and not is_local:
            raise ClientConfigurationError("An MCP bearer token is required for remote endpoints")
        return cls(server_url, token, timeout, tls_verify)


def _result_content(result: Any) -> Any:
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        return structured
    content: Sequence[Any] = getattr(result, "content", ())
    return [
        item.model_dump(mode="json") if hasattr(item, "model_dump") else item
        for item in content
    ]


class IncidentMCPClient:
    def __init__(self, settings: ClientSettings | None = None) -> None:
        self.settings = settings or ClientSettings.from_env()
        self._http_client: httpx2.AsyncClient | None = None
        self._context: Any = None
        self._session: Any = None

    async def __aenter__(self) -> IncidentMCPClient:
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        await self.close()

    async def connect(self) -> None:
        if self._session is not None:
            return
        headers = (
            {"Authorization": f"Bearer {self.settings.auth_token}"}
            if self.settings.auth_token
            else {}
        )
        self._http_client = httpx2.AsyncClient(
            headers=headers,
            verify=self.settings.tls_verify,
            timeout=self.settings.timeout,
        )
        try:
            transport = streamable_http_client(
                self.settings.server_url,
                http_client=self._http_client,
            )
            context = Client(transport)
            async with asyncio.timeout(self.settings.timeout):
                session = await context.__aenter__()
            self._context = context
            self._session = session
        except Exception as error:
            await self.close()
            raise MCPConnectionError("Unable to connect to the Incident Platform MCP endpoint") from error

    async def close(self) -> None:
        context = self._context
        http_client = self._http_client
        self._context = None
        self._session = None
        self._http_client = None
        if context is not None:
            await context.__aexit__(None, None, None)
        if http_client is not None:
            await http_client.aclose()

    async def discover_tools(self) -> list[dict[str, Any]]:
        await self.connect()
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            page = await self._session.list_tools(cursor=cursor)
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
                return tools

    async def invoke_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
    ) -> Any:
        await self.connect()
        try:
            async with asyncio.timeout(self.settings.timeout):
                result = await self._session.call_tool(name, dict(arguments or {}))
        except Exception as error:
            raise MCPToolError(f"MCP tool invocation failed: {name}") from error
        if getattr(result, "is_error", False):
            raise MCPToolError(f"MCP tool returned an error: {name}")
        return _result_content(result)

    async def analyze_incident(self, arguments: Mapping[str, Any]) -> Any:
        return await self.invoke_tool("analyze_incident", arguments)

    async def submit_incident(self, arguments: Mapping[str, Any]) -> Any:
        return await self.invoke_tool("submit_incident_analysis", arguments)

    async def get_incident_report(self, incident_id: str) -> Any:
        return await self.invoke_tool("get_incident_report", {"incident_id": incident_id})

    async def get_incident_status(self, incident_id: str) -> Any:
        return await self.invoke_tool("get_incident_status", {"incident_id": incident_id})

    async def list_incident_reports(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        source: str | None = None,
        incident_id_prefix: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        incident_type: str | None = None,
        search: str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        fingerprint: str | None = None,
    ) -> Any:
        arguments: dict[str, Any] = {"limit": limit, "offset": offset}
        optional = {
            "source": source,
            "incident_id_prefix": incident_id_prefix,
            "status": status,
            "severity": severity,
            "incident_type": incident_type,
            "search": search,
            "created_after": created_after,
            "created_before": created_before,
            "fingerprint": fingerprint,
        }
        for key, value in optional.items():
            if value:
                arguments[key] = value
        return await self.invoke_tool("list_incident_reports", arguments)

    async def send_logs(self, entries: Sequence[Mapping[str, Any]]) -> int:
        """Ship log entries to the platform (``/v1/logs``); returns the number accepted."""
        from .logs import send_logs

        return await asyncio.to_thread(send_logs, entries, self.settings)

    async def wait_for_incident(
        self,
        incident_id: str,
        *,
        interval_seconds: float = 2.0,
        timeout_seconds: float = 600.0,
    ) -> dict[str, Any]:
        """Poll ``get_incident_status`` until analysis is finished.

        Returns the status view once the incident leaves the analysis phase
        (completed, awaiting approval, or a recovery state). A report that has
        not been written yet is treated as still in progress.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        while True:
            try:
                status = await self.get_incident_status(incident_id)
                if isinstance(status, dict) and status.get("phase") in TERMINAL_PHASES:
                    return status
            except MCPToolError:
                pass  # Not written yet; keep polling until the deadline.
            if loop.time() + interval_seconds > deadline:
                raise IncidentMCPClientError(f"Timed out waiting for incident {incident_id}")
            await asyncio.sleep(interval_seconds)

    async def submit_and_wait(
        self,
        arguments: Mapping[str, Any],
        *,
        interval_seconds: float = 2.0,
        timeout_seconds: float = 600.0,
    ) -> Any:
        """Submit durably, wait for analysis, and return the full report."""
        submission = await self.submit_incident(arguments)
        incident_id = submission["incident_id"]
        await self.wait_for_incident(
            incident_id,
            interval_seconds=interval_seconds,
            timeout_seconds=timeout_seconds,
        )
        return await self.get_incident_report(incident_id)


TERMINAL_PHASES = frozenset(
    {
        "analysis_completed",
        "awaiting_human_approval",
        "approved",
        "rejected",
        "approval_expired",
        "recovery_failed",
        "recovery_verified",
    }
)
