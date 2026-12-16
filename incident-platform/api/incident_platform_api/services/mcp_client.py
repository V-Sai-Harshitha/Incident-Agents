from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
import os
import shlex
from typing import Any

import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


class MCPClientError(Exception):
    """Base error raised by the external MCP client."""


class MCPConfigurationError(MCPClientError):
    """Raised when no valid MCP transport is configured."""


class MCPConnectionError(MCPClientError):
    """Raised when the configured MCP server cannot be reached."""


class MCPTimeoutError(MCPClientError):
    """Raised when an MCP operation exceeds its configured timeout."""


class MCPToolNotFoundError(MCPClientError):
    """Raised when a requested tool is not advertised by the server."""


class MCPToolError(MCPClientError):
    """Raised when an MCP tool reports an execution error."""


@dataclass(frozen=True, slots=True)
class MCPClientConfig:
    server_url: str | None = None
    server_command: str | None = None
    server_args: tuple[str, ...] = ()
    timeout: float = 30.0
    auth_token: str | None = None
    tls_verify: bool | str = True

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> MCPClientConfig:
        values = os.environ if environ is None else environ
        server_url = values.get("MCP_SERVER_URL", "").strip() or None
        server_command = values.get("MCP_SERVER_COMMAND", "").strip() or None
        args_value = values.get("MCP_SERVER_ARGS", "")
        timeout_value = values.get(
            "MCP_SERVER_TIMEOUT",
            values.get(
                "MCP_CLIENT_TIMEOUT_SECONDS",
                values.get("MCP_CLIENT_TIMEOUT", "30"),
            ),
        )
        try:
            server_args = tuple(shlex.split(args_value))
            timeout = float(timeout_value)
        except (TypeError, ValueError):
            raise MCPConfigurationError("Invalid MCP client configuration") from None
        if timeout <= 0:
            raise MCPConfigurationError("Invalid MCP client configuration")
        auth_token = values.get("MCP_AUTH_TOKEN", "").strip() or None
        ca_file = values.get("MCP_TLS_CA_FILE", "").strip()
        verify_value = values.get("MCP_TLS_VERIFY", "true").strip().lower()
        if verify_value not in {"true", "1", "yes", "false", "0", "no"}:
            raise MCPConfigurationError("Invalid MCP TLS verification configuration")
        tls_verify: bool | str = ca_file or verify_value in {"true", "1", "yes"}
        return cls(
            server_url=server_url,
            server_command=server_command,
            server_args=server_args,
            timeout=timeout,
            auth_token=auth_token,
            tls_verify=tls_verify,
        )


@dataclass(frozen=True, slots=True)
class MCPTool:
    name: str
    description: str | None
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] | None = None


TransportFactory = Callable[[], AbstractAsyncContextManager[Any]]
ClientFactory = Callable[[AbstractAsyncContextManager[Any]], Any]


class MCPClient:
    def __init__(
        self,
        config: MCPClientConfig | None = None,
        *,
        transport_factory: TransportFactory | None = None,
        client_factory: ClientFactory = Client,
    ) -> None:
        self.config = config or MCPClientConfig.from_env()
        self._transport_factory = transport_factory
        self._client_factory = client_factory
        self._client_context: Any = None
        self._session: Any = None
        self._tools: dict[str, MCPTool] | None = None
        self._http_client: httpx2.AsyncClient | None = None

    async def __aenter__(self) -> MCPClient:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: Any,
    ) -> None:
        await self.close()

    @property
    def is_connected(self) -> bool:
        return self._session is not None

    def _make_transport(self) -> AbstractAsyncContextManager[Any]:
        if self._transport_factory is not None:
            return self._transport_factory()
        if self.config.server_url:
            headers = (
                {"Authorization": f"Bearer {self.config.auth_token}"}
                if self.config.auth_token
                else {}
            )
            self._http_client = httpx2.AsyncClient(
                headers=headers,
                verify=self.config.tls_verify,
                timeout=self.config.timeout,
            )
            return streamable_http_client(
                self.config.server_url,
                http_client=self._http_client,
            )
        if self.config.server_command:
            parameters = StdioServerParameters(
                command=self.config.server_command,
                args=list(self.config.server_args),
                env=dict(os.environ),
            )
            return stdio_client(parameters)
        raise MCPConfigurationError("MCP server transport is not configured")

    async def _close_http_client(self) -> None:
        client = self._http_client
        self._http_client = None
        if client is not None:
            await client.aclose()

    async def connect(self) -> None:
        if self._session is not None:
            return
        try:
            transport = self._make_transport()
            context = self._client_factory(transport)
            async with asyncio.timeout(self.config.timeout):
                session = await context.__aenter__()
        except MCPClientError:
            await self._close_http_client()
            raise
        except TimeoutError:
            await self._close_http_client()
            raise MCPTimeoutError("MCP connection timed out") from None
        except Exception:
            await self._close_http_client()
            raise MCPConnectionError("MCP server is unavailable") from None
        self._client_context = context
        self._session = session

    async def close(self) -> None:
        context = self._client_context
        self._client_context = None
        self._session = None
        self._tools = None
        try:
            if context is not None:
                async with asyncio.timeout(self.config.timeout):
                    await context.__aexit__(None, None, None)
            await self._close_http_client()
        except Exception:
            self._http_client = None
            raise MCPConnectionError("Failed to close MCP connection") from None

    async def _connected_session(self) -> Any:
        if self._session is None:
            await self.connect()
        return self._session

    async def discover_tools(self, *, refresh: bool = False) -> list[MCPTool]:
        if self._tools is not None and not refresh:
            return list(self._tools.values())
        session = await self._connected_session()
        discovered: dict[str, MCPTool] = {}
        cursor: str | None = None
        try:
            async with asyncio.timeout(self.config.timeout):
                while True:
                    result = await session.list_tools(cursor=cursor)
                    for tool in result.tools:
                        input_schema = getattr(tool, "input_schema", None) or {}
                        output_schema = getattr(tool, "output_schema", None)
                        discovered[tool.name] = MCPTool(
                            name=tool.name,
                            description=getattr(tool, "description", None),
                            input_schema=dict(input_schema),
                            output_schema=(
                                dict(output_schema)
                                if output_schema is not None
                                else None
                            ),
                        )
                    cursor = getattr(result, "next_cursor", None)
                    if not cursor:
                        break
        except TimeoutError:
            raise MCPTimeoutError("MCP tool discovery timed out") from None
        except MCPClientError:
            raise
        except Exception:
            raise MCPConnectionError("Unable to discover MCP tools") from None
        self._tools = discovered
        return list(discovered.values())

    async def list_tools(self, *, refresh: bool = False) -> list[MCPTool]:
        return await self.discover_tools(refresh=refresh)

    async def invoke_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        tools = await self.discover_tools()
        if name not in {tool.name for tool in tools}:
            raise MCPToolNotFoundError(f"MCP tool is not available: {name}")
        operation_timeout = self.config.timeout if timeout is None else timeout
        if operation_timeout <= 0:
            raise MCPConfigurationError("Invalid MCP operation timeout")
        session = await self._connected_session()
        try:
            async with asyncio.timeout(operation_timeout):
                result = await session.call_tool(name, dict(arguments or {}))
        except TimeoutError:
            raise MCPTimeoutError(f"MCP tool timed out: {name}") from None
        except MCPClientError:
            raise
        except Exception:
            raise MCPToolError(f"MCP tool invocation failed: {name}") from None
        if getattr(result, "is_error", False):
            raise MCPToolError(f"MCP tool returned an error: {name}")
        structured_content = getattr(result, "structured_content", None)
        if structured_content is not None:
            return structured_content
        content: Sequence[Any] = getattr(result, "content", ())
        return [
            item.model_dump(mode="json") if hasattr(item, "model_dump") else item
            for item in content
        ]

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        return await self.invoke_tool(name, arguments, timeout=timeout)


ExternalMCPClient = MCPClient


__all__ = [
    "ExternalMCPClient",
    "MCPClient",
    "MCPClientConfig",
    "MCPClientError",
    "MCPConfigurationError",
    "MCPConnectionError",
    "MCPTimeoutError",
    "MCPTool",
    "MCPToolError",
    "MCPToolNotFoundError",
]
