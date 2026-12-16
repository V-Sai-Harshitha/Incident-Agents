from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from incident_platform_api.services import mcp_client
from incident_platform_api.services.mcp_client import (
    MCPClient,
    MCPClientConfig,
    MCPConnectionError,
    MCPTimeoutError,
    MCPToolError,
    MCPToolNotFoundError,
)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class FakeSession:
    def __init__(self) -> None:
        self.list_calls = 0
        self.call_calls: list[tuple[str, dict[str, Any]]] = []
        self.tools = [
            SimpleNamespace(
                name="echo",
                description="Return the supplied value",
                input_schema={
                    "type": "object",
                    "properties": {"value": {"type": "string"}},
                },
                output_schema={
                    "type": "object",
                    "properties": {"value": {"type": "string"}},
                },
            )
        ]

    async def list_tools(self, cursor: str | None = None) -> Any:
        self.list_calls += 1
        return SimpleNamespace(tools=self.tools, next_cursor=None)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        self.call_calls.append((name, arguments))
        return SimpleNamespace(
            is_error=False,
            structured_content={"value": arguments["value"]},
            content=[],
        )


class FakeClientContext:
    def __init__(
        self,
        session: FakeSession,
        enter_error: Exception | None = None,
    ) -> None:
        self.session = session
        self.enter_error = enter_error
        self.entered = False
        self.exited = False

    async def __aenter__(self) -> FakeSession:
        if self.enter_error is not None:
            raise self.enter_error
        self.entered = True
        return self.session

    async def __aexit__(self, *args: Any) -> None:
        self.exited = True


@asynccontextmanager
async def fake_transport() -> Any:
    yield object()


def make_client(
    session: FakeSession | None = None,
    *,
    timeout: float = 1.0,
    enter_error: Exception | None = None,
) -> tuple[MCPClient, FakeClientContext]:
    context = FakeClientContext(session or FakeSession(), enter_error)
    client = MCPClient(
        MCPClientConfig(server_url="https://mcp.example.test", timeout=timeout),
        transport_factory=fake_transport,
        client_factory=lambda transport: context,
    )
    return client, context


def test_configuration_reads_http_and_stdio_environment() -> None:
    http = MCPClientConfig.from_env(
        {
            "MCP_SERVER_URL": "https://mcp.example.test/mcp",
            "MCP_SERVER_TIMEOUT": "4",
            "MCP_AUTH_TOKEN": "test-token",
            "MCP_TLS_CA_FILE": "/etc/company/ca.pem",
        }
    )
    stdio = MCPClientConfig.from_env(
        {
            "MCP_SERVER_COMMAND": "python",
            "MCP_SERVER_ARGS": '-m sample_server --label "two words"',
        }
    )

    assert http.server_url == "https://mcp.example.test/mcp"
    assert http.timeout == 4
    assert http.auth_token == "test-token"
    assert http.tls_verify == "/etc/company/ca.pem"
    timeout_seconds = MCPClientConfig.from_env(
        {
            "MCP_SERVER_URL": "https://mcp.example.test",
            "MCP_CLIENT_TIMEOUT_SECONDS": "8",
            "MCP_TLS_VERIFY": "false",
        }
    )

    assert stdio.server_command == "python"
    assert stdio.server_args == ("-m", "sample_server", "--label", "two words")
    assert timeout_seconds.timeout == 8
    assert timeout_seconds.tls_verify is False


def test_transport_selection_supports_http_and_stdio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []
    http_transport = fake_transport()
    stdio_transport = fake_transport()

    class FakeHTTPClient:
        def __init__(self, **options):
            calls.append(("http-client", options))

        async def aclose(self):
            return None

    monkeypatch.setattr(mcp_client.httpx2, "AsyncClient", FakeHTTPClient)
    monkeypatch.setattr(
        mcp_client,
        "streamable_http_client",
        lambda url, **options: calls.append(("http", (url, options))) or http_transport,
    )
    monkeypatch.setattr(
        mcp_client,
        "stdio_client",
        lambda parameters: calls.append(("stdio", parameters)) or stdio_transport,
    )

    http_client = MCPClient(
        MCPClientConfig(
            server_url="https://mcp.example.test/mcp",
            auth_token="test-token",
            tls_verify=False,
        )
    )
    stdio_client = MCPClient(
        MCPClientConfig(server_command="python", server_args=("-m", "server"))
    )

    assert http_client._make_transport() is http_transport
    assert stdio_client._make_transport() is stdio_transport
    assert calls[0] == (
        "http-client",
        {
            "headers": {"Authorization": "Bearer test-token"},
            "verify": False,
            "timeout": 30.0,
        },
    )
    assert calls[1][0] == "http"
    assert calls[1][1][0] == "https://mcp.example.test/mcp"
    assert calls[1][1][1]["http_client"].__class__ is FakeHTTPClient
    assert calls[2][0] == "stdio"
    assert calls[2][1].command == "python"
    assert calls[2][1].args == ["-m", "server"]


@pytest.mark.anyio
async def test_connects_and_closes_client_session() -> None:
    client, context = make_client()

    async with client:
        assert client.is_connected
        assert context.entered

    assert not client.is_connected
    assert context.exited


@pytest.mark.anyio
async def test_discovers_tool_metadata_and_caches_it() -> None:
    session = FakeSession()
    client, _ = make_client(session)

    async with client:
        first = await client.discover_tools()
        second = await client.list_tools()

    assert first == second
    assert session.list_calls == 1
    assert first[0].name == "echo"
    assert first[0].description == "Return the supplied value"
    assert first[0].input_schema["properties"]["value"]["type"] == "string"
    assert first[0].output_schema is not None
    assert first[0].output_schema["type"] == "object"


@pytest.mark.anyio
async def test_invokes_tool_and_returns_structured_content() -> None:
    session = FakeSession()
    client, _ = make_client(session)

    async with client:
        result = await client.invoke_tool("echo", {"value": "hello"})

    assert result == {"value": "hello"}
    assert session.call_calls == [("echo", {"value": "hello"})]


@pytest.mark.anyio
async def test_rejects_tool_not_advertised_by_server() -> None:
    session = FakeSession()
    client, _ = make_client(session)

    async with client:
        with pytest.raises(MCPToolNotFoundError, match="missing"):
            await client.call_tool("missing", {})

    assert session.call_calls == []


@pytest.mark.anyio
async def test_tool_timeout_raises_sanitized_custom_error() -> None:
    session = FakeSession()

    async def slow_call(name: str, arguments: dict[str, Any]) -> Any:
        await asyncio.sleep(0.1)

    setattr(session, "call_tool", slow_call)
    client, _ = make_client(session, timeout=0.01)

    async with client:
        with pytest.raises(MCPTimeoutError) as error:
            await client.invoke_tool("echo", {"value": "secret"})

    assert "secret" not in str(error.value)


@pytest.mark.anyio
async def test_unavailable_server_raises_sanitized_connection_error() -> None:
    sensitive_error = OSError("token=secret at https://private.example.test")
    client, _ = make_client(enter_error=sensitive_error)

    with pytest.raises(MCPConnectionError) as error:
        await client.connect()

    assert str(error.value) == "MCP server is unavailable"
    assert "secret" not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.anyio
async def test_server_tool_error_is_not_exposed() -> None:
    session = FakeSession()

    async def failed_call(name: str, arguments: dict[str, Any]) -> Any:
        return SimpleNamespace(
            is_error=True,
            structured_content=None,
            content=[SimpleNamespace(text="credential=secret")],
        )

    setattr(session, "call_tool", failed_call)
    client, _ = make_client(session)

    async with client:
        with pytest.raises(MCPToolError) as error:
            await client.invoke_tool("echo", {"value": "hello"})

    assert str(error.value) == "MCP tool returned an error: echo"
    assert "secret" not in str(error.value)
