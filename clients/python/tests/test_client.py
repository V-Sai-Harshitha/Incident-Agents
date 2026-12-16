from types import SimpleNamespace
from typing import Any

import pytest

from incident_mcp_client import ClientConfigurationError, ClientSettings, IncidentMCPClient
from incident_mcp_client import client as client_module


def test_settings_require_environment_driven_server_url():
    with pytest.raises(ClientConfigurationError):
        ClientSettings.from_env({})


def test_settings_prefer_incident_mcp_url():
    settings = ClientSettings.from_env(
        {
            "INCIDENT_MCP_URL": "https://incident.example.com/mcp",
            "MCP_PUBLIC_URL": "https://fallback.example.com/mcp",
            "INCIDENT_MCP_AUTH_TOKEN": "token",
        }
    )
    assert settings.server_url == "https://incident.example.com/mcp"
    assert settings.auth_token == "token"


def test_settings_allow_local_http_without_token_when_tls_disabled():
    settings = ClientSettings.from_env(
        {
            "INCIDENT_MCP_URL": "http://127.0.0.1:8001/mcp",
            "MCP_TLS_VERIFY": "false",
        }
    )
    assert settings.auth_token is None
    assert settings.tls_verify is False


@pytest.mark.anyio
async def test_client_discovers_and_invokes_tools(monkeypatch):
    calls: list[tuple[str, Any]] = []

    class FakeHTTPClient:
        def __init__(self, **options):
            calls.append(("http", options))

        async def aclose(self):
            calls.append(("http_closed", None))

    class FakeSession:
        async def list_tools(self, cursor=None):
            calls.append(("discover", cursor))
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="analyze_incident",
                        description="Analyze",
                        input_schema={"type": "object", "required": ["event"]},
                        output_schema={"type": "object"},
                    )
                ],
                next_cursor=None,
            )

        async def call_tool(self, name, arguments):
            calls.append(("invoke", name))
            return SimpleNamespace(
                is_error=False,
                structured_content={"incident_id": arguments["event"]["incident_id"]},
                content=[],
            )

    class FakeContext:
        def __init__(self, _transport):
            pass

        async def __aenter__(self):
            calls.append(("connected", None))
            return FakeSession()

        async def __aexit__(self, *_args):
            calls.append(("closed", None))

    monkeypatch.setattr(client_module.httpx2, "AsyncClient", FakeHTTPClient)
    monkeypatch.setattr(client_module, "Client", FakeContext)
    monkeypatch.setattr(
        client_module,
        "streamable_http_client",
        lambda url, **options: (url, options),
    )
    settings = ClientSettings(
        server_url="https://incident.example.com/mcp",
        auth_token="token",
    )

    async with IncidentMCPClient(settings) as client:
        tools = await client.discover_tools()
        report = await client.analyze_incident(
            {"event": {"incident_id": "INC-CLIENT-001"}}
        )

    assert tools[0]["name"] == "analyze_incident"
    assert report["incident_id"] == "INC-CLIENT-001"
    assert [item[0] for item in calls] == [
        "http",
        "connected",
        "discover",
        "invoke",
        "closed",
        "http_closed",
    ]


@pytest.mark.anyio
async def test_client_omits_authorization_when_token_is_absent(monkeypatch):
    captured: dict[str, Any] = {}

    class FakeHTTPClient:
        def __init__(self, **options):
            captured.update(options)

        async def aclose(self):
            return None

    class FakeContext:
        def __init__(self, _transport):
            pass

        async def __aenter__(self):
            return SimpleNamespace(list_tools=None)

        async def __aexit__(self, *_args):
            return None

    monkeypatch.setattr(client_module.httpx2, "AsyncClient", FakeHTTPClient)
    monkeypatch.setattr(client_module, "Client", FakeContext)
    monkeypatch.setattr(client_module, "streamable_http_client", lambda *_args, **_kwargs: None)
    settings = ClientSettings(
        server_url="http://127.0.0.1:8001/mcp",
        tls_verify=False,
    )

    async with IncidentMCPClient(settings):
        pass

    assert "Authorization" not in captured["headers"]
