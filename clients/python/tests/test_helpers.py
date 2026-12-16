from datetime import datetime, timezone
import hashlib
import hmac

import pytest

from incident_mcp_client import IncidentMCPClient, MCPToolError, exception_to_incident, verify_webhook_signature
from incident_mcp_client.client import ClientSettings


def test_exception_to_incident_uses_innermost_frame():
    def handler():
        raise KeyError("customer_tier")

    try:
        handler()
    except KeyError as exc:
        arguments = exception_to_incident(
            exc,
            incident_id_prefix="INC-ServiceA-",
            component="service-a",
            endpoint="POST /api/resource",
            trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
            now=datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc),
        )
    event = arguments["event"]
    assert event["incident_id"].startswith("INC-ServiceA-2026-01-15-")
    assert event["metadata"]["error"]["function"] == "handler"
    assert event["metadata"]["error"]["file"].endswith("test_helpers.py")
    assert event["metadata"]["request_context"]["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert arguments["evidence"]["items"][0]["kind"] == "traceback"


def test_verify_webhook_signature():
    body = b'{"incident_id":"INC-ServiceA-1"}'
    signature = "sha256=" + hmac.new(b"secret", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert verify_webhook_signature("secret", body, "1700000000", signature, now=1700000010)
    assert not verify_webhook_signature("other", body, "1700000000", signature, now=1700000010)
    assert not verify_webhook_signature("secret", body, "1700000000", signature, now=1700009999)


@pytest.mark.anyio
async def test_wait_for_incident_polls_until_analysis_finishes():
    client = IncidentMCPClient(ClientSettings.from_env({"INCIDENT_MCP_URL": "https://incident.example.com/mcp", "INCIDENT_MCP_AUTH_TOKEN": "t"}))
    responses = [MCPToolError("not found"), {"phase": "analysis_in_progress"}, {"phase": "awaiting_human_approval", "incident_id": "INC-1"}]

    async def fake_status(incident_id):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    client.get_incident_status = fake_status
    status = await client.wait_for_incident("INC-1", interval_seconds=0.01, timeout_seconds=5)
    assert status["phase"] == "awaiting_human_approval"


@pytest.fixture
def anyio_backend():
    return "asyncio"
