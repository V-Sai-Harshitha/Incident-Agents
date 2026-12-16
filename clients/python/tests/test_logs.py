import io
import json
import logging

from incident_mcp_client import logs as logs_module
from incident_mcp_client.client import ClientSettings


def test_logs_url_uses_same_origin():
    assert logs_module.logs_url("https://incidents.example.com/mcp") == "https://incidents.example.com/v1/logs"


def test_send_logs_posts_with_bearer(monkeypatch):
    captured = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout, context):
        captured["url"] = request.full_url
        captured["auth"] = request.get_header("Authorization")
        captured["body"] = json.loads(request.data)
        return Response(b'{"accepted": 1}')

    monkeypatch.setattr(logs_module.urllib.request, "urlopen", fake_urlopen)
    settings = ClientSettings.from_env({"INCIDENT_MCP_URL": "https://incidents.example.com/mcp", "INCIDENT_MCP_AUTH_TOKEN": "t"})
    assert logs_module.send_logs([{"message": "hello"}], settings) == 1
    assert captured["url"] == "https://incidents.example.com/v1/logs"
    assert captured["auth"] == "Bearer t"
    assert captured["body"] == {"logs": [{"message": "hello"}]}


def test_record_to_entry_includes_exception_location():
    try:
        {}["missing"]
    except KeyError:
        record = logging.LogRecord("app", logging.ERROR, __file__, 1, "lookup failed", None, __import__("sys").exc_info())
    record.request_id = "req-1"
    entry = logs_module.record_to_entry(record)
    assert entry["level"] == "error"
    assert entry["request_id"] == "req-1"
    assert entry["error"]["type"] == "KeyError"
    assert entry["error"]["function"] == "test_record_to_entry_includes_exception_location"
