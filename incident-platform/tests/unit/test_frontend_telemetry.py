import json
import shutil
import subprocess
from pathlib import Path

import pytest


SDK_PATH = Path(__file__).parents[2] / "client-assets" / "frontend-telemetry.js"


def test_frontend_telemetry_redacts_sensitive_fields():
    if shutil.which("node") is None:
        pytest.skip("Node.js is not installed")

    script = r"""
const fs = require('fs');
const vm = require('vm');
const payloads = [];
const window = {
  location: { origin: 'http://localhost:5173', pathname: '/orders', href: 'http://localhost:5173/orders' },
  navigator: { userAgent: 'test-browser', language: 'en-US', platform: 'test-os' },
  crypto: { randomUUID: () => 'event-id' },
  addEventListener: () => {},
  setTimeout: () => 0,
  fetch: (_url, options) => {
    payloads.push(JSON.parse(options.body));
    return Promise.resolve({ ok: true });
  }
};
window.window = window;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), { window, console });
window.FrontendTelemetry.init({ endpoint: '/events', autoStart: false, fetchImpl: window.fetch });
window.FrontendTelemetry.captureEvent('redaction-test', {
  password: 'plain-password',
  nested: { access_token: 'plain-token', safe: 'visible' },
  authorization: 'Bearer secret'
}).then(() => console.log(JSON.stringify(payloads[0])));
"""
    result = subprocess.run(
        ["node", "-e", script, str(SDK_PATH)],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)
    attributes = payload["attributes"]

    assert attributes["password"] == "[REDACTED]"
    assert attributes["nested"]["access_token"] == "[REDACTED]"
    assert attributes["nested"]["safe"] == "visible"
    assert attributes["authorization"] == "[REDACTED]"
    assert "plain-password" not in result.stdout
    assert "plain-token" not in result.stdout


def test_frontend_telemetry_extracts_the_first_javascript_stack_frame():
    if shutil.which("node") is None:
        pytest.skip("Node.js is not installed")

    script = r"""
const fs = require('fs');
const vm = require('vm');
const listeners = {};
const payloads = [];
const window = {
  location: { origin: 'http://localhost:5173', pathname: '/', href: 'http://localhost:5173/' },
  navigator: { userAgent: 'test-browser' },
  crypto: { randomUUID: () => 'frontend-test-event' },
  addEventListener: (name, handler) => { listeners[name] = handler; },
  removeEventListener: () => {},
  setTimeout: () => 0,
  fetch: (_url, options) => {
    payloads.push(JSON.parse(options.body));
    return Promise.resolve({ ok: true });
  }
};
window.window = window;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), { window, console });
window.FrontendTelemetry.init({ endpoint: '/events', capturePerformance: false, fetchImpl: window.fetch });
const error = new TypeError('TEST INCIDENT: required_order_reference is missing in triggerFrontendTestIncident');
error.stack = 'TypeError: TEST INCIDENT: required_order_reference is missing\n    at triggerFrontendTestIncident (http://localhost:5173/src/App.tsx:205:13)';
error.incident_code = 'throw error;';
listeners.error({ target: window, error, message: error.message, filename: 'http://localhost:5173/src/App.tsx', lineno: 205, colno: 13 });
console.log(JSON.stringify(payloads[0]));
"""
    result = subprocess.run(
        ["node", "-e", script, str(SDK_PATH)],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)

    assert payload["exception_name"] == "TypeError"
    assert payload["message"].startswith("TEST INCIDENT: required_order_reference")
    assert payload["file"] == "http://localhost:5173/src/App.tsx"
    assert payload["line"] == 205
    assert payload["column"] == 13
    assert payload["function"] == "triggerFrontendTestIncident"
    assert payload["code"] == "throw error;"
