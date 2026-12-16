import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  IncidentMCPClient,
  IncidentMCPClientError,
  exceptionToIncident,
  traceIdFromTraceparent,
  verifyWebhookSignature,
} from "../dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const agentsDir = resolve(here, "../../../incident-platform/agents");

test("rejects plain HTTP for remote hosts", () => {
  assert.throws(() => new IncidentMCPClient({ url: "http://incidents.example.com/mcp" }), IncidentMCPClientError);
  assert.doesNotThrow(() => new IncidentMCPClient({ url: "http://127.0.0.1:8001/mcp" }));
});

test("verifies webhook signatures and rejects stale or forged ones", () => {
  const body = '{"event":"incident.report.updated","incident_id":"INC-ServiceA-1"}';
  const timestamp = "1700000000";
  const signature = `sha256=${createHmac("sha256", "secret").update(`${timestamp}.${body}`).digest("hex")}`;
  assert.equal(verifyWebhookSignature("secret", body, timestamp, signature, 300, 1700000010), true);
  assert.equal(verifyWebhookSignature("wrong", body, timestamp, signature, 300, 1700000010), false);
  assert.equal(verifyWebhookSignature("secret", body, timestamp, signature, 300, 1700009999), false);
});

test("builds incident arguments from an error", () => {
  const error = new TypeError("Cannot read properties of undefined (reading 'id')");
  const args = exceptionToIncident(error, {
    incidentIdPrefix: "INC-ServiceA-",
    component: "service-a",
    endpoint: "POST /api/resource",
    traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    now: new Date("2026-01-15T10:15:00Z"),
  });
  assert.match(args.event.incident_id, /^INC-ServiceA-2026-01-15-[0-9a-f]{8}$/);
  assert.equal(args.event.metadata.error.type, "TypeError");
  assert.equal(args.event.metadata.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
  assert.equal(args.evidence.items[0].kind, "traceback");
  assert.equal(traceIdFromTraceparent("not-a-trace"), undefined);
});

async function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });
}

async function waitForPort(port, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/metrics`);
      if (response.ok) return;
    } catch {
      // not ready yet
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("MCP server did not start");
}

const python = process.env.INCIDENT_PLATFORM_PYTHON;

test("round-trips against a live MCP server", { skip: !python && "set INCIDENT_PLATFORM_PYTHON to run" }, async () => {
  const port = await freePort();
  const reports = mkdtempSync(join(tmpdir(), "incident-reports-"));
  const server = spawn(python, ["-m", "incident_agents.mcp.server"], {
    env: {
      PATH: process.env.PATH,
      PYTHONPATH: agentsDir,
      MCP_TRANSPORT: "streamable-http",
      MCP_SERVER_HOST: "127.0.0.1",
      MCP_SERVER_PORT: String(port),
      MCP_ANALYZE_VIA_TEMPORAL: "false",
      MCP_APPLICATIONS: "service-a:token-a:INC-ServiceA-,service-b:token-b:INC-ServiceB-",
      INCIDENT_REPORT_DIR: reports,
      INCIDENT_LLM_ENABLED: "false",
      GITHUB_ENABLED: "false",
      INCIDENT_SOURCE_ROOTS: reports,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  server.stderr.on("data", (chunk) => { stderr += chunk; });
  try {
    await waitForPort(port);
    const url = `http://127.0.0.1:${port}/mcp`;

    await assert.rejects(
      new IncidentMCPClient({ url, token: "wrong" }).listTools(),
      (error) => error.status === 401,
    );

    const client = new IncidentMCPClient({ url, token: "token-a" });
    const tools = await client.listTools();
    assert.ok(tools.some((tool) => tool.name === "analyze_incident"));

    const error = new Error("upstream request exceeded 30s");
    error.name = "TimeoutError";
    const args = exceptionToIncident(error, { incidentIdPrefix: "INC-ServiceA-", component: "service-a" });
    const report = await client.analyzeIncident(args);
    assert.equal(report.incident_id, args.event.incident_id);
    assert.equal(report.application_id, "service-a");

    const status = await client.waitForIncident(report.incident_id, { intervalMs: 100, timeoutMs: 5000 });
    assert.equal(status.incident_id, report.incident_id);
    const listed = await client.listIncidentReports();
    assert.deepEqual(listed.map((item) => item.incident_id), [report.incident_id]);

    await assert.rejects(
      client.analyzeIncident({ ...args, event: { ...args.event, incident_id: "INC-ServiceB-forged" } }),
      /must start with 'INC-ServiceA-'/,
    );

    const other = new IncidentMCPClient({ url, token: "token-b" });
    assert.deepEqual(await other.listIncidentReports(), []);
    await assert.rejects(other.getIncidentReport(report.incident_id), /not authorized/);
    await client.close();
    await other.close();
  } catch (error) {
    error.message += `\nServer stderr:\n${stderr.slice(-2000)}`;
    throw error;
  } finally {
    server.kill();
  }
});
