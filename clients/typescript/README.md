# Incident Platform TypeScript Client

A dependency-free TypeScript client for the Incident Platform MCP endpoint (MCP Streamable HTTP). Runs on Node.js 18+ and any runtime with `fetch`.

Use it from your **backend**. The token identifies your application; never ship it to browsers.

## Install

```bash
npm install ../path/to/clients/typescript   # or the published @incident-platform/mcp-client
```

## Configure

```env
INCIDENT_MCP_URL=https://incidents.example.com/mcp
INCIDENT_MCP_AUTH_TOKEN=<application token>
INCIDENT_MCP_TIMEOUT_SECONDS=180
```

Plain HTTP is accepted only for `localhost`/`127.0.0.1`. For a private certificate authority, set `NODE_EXTRA_CA_CERTS`.

## Report an incident

```ts
import { IncidentMCPClient, exceptionToIncident } from "@incident-platform/mcp-client";

const client = IncidentMCPClient.fromEnv();

try {
  await handleRequest();
} catch (error) {
  const args = exceptionToIncident(error, {
    incidentIdPrefix: "INC-ServiceA-",   // your registered prefix
    component: "service-a",
    endpoint: "POST /api/resource",
    traceparent: request.headers["traceparent"], // optional: links OpenTelemetry traces
  });
  const submission = await client.submitIncidentAnalysis(args);
  if (submission.status === "DEDUPLICATED") {
    // Same failure as a recent incident; submission.incident_id is that incident.
  }
  await client.waitForIncident(submission.incident_id);
  const report = await client.getIncidentReport(submission.incident_id);
  console.log(report.root_cause);
}
```

## Read reports

```ts
const recent = await client.listIncidentReports({ status: "PENDING_APPROVAL", limit: 20 });
const status = await client.getIncidentStatus(recent[0].incident_id);
await client.close();
```

## Ship logs

```ts
await client.sendLogs([
  { level: "error", message: "payment timeout", request_id: "req-1", labels: { service: "api" } },
]);
```

Logs are stored under your application's identity and added as evidence to your incidents.

## Verify webhooks

```ts
import { verifyWebhookSignature } from "@incident-platform/mcp-client";

app.post("/hooks/incidents", express.raw({ type: "application/json" }), (req, res) => {
  const ok = verifyWebhookSignature(
    process.env.INCIDENT_WEBHOOK_SECRET!,
    req.body,
    req.header("X-Incident-Timestamp") ?? "",
    req.header("X-Incident-Signature") ?? "",
  );
  if (!ok) return res.sendStatus(401);
  const payload = JSON.parse(req.body.toString("utf8"));
  // payload.incident_id, payload.phase, ...
  res.sendStatus(204);
});
```

## Errors

`IncidentMCPClientError` carries `status` for HTTP failures (`401` bad or expired token, `429` rate limited) and `code` for MCP protocol errors. Tool errors (for example an incident ID outside your prefix) are raised with the server's message.

## Develop

```bash
npm ci
npm run build
INCIDENT_PLATFORM_PYTHON=/path/to/python npm test   # also runs a live test against a local MCP server
```

Types follow the published contract in `incident-platform/schemas/mcp-tools.json`.

## Submitting without observability tools

No Loki, Prometheus, GitHub, tracing, or database monitoring is ever required.
The platform analyzes whatever the application sends — even a single error
message — and the report's `evidence_collection` shows exactly which evidence
sources were available, with `hypotheses` clearly separated from confirmed
findings.

```typescript
import { IncidentMCPClient, errorToIncident } from "incident-mcp-client";

// 1. Error message only
const messageOnly = errorToIncident("Payment gateway returned HTTP 502", {
  incidentIdPrefix: "INC-Backend-",  // use the prefix the platform admin gave you
  component: "checkout-service",
});
const report1 = await client.analyzeIncident(messageOnly);

// 2. Error with stack trace — use exceptionToIncident (see Usage above).

// 3. Error message with logs and additional context
const withLogs = errorToIncident("Database connection timed out after 30s", {
  incidentIdPrefix: "INC-Backend-",
  component: "checkout-service",
  errorType: "OperationalError",
  logs: [
    "2026-12-02T09:59:58Z INFO connecting to order-db",
    "2026-12-02T10:00:28Z ERROR connection timed out",
  ],
  metadata: { environment: "production" },
});
const report2 = await client.analyzeIncident(withLogs);
```

Reading the result: `evidence_collection` (per-source status), `hypotheses`
(inferred possibilities with their basis), `analysis_limitations`, and
`root_cause` (only when evidence establishes it).
