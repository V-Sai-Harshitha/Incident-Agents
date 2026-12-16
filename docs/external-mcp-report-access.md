# External Application Report Access (Generic MCP Contract)

The Incident Platform exposes incident analysis **and report retrieval** over the
public Streamable HTTP MCP endpoint. External applications never need the
platform source tree, its database, or its `reports/` directory.

The full machine-readable contract (tool names, input and output JSON Schemas,
version) is published in `incident-platform/schemas/mcp-tools.json`.

## Public boundary

```text
External app
  -> INCIDENT_MCP_URL (.../mcp)
  -> tools below
  -> render report fields in the external app's own UI
```

Administrative surfaces (`/api/dashboard`, Temporal UI, the report database) are
for platform operators, not for embedding in every application.

## MCP tools for every external app

| Tool | Purpose |
|------|---------|
| `analyze_incident` | Run the pipeline and **return the full report** in the MCP response |
| `submit_incident_analysis` | Start analysis; returns `{incident_id, workflow_id, status}` |
| `get_incident_report` | Fetch a stored report by `incident_id` (application-scoped) |
| `list_incident_reports` | List the caller's reports; filters include status, severity, type, search, dates, fingerprint, offset |
| `get_incident_status` | Current analysis and recovery status, with a simplified `phase` |

See also `docs/multi-application-mcp.md` for per-application credentials and webhooks.

## Recommended external pattern

1. On failure, call `submit_incident_analysis`.
2. Wait for the report: poll `get_incident_status` until `phase` is no longer
   `analysis_in_progress`, or receive a webhook.
3. Call `get_incident_report(incident_id)`.
4. Show `summary`, `root_cause`, `component`, and `recommended_actions` in **your** UI.

`analyze_incident` does all of this in one call but keeps the HTTP request open
until analysis finishes (up to several minutes).

### Repeated failures

If the same failure (same application, component, error type, file, function,
and endpoint) is reported again within `INCIDENT_DEDUPLICATE_WINDOW_SECONDS`, the
platform does not start a new analysis:

- `submit_incident_analysis` returns `status: "DEDUPLICATED"` and the `incident_id`
  of the existing incident.
- `analyze_incident` returns the existing report.
- The report's `occurrence_count` increases and the new ID is added to
  `duplicate_incident_ids`.

### Python

```python
from incident_mcp_client import IncidentMCPClient, exception_to_incident

async with IncidentMCPClient() as client:
    try:
        handle_request()
    except Exception as exc:
        arguments = exception_to_incident(exc, incident_id_prefix="INC-ServiceA-", component="service-a")
        report = await client.submit_and_wait(arguments)
    items = await client.list_incident_reports(limit=20)
```

### TypeScript

```ts
import { IncidentMCPClient, exceptionToIncident } from "@incident-platform/mcp-client";

const client = IncidentMCPClient.fromEnv();
const submission = await client.submitIncidentAnalysis(
  exceptionToIncident(error, { incidentIdPrefix: "INC-ServiceA-", component: "service-a" }),
);
await client.waitForIncident(submission.incident_id);
const report = await client.getIncidentReport(submission.incident_id);
```

### Trace evidence

Include an OpenTelemetry trace in either form:

- `event.metadata.trace_id` (or `metadata.request_context.trace_id`). When the
  platform has `TRACE_QUERY_URL` set, it fetches the trace from the trace backend.
- `event.metadata.otlp_traces`: an OTLP/JSON trace document. Error spans and their
  exception events become evidence.

Both clients attach the trace ID automatically when it is available.

## What external apps must implement

- MCP client configuration (`INCIDENT_MCP_URL`, token, TLS)
- Their own UI page that renders the report JSON

They do **not** implement agents, Temporal, or report storage.
