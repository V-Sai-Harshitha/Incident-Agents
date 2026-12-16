# Incident Platform Python Client

This package connects external applications to the Incident Platform through its public Streamable HTTP MCP endpoint. It does not import Incident Platform agents, Temporal workflows, database models, or server code.

## Configuration

```env
INCIDENT_MCP_URL=https://incidents.example.com/mcp
INCIDENT_MCP_AUTH_TOKEN=replace-through-secret-management
INCIDENT_MCP_TIMEOUT_SECONDS=180
MCP_TLS_VERIFY=true
MCP_TLS_CA_FILE=
```

`MCP_PUBLIC_URL` and `MCP_AUTH_TOKEN` remain supported aliases. Remote endpoints require HTTPS and a bearer token. Plain HTTP is accepted only for localhost when `MCP_TLS_VERIFY=false`.

## Usage

```python
from incident_mcp_client import IncidentMCPClient

async with IncidentMCPClient() as client:
    tools = await client.discover_tools()
    report = await client.analyze_incident({"event": event, "evidence": evidence})
```

The caller owns incident construction and evidence collection. See `examples/order_management.py` for an external application example.


## Fetching reports (generic for all external apps)

```python
async with IncidentMCPClient() as client:
    report = await client.analyze_incident({"event": event, "evidence": evidence})
    # async path:
    # submission = await client.submit_incident({...})
    # report = await client.get_incident_report(submission["incident_id"])
    items = await client.list_incident_reports(limit=20, incident_id_prefix="INC-")
```

See `docs/external-mcp-report-access.md` in the repository root.

## Submit and wait

`analyze_incident` holds the request open until analysis finishes. For production, submit durably and wait:

```python
from incident_mcp_client import IncidentMCPClient, exception_to_incident

async with IncidentMCPClient() as client:
    try:
        handle_request()
    except Exception as exc:
        arguments = exception_to_incident(
            exc,
            incident_id_prefix="INC-ServiceA-",  # your registered prefix
            component="service-a",
            endpoint="POST /api/resource",
        )
        report = await client.submit_and_wait(arguments)
```

`exception_to_incident` records the innermost frame (file, line, function) and attaches the active OpenTelemetry trace ID when `opentelemetry-api` is installed. `wait_for_incident(incident_id)` polls `get_incident_status` and returns once analysis is complete or the incident awaits approval.

If the same failure was reported recently, `submit_incident` returns `status: "DEDUPLICATED"` with the existing incident's ID.

## Verify webhooks

```python
from incident_mcp_client import verify_webhook_signature

ok = verify_webhook_signature(
    secret,
    raw_body,                                  # exact request bytes
    request.headers["X-Incident-Timestamp"],
    request.headers["X-Incident-Signature"],
)
```

## Ship logs

Logs are stored under your application's identity and added as evidence to your incidents (matched by time and by trace or request ID):

```python
import logging
from incident_mcp_client import IncidentLogHandler

logging.getLogger().addHandler(IncidentLogHandler(level=logging.WARNING, labels={"service": "api"}))
```

`IncidentLogHandler` batches records in a background thread and never raises into your application. Pass `request_id` or `trace_id` through `extra=` to link log lines to incidents. `send_logs(entries)` and `await client.send_logs(entries)` send entries directly.

## Submitting without observability tools

No Loki, Prometheus, GitHub, tracing, or database monitoring is ever required
to submit an incident. The platform analyzes whatever the application knows —
even a single error message — and records honestly which evidence sources were
available (`evidence_collection` in the report), which findings are confirmed,
and which are hypotheses.

```python
from incident_mcp_client import IncidentMCPClient, error_to_incident

# 1. Error message only
args = error_to_incident(
    "Payment gateway returned HTTP 502",
    incident_id_prefix="INC-Backend-",   # use the prefix the platform admin gave you
    component="checkout-service",
)
report = await client.call("analyze_incident", args)

# 2. Error message with stack trace — use exception_to_incident (see Usage above),
#    which captures type, message, file, line, function and the full traceback.

# 3. Error message with logs and additional context
args = error_to_incident(
    "Database connection timed out after 30s",
    incident_id_prefix="INC-Backend-",
    component="checkout-service",
    error_type="OperationalError",
    logs=[
        "2026-12-02T09:59:58Z INFO connecting to order-db",
        "2026-12-02T10:00:28Z ERROR connection timed out",
    ],
    context={"environment": "production", "region": "eu-west-1"},
)
report = await client.call("analyze_incident", args)
```

Reading the result:

- `report["evidence_collection"]` — per-source status (`collected`,
  `unavailable`, `not_configured`, `failed`, `skipped`) with item counts.
- `report["hypotheses"]` — possible causes inferred from limited evidence,
  each naming the observed fact it rests on.
- `report["analysis_limitations"]` — what the analysis could not examine.
- `report["root_cause"]` — the established cause when evidence proves it.
