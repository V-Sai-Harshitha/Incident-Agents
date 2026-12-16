# External Enterprise MCP Client

The standalone `client.py` process requires only Python and the MCP client dependency. It does not import or run the MCP server, Temporal, workers, or Incident Agents.

## Architecture

```text
External enterprise machine
  -> HTTPS /mcp + bearer token
  -> central Caddy gateway
  -> incident-mcp
  -> Temporal IncidentWorkflow
  -> incident-worker
  -> Component, Evidence, RAC, and Report agents
  -> final report returned through MCP
```

## Install independently

Copy these two files to the external machine:

```text
client.py
requirements.txt
```

Then install in an isolated environment:

```bash
python3 -m venv client-venv
client-venv/bin/pip install -r requirements.txt
```

## Configure

Provide configuration through the environment or an approved secret manager:

```env
MCP_PUBLIC_URL=https://mcp.company.example/mcp
MCP_AUTH_TOKEN=secret-manager-value
MCP_CLIENT_TIMEOUT_SECONDS=180
MCP_TLS_VERIFY=true
MCP_TLS_CA_FILE=
```

`MCP_PUBLIC_URL` is the public HTTPS endpoint of the central MCP gateway. `MCP_SERVER_URL` is still accepted as a fallback for backward compatibility but should not be used for external deployment. For a private company CA, set `MCP_TLS_CA_FILE` to the CA bundle path. Never disable TLS verification for a remote endpoint.

For local testing against `http://127.0.0.1:8001/mcp`:

```env
MCP_PUBLIC_URL=http://127.0.0.1:8001/mcp
MCP_TLS_VERIFY=false
```

## Discover tools

```bash
MCP_PUBLIC_URL=https://mcp.company.example/mcp \
MCP_AUTH_TOKEN="$MCP_AUTH_TOKEN" \
  client-venv/bin/python client.py --discover-only
```

The output contains every server-advertised tool with its description, input schema, and output schema. The client does not maintain a hardcoded tool catalog.

## Submit the order-service test incident

```bash
MCP_PUBLIC_URL=https://mcp.company.example/mcp \
MCP_AUTH_TOKEN="$MCP_AUTH_TOKEN" \
  client-venv/bin/python client.py \
  --incident-id INC-Backend-20260907-001 \
  --service order-service \
  --severity HIGH \
  --timestamp 2026-09-07T16:00:00Z \
  --description "Order creation requests are failing with HTTP 500 errors." \
  --error "Database connection timeout" \
  --error-type DatabaseConnectionTimeout \
  --endpoint "POST /api/orders" \
  --environment production
```

To verify configured Loki and Prometheus collection before analysis, add:

```bash
--collect-observability \
--logql '{application="order-service"}' \
--promql 'up{job="fastapi-order-service"}'
```

The client invokes the dynamically discovered `collect_incident_evidence` tool, merges collected evidence with the enterprise error evidence, and then calls `analyze_incident`. GitHub remains an independently discovered optional tool and is only callable when the central deployment enables and configures it.

The scenario is translated into the existing `analyze_incident` contract:

```json
{
  "event": {
    "incident_id": "INC-Backend-20260907-001",
    "incident_timestamp": "2026-09-07T16:00:00Z",
    "source": "external-enterprise-application",
    "event_type": "application_error",
    "component": "order-service",
    "severity": "HIGH",
    "message": "Order creation requests are failing with HTTP 500 errors. Cause observed: Database connection timeout.",
    "metadata": {
      "environment": "production",
      "http_status": 500,
      "error": {
        "type": "DatabaseConnectionTimeout",
        "message": "Database connection timeout",
        "layer": "database",
        "endpoint": "POST /api/orders"
      }
    }
  },
  "evidence": {
    "items": [
      {
        "source": "external-enterprise-application",
        "timestamp": "2026-09-07T16:00:00Z",
        "message": "Order creation requests are failing with HTTP 500 errors. Cause observed: Database connection timeout.",
        "component": "order-service",
        "kind": "error",
        "labels": {
          "service": "order-service",
          "environment": "production"
        },
        "metadata": {
          "environment": "production",
          "http_status": 500,
          "error": {
            "type": "DatabaseConnectionTimeout",
            "message": "Database connection timeout",
            "layer": "database",
            "endpoint": "POST /api/orders"
          }
        }
      }
    ],
    "source_health": {
      "external-enterprise-application": "provided"
    }
  }
}
```

This uses the existing `IncidentEvent`, `EvidenceBundle`, and `RawEvidence` schemas. No MCP contract is added or changed.

## Failure output

The client exits with status 2 and emits JSON identifying one of these stages:

```text
configuration
network
handshake
tool_discovery
tool_invocation
timeout
```

The token is never printed in normal or error output.

## Product-manager demonstration

1. Open the Temporal UI and incident report dashboard on the central deployment.
2. On a separate laptop, show that only the two standalone client files are present.
3. Run `--discover-only` and point out that the tool names and schemas came from the remote server.
4. Run the structured order-service command.
5. Show `invoked_tool: analyze_incident` and `report.status: SUCCESS` in client output.
6. In Temporal UI, show the matching `incident-workflow-<incident-id>` completed on `incident-task-queue`.
7. Open the matching JSON report and show the component, database timeout, evidence, root cause, and recommendations.

## Remote validation status

No real AWS hostname, DNS value, bearer token, or remote access target is configured in this repository. Replace the placeholder endpoint and run these commands from a separate machine once those values are available. Local HTTPS validation does not count as remote AWS verification.
