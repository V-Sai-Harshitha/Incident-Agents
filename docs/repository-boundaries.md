# Repository Boundaries

## Incident Platform

`incident-platform/` owns incident ingestion, persistence, evidence collection, component detection, RAC, reports, approvals, MCP, Temporal, and platform observability. It has no runtime dependency on Order Management.

Its public integration boundary is the Streamable HTTP MCP endpoint, including report generation (`analyze_incident` / `submit_incident_analysis`) and report retrieval (`get_incident_report` / `list_incident_reports`) for all external applications. See `docs/external-mcp-report-access.md`. The AWS path is:

```text
External application -> HTTPS :443 -> Caddy -> incident-mcp:8001 -> Temporal -> incident-worker
```

The Incident API and dashboard are administrative interfaces and remain private in the AWS Compose override.

## Order Management Demo

The Order Management demo is a separate external application kept outside this repository. It owns orders, Order users/sessions, its database, and its frontend. It contains no Incident Agent, RAC, Evidence Agent, report generator, MCP server, or Temporal workflow implementation.

Failures are translated into incident events and submitted to `INCIDENT_MCP_URL`. The application does not import `incident_agents`.

## Python client

`clients/python/` owns reusable endpoint configuration, TLS/bearer authentication, MCP discovery, and tool invocation. It does not import either application.

## Database boundary

The Incident Platform MySQL service owns:

- `incident_platform` application database
- `incident_analyses`
- `incident_approvals`
- platform operator `users` and `auth_sessions`
- Temporal `temporal` and `temporal_visibility` databases

Order Management owns a separate MySQL service and `order_db` containing:

- `orders`
- Order `users`
- Order `auth_sessions`

No application queries the other application's database.

The former combined MySQL volume is not deleted or automatically migrated. Before production cutover, back it up and migrate incident/operator tables to the platform database and order/user tables to the Order database using an approved database migration procedure. The separation Compose files create new named volumes and do not run destructive migration commands.

## Source evidence

The platform no longer mounts Order source code. External applications should include traceback/source evidence in the incident payload, configure an authorized GitHub repository, or place an authorized source snapshot under the platform's `evidence-sources/` directory. The Order integration includes its failing source snippet when available.

## Observability

Loki, Prometheus, and Promtail remain platform services. Prometheus scrapes the Incident API and platform MySQL exporter. Promtail reads platform API/MySQL log files. External applications submit structured evidence through MCP and frontend events through the Incident API telemetry endpoint. Remote log or metric shipping requires configuration by the external application; no new observability protocol was introduced.

## Runtime independence

- Platform Docker build contexts are rooted at `incident-platform/`.
- The Order demo is built and run from its own directory outside this repository.
- Neither runtime uses relative paths into the other directory.
- Generated reports are retained under `incident-platform/reports/`.
- Order logs are retained in the demo's own `logs/` directory.
