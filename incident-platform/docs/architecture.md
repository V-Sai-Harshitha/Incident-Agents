# Incident Platform Architecture

```text
External applications
        |
        | IncidentEvent + EvidenceBundle over MCP
        v
Caddy HTTPS gateway
        |
        v
Incident MCP server
        |
        v
Temporal IncidentWorkflow
        |
        v
Incident worker
        |
        +-- Component Agent
        +-- Evidence Agent
        +-- RAC
        +-- Report Agent
        |
        v
IncidentReport
```

The MCP server is a thin interface over the existing `incident_agents` package. `analyze_incident` executes through Temporal by default. The worker collects configured Loki, Prometheus, repository, and optional GitHub evidence, then preserves the existing Component -> Evidence -> RAC -> Report sequence.

The Incident API persists incidents and approval state, serves the private dashboard, receives frontend telemetry, and calls the internal MCP endpoint. It has a platform-owned MySQL database. Temporal uses separate databases in the same platform MySQL service.

The platform has no Order Management imports, models, routes, schemas, services, frontend, or database dependencies.

## Evidence boundary

External applications may provide structured evidence directly. Local source discovery is limited to the authorized `evidence-sources/` mount. Optional GitHub collection remains controlled by the existing GitHub environment configuration.

## Network boundary

The AWS deployment publishes only Caddy ports 80 and 443. Caddy authenticates `/mcp` with a bearer token and proxies to `incident-mcp:8001`. Incident API, Temporal, Temporal UI, MySQL, Loki, Prometheus, and exporters stay internal.
