# Local Deployment

## Configure

```bash
cp .env.example .env
chmod 600 .env
```

Replace database placeholders. Optional LLM and GitHub integrations remain disabled unless explicitly configured.

## Start

```bash
docker compose --env-file .env -f infra/compose.yml up --detach --build
docker compose --env-file .env -f infra/compose.yml ps
```

## Private local endpoints

- MCP: `http://127.0.0.1:8001/mcp`
- Incident API: `http://127.0.0.1:8000`
- Dashboard: `http://127.0.0.1:8000/api/dashboard`
- Temporal: `127.0.0.1:7233`
- Temporal UI: `http://127.0.0.1:8233`
- Loki: `http://127.0.0.1:3100`
- Prometheus: `http://127.0.0.1:9090`

## Validate

```bash
curl -fsS http://127.0.0.1:8000/health
INCIDENT_MCP_URL=http://127.0.0.1:8001/mcp \
MCP_TLS_VERIFY=false \
  python scripts/validate-mcp-deployment.py
```

The validator performs tool discovery, calls `analyze_incident`, and checks the returned report structure without importing Order Management.

## External applications

External applications submit events through MCP. Browser telemetry may be sent to the private Incident API `/api/telemetry/frontend` endpoint where network policy permits. External applications are responsible for supplying incident-scoped logs, metrics, source snippets, or repository identity when those artifacts are not available to the platform collectors.
