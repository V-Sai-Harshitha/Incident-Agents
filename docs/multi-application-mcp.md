# Multi-application MCP identity and report access

## Goal

One central Incident Platform serves many independent applications.

- Each application authenticates with its own bearer token.
- The MCP server derives `application_id` from the validated token.
- Reports are stamped with that identity.
- List, get, status, and resource reads are limited to the caller's reports.
- An application can only create incidents inside its own incident ID prefix.
- A report owned by one application can never be overwritten by another.

Do **not** trust an `application_id` field supplied in tool arguments.

## Register an application in the portal (recommended)

Admins open **Applications** in the Incident Operations portal (`/api/dashboard`), enter a name and description, and choose permissions. The platform generates the Application ID, the incident ID prefix, and a bearer token that is shown once. Tokens are stored only as SHA-256 hashes in MySQL and can be added, rotated with a grace period, revoked, or disabled together by deactivating the application. API: `/api/admin/applications` (portal admin login required).

| Permission | Allows |
|---|---|
| `incidents:submit` | `analyze_incident`, `submit_incident_analysis`, and the analysis helper tools |
| `incidents:read` | `get_incident_report`, `list_incident_reports`, `incident://reports/{id}` |
| `incidents:status` | `get_incident_status` |
| `logs:write` | `POST /v1/logs` |

## Register an application in configuration (static)

1. Choose a stable ID, for example `service-a`.
2. Generate a high-entropy secret token.
3. Choose an incident ID prefix, for example `INC-ServiceA-`.
4. Add the application to the platform configuration:

```bash
MCP_APPLICATIONS=service-a:SERVICE_A_SECRET:INC-ServiceA-,service-b:SERVICE_B_SECRET:INC-ServiceB-
```

Or use a JSON file through `MCP_APPLICATIONS_FILE` (mount it as a secret in production). The JSON form also supports token rotation and expiry, per-application rate limits, and webhooks:

```json
{
  "applications": [
    {
      "id": "service-a",
      "name": "Service A",
      "incident_id_prefix": "INC-ServiceA-",
      "tokens": [
        "CURRENT_SECRET",
        { "token": "PREVIOUS_SECRET", "expires_at": "2026-12-31T00:00:00Z" }
      ],
      "rate_limit_per_minute": 600,
      "webhook_url": "https://service-a.example.com/hooks/incidents",
      "webhook_secret": "WEBHOOK_SECRET"
    },
    {
      "id": "service-b",
      "name": "Service B",
      "token": "SERVICE_B_SECRET",
      "incident_id_prefix": "INC-ServiceB-"
    }
  ]
}
```

A full example is in `incident-platform/infra/mcp-applications.example.json`.

5. Keep `MCP_AUTH_TOKEN` (or `MCP_AUTH_TOKEN_FILE`) only for the platform operator (`platform-operator`, `access_all=true`).

The registry is cached and reloaded automatically when the settings or the file change.

## Rotating a token

1. Add the new token next to the old one: `service-a:NEW|OLD:INC-ServiceA-` or a second entry in `tokens`.
2. Restart `incident-mcp` and `incident-worker` (compact form), or update the JSON file.
3. Move the application to the new token.
4. Remove the old token, or give it an `expires_at` so it stops working on its own.

## External application configuration

```env
INCIDENT_MCP_URL=https://<incident-domain>/mcp
INCIDENT_MCP_AUTH_TOKEN=<this-app-secret>
MCP_TLS_VERIFY=true
```

For local development only: `INCIDENT_MCP_URL=http://127.0.0.1:8001/mcp` and `MCP_TLS_VERIFY=false`.

Never put the MCP token in frontend JavaScript. The host backend holds the credential and exposes `/api/incidents*`.

## Limits and errors

| Situation | Result |
|---|---|
| Missing, unknown, or expired token | HTTP 401 |
| More requests than the rate limit allows | HTTP 429 with `Retry-After` |
| `incident_id` outside the registered prefix | Tool error: `incident_id must start with ...` |
| Reading another application's report | Tool error: `not authorized` |

## Webhooks

When a webhook is configured, the platform sends `POST <webhook_url>` every time one of the application's reports is saved (analysis finished, approval requested, decision recorded, recovery executed).

Headers:

- `X-Incident-Event: incident.report.updated`
- `X-Incident-Timestamp`: Unix seconds
- `X-Incident-Signature: sha256=<hex>`: HMAC-SHA256 of `"<timestamp>.<raw body>"` with `webhook_secret`

The body holds identifiers and status (`incident_id`, `status`, `phase`, `severity`, `fingerprint`, `occurrence_count`), not the full report. Fetch the report with `get_incident_report`. Both clients include a verifier: `verify_webhook_signature` (Python) and `verifyWebhookSignature` (TypeScript).

## MCP tools for report access

| Tool | Purpose |
|------|---------|
| `analyze_incident` | Analyze and return the full report |
| `submit_incident_analysis` | Start analysis and return immediately |
| `list_incident_reports` | Caller's reports, with filters |
| `get_incident_report` | One full report owned by the caller |
| `get_incident_status` | Analysis and recovery status |

Resource URI:

```text
incident://reports/{incident_id}
```

## Optional per-application settings (JSON registry)

| Field | Purpose |
|---|---|
| `webhook_statuses` | Only send webhooks for these statuses or phases, e.g. `["PENDING_APPROVAL", "recovery_verified"]` |
| `webhook_min_severity` | Only send webhooks at or above this severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |
| `github_repository` | `owner/name` used for commit evidence and to match GitHub webhooks to this application |
| `github_token` | Read-only token for that repository (falls back to `GITHUB_TOKEN`) |
| `github_webhook_secret` | Secret of that repository's GitHub webhook (falls back to `GITHUB_WEBHOOK_SECRET`) |
| `telemetry_key` | Public, publishable key that browser telemetry sends to identify this application |
| `telemetry_origins` | Browser origins allowed to send telemetry with that key |

## Connect GitHub

1. Set `GITHUB_ENABLED=true` and either the global `GITHUB_REPOSITORY`/`GITHUB_TOKEN` or per-application `github_repository`/`github_token`. A fine-grained token with read access to *Contents*, *Pull requests*, and *Actions* is enough.
2. In the repository settings add a webhook:
   - Payload URL: `https://<incident-domain>/github/webhook`
   - Content type: `application/json`
   - Secret: the value of `github_webhook_secret` (or `GITHUB_WEBHOOK_SECRET`)
   - Events: **Workflow runs** and **Deployment statuses**
3. Failed runs and deployments now create incidents owned by the application whose `github_repository` matches (incident IDs use its prefix plus `gh-run-…` or `gh-deploy-…`). Every other incident of that application also gets the commits and pull requests from the hour before it happened.

## Ship application logs

Send logs with the same bearer token to `POST https://<incident-domain>/v1/logs`:

```json
{"logs": [{"timestamp": "2026-01-15T10:00:00Z", "level": "error", "message": "payment timeout",
           "trace_id": "4bf92f35...", "request_id": "req-1", "labels": {"service": "api"}}]}
```

The platform always labels the stream with your application ID; you cannot write into another application's stream. Up to 500 entries per request. The Python client provides `IncidentLogHandler` (a standard `logging` handler) and `send_logs`; the TypeScript client provides `sendLogs`.

## Browser telemetry

Load `frontend-telemetry.js` and point it at the public endpoint with your publishable key:

```js
FrontendTelemetry.init({
  endpoint: "https://<incident-domain>/telemetry/frontend",
  key: "pk_service_a_public_identifier",
  application: "service-a-web",
});
```

## Minimal new-app checklist

1. Register credentials on the platform.
2. Use `clients/python` (`incident_mcp_client`), `clients/typescript` (`@incident-platform/mcp-client`), or any MCP 2.0 client.
3. Add a backend `/api/incidents` adapter.
4. Install `@incident-platform/incident-ui` and render `<IncidentReports apiBaseUrl="/api/incidents" />`.
