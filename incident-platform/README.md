# Incident Platform

**A proposed open-source service that receives failure reports from any application and turns them into evidence-based incident reports.**

![Status](https://img.shields.io/badge/status-proposal-orange)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![MCP](https://img.shields.io/badge/MCP-2.0%20Streamable%20HTTP-purple)
![Temporal](https://img.shields.io/badge/workflows-Temporal-black)
![Docker Compose](https://img.shields.io/badge/deploy-Docker%20Compose-2496ED)

> **Status:** This is a proposal backed by a working reference implementation. We welcome feedback on the design, interfaces, and scope before we stabilize the API.

---

## Contents

- [Summary](#summary)
- [The problem](#the-problem)
- [The proposal](#the-proposal)
- [Goals and non-goals](#goals-and-non-goals)
- [Design](#design)
- [Incident sources](#incident-sources)
- [How an incident is analyzed](#how-an-incident-is-analyzed)
- [Human approval](#human-approval)
- [Integration contract](#integration-contract)
- [Data model](#data-model)
- [Security model](#security-model)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Deployment](#deployment)

---

## Summary

Incident Platform is a self-hosted service that does incident analysis for many applications at once. An application reports a failure over the [Model Context Protocol (MCP)](https://modelcontextprotocol.io). The platform then:

1. collects the evidence,
2. finds the component that failed,
3. explains the root cause,
4. recommends recovery steps,
5. saves a structured `IncidentReport`.

A person must approve any recovery step before it is acted on. Each application can see only its own reports.

The service uses widely adopted open-source tools: MCP, Temporal, FastAPI, MySQL, Loki, Prometheus, and Caddy. It runs with Docker Compose.

## The problem

When something fails in production, most teams handle it the same way:

- An engineer reads logs, metrics, and stack traces by hand to work out what broke.
- Each team builds its own error triage and report format. The results are inconsistent and hard to compare.
- Automated tools tend to repeat the last line of a stack trace as the "root cause", or suggest generic fixes such as "restart the service".
- AI-based tools may describe actions as completed when nobody performed them.
- Recovery steps are carried out with no audit trail showing who approved what.

## The proposal

We propose one shared service that any application can call. It provides a standard way to analyze incidents:

| Principle | What it means |
|---|---|
| **Protocol first** | Applications talk to the platform through an open protocol (MCP). They never import its code, so they can be written in any language. |
| **Evidence first** | Every conclusion must be traceable to supplied or collected evidence. When the evidence is not enough, the report says so. |
| **Human in the loop** | Recovery actions are recommendations. Acting on them requires explicit approval, and every approval is tied to the exact set of actions. |
| **Durable by design** | Analysis and approval run as Temporal workflows, so they survive retries and restarts. |
| **Multi-tenant** | Each application is identified by its own token, and access to reports is limited to the application that owns them. |
| **Self-hosted** | The platform runs on your own infrastructure with Docker Compose. It needs no external SaaS, and the LLM is optional. |

## Goals and non-goals

**Goals**

- One MCP endpoint that any application can use to report incidents.
- A consistent, typed `IncidentReport` for every incident.
- Root-cause analysis based on evidence, with honest uncertainty when the evidence is incomplete.
- An approval workflow with an audit trail and expiry.
- Strict separation between the applications that report incidents.
- Simple single-host deployment with private-by-default networking.

**Non-goals**

- Replacing your logging, metrics, or tracing stack. The platform reads from them.
- Automatically fixing production systems. Execution adapters run only approved actions, and the only built-in adapter is a read-only health check.
- Paging, on-call scheduling, or ticketing. These can be connected through integrations.
- Requiring Kubernetes or a particular cloud provider.

## Design

```mermaid
flowchart LR
  subgraph apps [Client applications]
    A1[Application A backend]
    A2[Application B backend]
  end

  subgraph platform [Incident Platform]
    GW[Caddy HTTPS gateway]
    MCP[incident-mcp<br/>MCP server]
    T[(Temporal)]
    W[incident-worker<br/>agent pipeline]
    API[incident-api<br/>dashboard and approvals]
    DB[(MySQL<br/>reports, incidents, approvals)]
    L[Loki]
    P[Prometheus]
  end

  A1 -- Bearer token --> GW
  A2 -- Bearer token --> GW
  GW --> MCP
  MCP -- IncidentWorkflow --> T
  T --> W
  W -- queries --> L
  W -- queries --> P
  W -- saves reports --> DB
  W -- signed webhooks --> A1
  MCP -- reads reports --> DB
  API -- internal MCP --> MCP
  API -- approval signals --> T
  API --> DB
```

| Component | Responsibility |
|---|---|
| `incident-mcp` | MCP server and the only integration point. Authenticates applications and starts workflows. |
| `incident-worker` | Temporal worker. Runs the analysis and approval workflows and the agent activities. |
| `incident-api` | Private operator API. Serves the dashboard, approval decisions, and browser telemetry intake. |
| `temporal` / `temporal-ui` | Workflow engine and its web UI |
| `mysql` | Incident reports, incident and approval records, operator accounts, and the Temporal databases |
| `loki` / `promtail` | Log storage and log shipping |
| `prometheus` / `mysqld-exporter` | Metrics storage; scrapes the platform's own metrics (pipeline duration, LLM fallbacks, collector errors, rate limits, webhooks) |
| `mcp-gateway` | Caddy HTTPS reverse proxy. It is the only public entry point in production. |

## Incident sources

| Source | How incidents arrive | Endpoint | Authentication |
|---|---|---|---|
| **Application backends** (any language) | The backend catches an exception and calls `submit_incident_analysis` / `analyze_incident` | `/mcp` | Application bearer token |
| **Browsers** | `frontend-telemetry.js` reports JavaScript errors, unhandled rejections, failed API calls, failed resources, and slow pages; the platform links them to backend incidents | `/telemetry/frontend` (public) or `/api/telemetry/frontend` | Publishable per-app key, origin allowlist, per-IP rate limit |
| **GitHub** | Failed GitHub Actions runs (`workflow_run`) and failed deployments (`deployment_status`) arrive as webhooks; failed jobs, failed steps, and the end of each job log become evidence | `/github/webhook` | `X-Hub-Signature-256` HMAC |
| **Prometheus alerts** | Rules in `monitoring/prometheus/alerts.yml` (MySQL down, connections near the limit, slow queries, lock waits, scrape targets down, API error rate, failing pipeline). The worker turns each firing alert into one incident | internal | — |
| **Databases** | Database errors raised in application code arrive with the backend's exception. The platform's own MySQL writes its error and slow-query logs to Loki and is watched by the alert rules | — | — |

Applications can also **ship their logs** to `POST /v1/logs` (same bearer token). The logs are stored under the application's identity and are added as evidence to that application's incidents, matched by time and by trace, request, or correlation ID.

Evidence added to every incident when available:

| Evidence | Source |
|---|---|
| Supplied evidence | Whatever the caller sends (tracebacks, source snippets, context) |
| Application logs | Loki, only the owning application's stream |
| Platform and MySQL logs | Loki (Promtail ships the operator API log and MySQL error/slow logs) |
| Metrics | Prometheus queries supplied by the caller |
| Traces | OTLP/JSON in the event, or fetched from `TRACE_QUERY_URL` by `trace_id` |
| Source code | Authorized read-only snapshots in `evidence-sources/` |
| Code changes | GitHub commits, pull requests, and diffs from the hour before the incident, from the application's own repository |

## How an incident is analyzed

```mermaid
flowchart TD
  E[IncidentEvent and EvidenceBundle] --> C{Evidence supplied?}
  C -- yes --> S[Use the supplied evidence]
  C -- no --> Q[Query Loki and Prometheus<br/>around the incident time]
  S --> TR[Add OpenTelemetry trace spans<br/>supplied or fetched by trace_id]
  Q --> TR
  TR --> RE[Add source-code evidence<br/>from authorized source roots]
  RE --> CA[Component Agent]
  CA --> EA[Evidence Agent]
  EA --> RAC[Root-Cause Analysis Agent]
  RAC --> RA[Report Agent]
  RA --> OUT[IncidentReport]
```

1. **Evidence collection.** The incident event itself is evidence first: the error message, structured error metadata, traceback, and log lines the application submits become application-sourced evidence items (provenance `submitted_by_application`), so even an incident containing nothing but an error message is fully analyzed. Evidence sent by the application is used next. If none is sent, the platform queries Loki and Prometheus around the incident timestamp. It also adds OpenTelemetry spans (from an OTLP/JSON document in the event, or fetched from a trace backend by `trace_id`), source code from authorized read-only folders with secrets redacted, and recent GitHub commits and pull requests. Every source records an independent status — `collected` (a successful empty search counts), `unavailable`, `failed`, `not_configured`, or `skipped` — in the report's `evidence_collection` list. One integration failing never stops the others, and no integration is ever required.
2. **Component Agent.** Matches the evidence against known failure patterns. It returns the affected component, incident type, category, severity, and a confidence level based on how close the evidence is in time to the incident.
3. **Evidence Agent.** Sorts the evidence into *primary*, *supporting*, *stale*, and *unrelated* using a configurable time window. It also lists what evidence is missing.
4. **Root-Cause Analysis (RAC) Agent.** Explains the root cause, the technical details, and the business impact. It also lists recovery, verification, and preventive actions. It looks for the first failure in application code, not just the last line of the stack trace, and never directs a change into library code. Database errors whose message states the cause (missing table or column, access denied, duplicate key, foreign key or NOT NULL violation, deadlock, lock timeout, connection limits, and more) are recognized and reported as established causes. If the evidence does not prove a cause, it says so and recommends a specific check to confirm one — and instead of guessing, it emits `hypotheses` (possible causes, each tied to the observed fact that suggests it) plus `analysis_limitations` (what could not be examined). Nothing is fabricated: logs, metrics, commits, or query results that do not exist are never described. An LLM can be plugged in through PydanticAI. Without one, a conservative rule-based analysis runs instead.
5. **Report Agent.** Extracts the actual error: type, message, file, line, function, and endpoint. It then builds the final `IncidentReport`, including related browser events, a GitHub summary, and each agent's raw output.

## Human approval

If a report contains recovery actions, a separate approval workflow starts:

```mermaid
stateDiagram-v2
  [*] --> SUCCESS: no recovery actions
  [*] --> PENDING_APPROVAL: recovery actions recommended
  PENDING_APPROVAL --> REJECTED: operator rejects with reason
  PENDING_APPROVAL --> EXPIRED: timeout elapsed
  PENDING_APPROVAL --> APPROVED: operator approves exact action set
  APPROVED --> EXECUTING
  EXECUTING --> APPROVED_BUT_NOT_EXECUTABLE: no execution adapter
  EXECUTING --> EXECUTION_FAILED
  EXECUTING --> VERIFYING: execution succeeded
  VERIFYING --> RESOLVED
  VERIFYING --> VERIFICATION_FAILED
```

- Each approval is tied to an `approval_id`, an `action_set_version`, and a SHA-256 hash of the action set. If the actions change, the old approval no longer applies.
- Approvals expire after a configurable timeout.
- Most recommended actions are `MANUAL` instructions for people and are never executed. When no executable action is approved, the result is `APPROVED_BUT_NOT_EXECUTABLE`; the platform never claims a recovery it did not perform.
- **Execution adapters** run approved actions that are marked executable. They are off by default (`INCIDENT_EXECUTION_ADAPTERS`). The built-in `http_health_check` adapter sends a read-only GET to hosts in `INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS`; when an incident carries `metadata.health_check_url`, the report includes a health-check action that confirms recovery. Custom adapters are loaded as `module:Class` and provide `execute` and `verify`.

## Integration contract

### MCP tools

| Tool | Purpose |
|---|---|
| `analyze_incident` | Run the full pipeline and wait for the `IncidentReport` |
| `submit_incident_analysis` | Start the workflow and return `incident_id` and `workflow_id` immediately (`status` is `DEDUPLICATED` for a repeated failure) |
| `get_incident_report` | Fetch one report owned by the caller |
| `list_incident_reports` | List the caller's reports. Filter by status, severity, type, source, text, date, or fingerprint, with pagination. |
| `get_incident_status` | Analysis, approval, execution, and verification status, plus a simplified `phase` |
| `identify_component` | Run only the Component Agent |
| `collect_incident_evidence` | Collect and classify evidence |
| `collect_github_evidence` | Collect recent commits and pull requests |
| `analyze_root_cause` | Run only the RAC agent on prepared findings |
| `generate_incident_report` | Build a report from prepared findings |

**Resource:** `incident://reports/{incident_id}`

Most applications only need `submit_incident_analysis` followed by the three read tools. `analyze_incident` does everything in one call but holds the request open until analysis finishes.

The full contract, with JSON Schemas for every input and output, is published in [`schemas/mcp-tools.json`](schemas/mcp-tools.json) and versioned (`contract_version`). Regenerate it with `incident-agents-export-schema schemas/mcp-tools.json`.

### Repeated failures

A failure is fingerprinted from its application, component, error type, file, function, and endpoint (line numbers and IDs are ignored). When the same fingerprint arrives again within `INCIDENT_DEDUPLICATE_WINDOW_SECONDS`, no new analysis runs: the existing report's `occurrence_count` goes up and the new ID is added to `duplicate_incident_ids`.

### Knowing when a report is ready

- **Polling:** `get_incident_status` returns a `phase` such as `analysis_in_progress`, `analysis_completed`, or `awaiting_human_approval`. The clients' `wait_for_incident` / `waitForIncident` helpers do this.
- **Webhooks:** register a `webhook_url` and `webhook_secret` for the application. Every report change, and every repeated occurrence of the same failure, is sent as a signed `incident.report.updated` event (HMAC-SHA256 over `"<timestamp>.<body>"`). The body holds identifiers, status, category, incident type, component, and error type, never stack traces or root causes. Applications can filter by status or phase (`webhook_statuses`) and minimum severity (`webhook_min_severity`). Failed deliveries are retried with exponential backoff (`WEBHOOK_MAX_ATTEMPTS`).

### Example: reporting an incident

Use any MCP 2.0 client. Reference clients exist for Python ([`clients/python`](../clients/python)) and TypeScript ([`clients/typescript`](../clients/typescript)). This example uses the Python client:

```python
from incident_mcp_client import IncidentMCPClient

async with IncidentMCPClient() as client:   # reads INCIDENT_MCP_URL and INCIDENT_MCP_AUTH_TOKEN
    report = await client.analyze_incident({
        "event": {
            "incident_id": "INC-ServiceA-2026-01-15-a1b2c3d4",
            "incident_timestamp": "2026-01-15T10:15:00Z",
            "source": "service-a",
            "event_type": "backend_exception",
            "component": "service-a",
            "severity": "HIGH",
            "message": "TimeoutError: upstream request exceeded 30s",
            "metadata": {
                "error": {
                    "type": "TimeoutError",
                    "message": "upstream request exceeded 30s",
                    "file": "service_a/handlers.py",
                    "line": 42,
                    "function": "handle_request",
                    "endpoint": "POST /api/resource",
                    "layer": "application",
                },
            },
        },
        "evidence": {
            "items": [
                {
                    "source": "application",
                    "kind": "traceback",
                    "timestamp": "2026-01-15T10:15:00Z",
                    "message": "Traceback (most recent call last): ...",
                },
            ],
        },
    })
    print(report["root_cause"])
```

Send `Authorization: Bearer <token>` with every request. Keep the token on your backend and expose plain REST endpoints to your frontend. The optional React package [`packages/incident-ui`](../packages/incident-ui) can display reports.

## Data model

The contracts are Pydantic models in [`agents/incident_agents/models.py`](agents/incident_agents/models.py).

| Model | Description |
|---|---|
| `IncidentEvent` | What triggered the incident: `incident_id`, `incident_timestamp`, `source`, `event_type`, `component`, `severity`, `message`, `metadata` |
| `RawEvidence` | One piece of evidence: `source`, `timestamp`, `message`, `component`, `kind`, `labels`, `metadata`, `value` |
| `EvidenceBundle` | A list of evidence items, with source health and the time window |
| `ComponentFinding` | Affected component, incident type, category, severity, and confidence |
| `EvidenceFinding` | Primary, supporting, stale, and unrelated evidence, plus missing evidence |
| `RACFinding` | Root cause, explanation, impact, actions, missing evidence, `hypotheses`, and `analysis_limitations` |
| `IncidentReport` | The final report: identity, status, actual error, root cause, actions, approval state, evidence, `evidence_collection` (per-source statuses), `hypotheses`, `analysis_limitations`, `fingerprint`, `occurrence_count`, `duplicate_incident_ids`, and agent outputs |

Incident IDs must match `INC-[A-Za-z0-9._-]+` and start with the application's registered prefix.

Reports are stored in the platform MySQL database (table `incident_reports`), with a JSON copy in `reports/` as a backup. Set `INCIDENT_REPORT_STORE=file` to use files only. Existing JSON reports are imported once when the worker starts, or on demand with `incident-agents-import-reports`.

## Security model

- **Identity comes from the token.** The platform looks up each bearer token by its SHA-256 fingerprint and records the owning application on the incident. It ignores any application ID sent in the request.
- **Application credentials.** Tokens are generated by the platform with Python's `secrets` module (256 bits), shown once, and stored only as SHA-256 hashes. They can expire, be revoked individually, and be rotated with an overlap period; deactivating an application disables all of its tokens. Each application has explicit permissions (`incidents:submit`, `incidents:read`, `incidents:status`, `logs:write`) checked on every MCP call. Application tokens and portal logins are separate systems.
- **Isolation.** Each application can create incidents only inside its registered ID prefix, read only its own reports, and never overwrite another application's report. A separate operator token can read all of them.
- **Tokens.** Several tokens per application allow rotation without downtime, and tokens can expire. Load them from a secret file (`MCP_APPLICATIONS_FILE`, `MCP_AUTH_TOKEN_FILE`). Each application has a request rate limit; extra requests get HTTP 429.
- **Operator roles.** The dashboard and operator API require login. `viewer` can read, `approver` can also analyze and approve or reject, `admin` can also manage accounts. The first account becomes admin; later sign-ups need `OPERATOR_INVITE_CODE`.
- **Private by default.** Every published port binds to `127.0.0.1`. In production, only the HTTPS gateway is public.
- **Redaction.** Values that look like secrets in source evidence, such as passwords, tokens, and API keys, are removed before analysis.
- **No automatic changes.** Nothing runs without explicit approval of the exact action set and an enabled execution adapter.
- **Signed webhooks** carry no report content.

See [`../SECURITY.md`](../SECURITY.md) for the deployment hardening checklist.

## Getting started

### Prerequisites

- Docker Engine with Docker Compose v2
- Python 3.11+ (only for tests and the validation script)

### Run locally

```bash
cd incident-platform
cp .env.example .env
```

Set at least these values in `.env`:

```env
MYSQL_PASSWORD=<password>
MYSQL_ROOT_PASSWORD=<root-password>
MCP_AUTH_TOKEN=<operator-token>
MCP_APPLICATIONS=<app-id>:<app-token>:<incident-id-prefix>
```

Then start the stack and check it:

```bash
docker compose --env-file .env -f infra/compose.yml up --detach --build
curl -fsS http://127.0.0.1:8000/health          # {"status":"UP"}

INCIDENT_MCP_URL=http://127.0.0.1:8001/mcp \
MCP_AUTH_TOKEN=<operator-token> \
MCP_TLS_VERIFY=false \
python scripts/validate-mcp-deployment.py
```

| Service | URL |
|---|---|
| MCP endpoint | `http://127.0.0.1:8001/mcp` |
| Operator API docs | `http://127.0.0.1:8000/docs` |
| Operator dashboard | `http://127.0.0.1:8000/api/dashboard` |
| Temporal UI | `http://127.0.0.1:8233` |
| Prometheus | `http://127.0.0.1:9090` |
| Loki readiness | `http://127.0.0.1:3100/ready` |

Open the dashboard and create the first operator account; it becomes admin. Add more operators from the API (`POST /api/auth/users`) or with an invite code.

### Register an application

**Recommended: the portal.** Sign in to the dashboard as an admin and open **Applications**:

1. Enter the application's name and description, choose its permissions (`incidents:submit`, `incidents:read`, `incidents:status`, `logs:write`), and optionally an incident ID prefix and token expiry.
2. The platform generates the Application ID, the incident ID prefix, and a bearer token (`ipt_` + 256 random bits). The token is shown **once**, with a copy button and a warning; only its SHA-256 hash is stored in MySQL.
3. From the same page you can issue additional tokens, rotate a token (the old one keeps working for a grace period you choose), revoke individual tokens, change permissions, and deactivate or reactivate the application. Changes reach the MCP server within `MCP_TOKEN_CACHE_SECONDS` (default 5).

The same operations are available to admins through the API under `/api/admin/applications` (see `/docs`).

Application tokens only work against MCP (`/mcp`, `/v1/logs`); portal logins only work against the portal. The two never overlap.

**Static configuration (still supported).** For bootstrapping or infrastructure-as-code, add one `id:token:incident-id-prefix` entry per application to `MCP_APPLICATIONS`, separated by commas. Then restart the MCP and worker services:

```env
MCP_APPLICATIONS=service-a:<token-a>:INC-ServiceA-,service-b:<token-b>:INC-ServiceB-
```

```bash
docker compose --env-file .env -f infra/compose.yml up --detach incident-mcp incident-worker
```

To rotate a token without downtime, list both tokens: `service-a:<new>|<old>:INC-ServiceA-`. The JSON form (`MCP_APPLICATIONS_FILE` or `MCP_APPLICATIONS_JSON`) also supports token expiry, per-application rate limits, and webhooks; see [`infra/mcp-applications.example.json`](infra/mcp-applications.example.json).

### Run the tests

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q        # settings come from pytest.ini; tests marked "services" need a running stack
```

## Configuration

All settings are environment variables. [`.env.example`](.env.example) lists every option.

| Group | Key variables |
|---|---|
| Database | `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD` |
| Workflows | `TEMPORAL_ENDPOINT`, `TEMPORAL_NAMESPACE`, `TEMPORAL_TASK_QUEUE` |
| MCP server | `MCP_TRANSPORT`, `MCP_SERVER_PORT`, `MCP_SERVER_PATH`, `MCP_ANALYZE_VIA_TEMPORAL` |
| MCP authentication | `MCP_AUTH_TOKEN`, `MCP_AUTH_TOKEN_FILE`, `MCP_APPLICATIONS`, `MCP_APPLICATIONS_FILE`, `MCP_APPLICATIONS_JSON`, `MCP_AUTH_REQUIRED` |
| MCP limits | `MCP_ENFORCE_INCIDENT_ID_PREFIX`, `MCP_RATE_LIMIT_PER_MINUTE` |
| Report store | `INCIDENT_REPORT_STORE`, `INCIDENT_REPORT_DATABASE_URL`, `INCIDENT_REPORT_JSON_BACKUP`, `INCIDENT_DEDUPLICATE_WINDOW_SECONDS` |
| Operator accounts | `OPERATOR_INVITE_CODE`, `OPERATOR_INVITE_ROLE`, `OPERATOR_ADMIN_EMAILS` |
| Recovery execution | `INCIDENT_EXECUTION_ADAPTERS`, `INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS` |
| Traces (optional) | `TRACE_QUERY_URL` (OTLP/JSON trace backend, e.g. Grafana Tempo) |
| GitHub webhooks | `GITHUB_WEBHOOK_SECRET` (per-app `github_webhook_secret`, `github_repository`, `github_token` in the JSON registry) |
| Alerts | `PROMETHEUS_ALERT_POLL_SECONDS`, rules in `monitoring/prometheus/alerts.yml`, `MYSQL_SLOW_QUERY_SECONDS` |
| Browser telemetry | `TELEMETRY_REQUIRE_KEY`, `TELEMETRY_RATE_LIMIT_PER_MINUTE`, `TELEMETRY_MAX_BYTES`, `TELEMETRY_TRUST_PROXY` (per-app `telemetry_key`, `telemetry_origins`) |
| Webhooks | `WEBHOOK_MAX_ATTEMPTS` (per-app `webhook_url`, `webhook_secret`, `webhook_statuses`, `webhook_min_severity`) |
| Evidence windows | `INCIDENT_LOOKBACK_SECONDS`, `INCIDENT_LOOKAHEAD_SECONDS`, `INCIDENT_CORRELATION_SECONDS`, `INCIDENT_MAX_EVIDENCE` |
| Source evidence | `INCIDENT_SOURCE_ROOTS`, `INCIDENT_SOURCE_MAX_FILES`, `INCIDENT_SOURCE_MAX_CHARS` |
| Observability | `LOKI_URL`, `LOKI_LIMIT`, `PROMETHEUS_URL` |
| LLM (optional) | `INCIDENT_LLM_ENABLED`, `INCIDENT_LLM_MODEL` (`google:…` or `openai:…`), `GEMINI_API_KEY`, `OPENAI_API_KEY` |
| GitHub (optional) | `GITHUB_ENABLED`, `GITHUB_TOKEN`, `GITHUB_REPOSITORY`, `GITHUB_LOOKBACK_MINUTES` |
| Approval | `APPROVAL_TIMEOUT_MINUTES` |
| Network | `*_BIND_ADDRESS`, `*_PUBLISHED_PORT`, `MCP_DOMAIN` |

## Project structure

```text
incident-platform/
├── agents/                     # Installable package: ai-incident-agents
│   └── incident_agents/
│       ├── component.py        # Component Agent
│       ├── evidence.py         # Evidence Agent
│       ├── rac.py              # Root-Cause Analysis Agent
│       ├── pipeline.py         # Report Agent and local pipeline
│       ├── evidence_collector.py  # Log, metric, and source evidence
│       ├── adapters/           # Loki, Prometheus, and GitHub clients
│       ├── approval.py         # Recommended actions and action-set hashing
│       ├── app_identity.py     # Application registry and access control
│       ├── report_store.py     # Report storage (MySQL or files), ownership checks, queries
│       ├── fingerprint.py      # Failure fingerprints for deduplication
│       ├── traces.py           # OpenTelemetry (OTLP/JSON) trace evidence
│       ├── execution.py        # Execution adapters for approved actions
│       ├── notifications.py    # Signed webhooks with filters and retries
│       ├── github_evidence.py  # GitHub commit evidence and GitHub webhook incidents
│       ├── alert_watcher.py    # Firing Prometheus alerts -> incidents
│       ├── log_ingest.py       # /v1/logs application log ingestion
│       ├── database_errors.py  # Database errors whose message states the cause
│       ├── metrics.py          # Prometheus metrics
│       ├── models.py           # Pydantic contracts
│       ├── mcp/                # MCP server, auth and rate-limit middleware, schema export
│       └── temporal/           # Workflows, activities, worker, client
├── api/                        # FastAPI operator API and dashboard
├── client-assets/              # Browser telemetry script
├── evidence-sources/           # Optional read-only source snapshots
├── infra/                      # Dockerfiles, Compose files, Caddyfile, migrations
├── monitoring/                 # Loki, Prometheus, and Promtail config
├── schemas/                    # Published, versioned MCP tool contract
├── scripts/                    # Image packaging, deployment, MCP validation
├── tests/                      # Unit, integration, and end-to-end tests
└── docs/                       # Architecture and deployment guides
```

The agents package installs these command-line tools:

- `incident-agents <payload.json>` runs the pipeline locally.
- `incident-agents-mcp` starts the MCP server. It uses stdio by default, or Streamable HTTP when `MCP_TRANSPORT=streamable-http` is set.
- `incident-agents-import-reports` copies JSON reports into the database.
- `incident-agents-export-schema` writes or checks the MCP contract file.

## Deployment

### Upgrading to the application registry

The registry needs no manual steps: the operator API creates `mcp_applications` and `mcp_application_tokens` at startup (the MCP server also creates them on first use). For manually managed schemas, apply `infra/migrations/20261201_application_registry.sql` first.

```bash
cd incident-platform
docker compose --env-file .env -f infra/compose.yml build incident-api incident-mcp incident-worker
docker compose --env-file .env -f infra/compose.yml up --detach --no-build incident-api incident-mcp incident-worker
```

Applications configured in `MCP_APPLICATIONS` keep working. To move one to the portal, register it, give the new token to its team, and remove the old entry from `.env` once they have switched.


The reference deployment runs on a single Linux host with Docker Compose. The production override closes every host port except HTTPS:

```bash
docker compose --env-file .env -f infra/compose.yml -f infra/compose.aws.yml up --detach
```

- Caddy gets TLS certificates for `MCP_DOMAIN` automatically. It publishes `/mcp` and `/v1/logs` (bearer token required), `/github/webhook` (HMAC-signed), and `/telemetry/frontend` (keyed and rate limited), and rejects everything else.
- Applications connect to `https://<your-domain>/mcp`.
- The database, Temporal, Loki, Prometheus, and the operator API are reachable only on the internal Docker network.
- `scripts/prepare-images.sh` and `scripts/deploy-aws.sh` package the images and deploy them to a host without a build step. Tagged releases also publish images to GitHub Container Registry (`.github/workflows/publish-images.yml`).
- Prometheus scrapes `incident-mcp:8001/metrics` and `incident-worker:9464/metrics` on the internal network; the gateway never exposes them.

See [`docs/deployment.md`](docs/deployment.md) and [`docs/aws-ec2-deployment.md`](docs/aws-ec2-deployment.md).
