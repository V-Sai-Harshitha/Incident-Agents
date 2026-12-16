# Incident-Agents-Pipeline

A centralized incident analysis and response platform. External applications connect to it over the [Model Context Protocol (MCP)](https://modelcontextprotocol.io), submit failures, and receive structured, evidence-based incident reports. Recovery steps require human approval before anything is acted on.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![MCP](https://img.shields.io/badge/MCP-2.0%20Streamable%20HTTP-purple)
![Temporal](https://img.shields.io/badge/workflows-Temporal-black)
![MySQL](https://img.shields.io/badge/storage-MySQL%208.4-4479A1)
![Docker Compose](https://img.shields.io/badge/deploy-Docker%20Compose-2496ED)

---

## Table of contents

1. [Introduction](#1-introduction)
2. [Architecture and system overview](#2-architecture-and-system-overview)
3. [Agent responsibilities](#3-agent-responsibilities)
4. [What the platform supports](#4-what-the-platform-supports)
5. [External application integration guide](#5-external-application-integration-guide)
6. [Authentication and security](#6-authentication-and-security)
7. [Incident Reports Portal](#7-incident-reports-portal)
8. [Technology stack](#8-technology-stack)
9. [Prerequisites](#9-prerequisites)
10. [Installation and local setup](#10-installation-and-local-setup)
11. [Repository structure](#11-repository-structure)

---

## 1. Introduction

### What it is

Incident-Agents-Pipeline is a self-hosted service that performs incident analysis for many independent applications. An application reports a failure through a single MCP endpoint. The platform then:

1. gathers evidence (what the application sent, plus logs, metrics, traces, source code, and recent code changes where configured),
2. identifies the failing component and classifies the incident,
3. explains the root cause, or states clearly that the evidence is insufficient,
4. recommends recovery, verification, and preventive actions,
5. stores a structured `IncidentReport` in a central MySQL database,
6. waits for a person to approve or reject any recovery actions.

### Why it exists

Without a shared platform, each product team builds its own triage tooling and report format, and engineers read logs and stack traces by hand. Automated tools frequently repeat the last stack-trace line as the "root cause", suggest generic fixes such as "restart the service", or describe actions as completed when nobody performed them.

This platform provides one consistent, auditable way to analyze incidents:

| Objective | How it is met |
|---|---|
| One integration point | Every application uses the same MCP endpoint and never imports platform code |
| Consistent output | Every incident produces the same typed `IncidentReport` |
| Evidence first | Conclusions must be backed by evidence; uncertainty is reported explicitly |
| Human control | Recovery actions require approval of the exact action set; approvals expire |
| Durable processing | Analysis and approval run as Temporal workflows that survive restarts |
| Multi-tenant | Each application has its own credentials and can only see its own reports |

### How it differs from monitoring and alerting tools

Monitoring tools (Prometheus, Loki, APM products) collect signals and raise alerts. This platform sits *after* that: it takes a failure, correlates the available evidence, and produces an explanation and a reviewable recovery plan. It reads from monitoring systems as optional evidence sources; it does not replace them.

> **Important:** Connecting over MCP does not detect incidents by itself. An external application must **submit** incident events (for example from its exception handler), or the platform must be configured with a supported source that creates incidents (GitHub webhooks, Prometheus alert rules, browser telemetry). See [section 4](#4-what-the-platform-supports).

---

## 2. Architecture and system overview

```mermaid
flowchart TB
  classDef ext fill:#e3f0ff,stroke:#3b78c4,stroke-width:2px,color:#0f2a4a
  classDef mcp fill:#efe6ff,stroke:#7a4fc4,stroke-width:2px,color:#2b1650
  classDef flow fill:#fff6e0,stroke:#d49a1f,stroke-width:2px,color:#4a3300
  classDef agent fill:#ffffff,stroke:#5b8f6f,stroke-width:1.5px,color:#17301f
  classDef data fill:#e5f6ee,stroke:#2f8a5b,stroke-width:2px,color:#0f3322
  classDef people fill:#fdecec,stroke:#c4504a,stroke-width:2px,color:#4a1210

  APPS["<b>External applications</b><br/>Backend services · Browser telemetry · GitHub webhooks"]:::ext

  MCP["<b>MCP server</b> (incident-mcp)<br/>Validates the bearer token and permissions<br/>Enforces the application's incident ID prefix<br/>Exposes the incident tools"]:::mcp

  subgraph RUN["Temporal workflow: durable, retried, survives restarts"]
    direction TB
    EV["<b>Evidence collection</b><br/>Submitted error · Loki logs · Prometheus metrics<br/>Traces · Source code · GitHub changes"]:::flow
    subgraph AGENTS["AI agents"]
      direction LR
      A1["<b>Component</b><br/>Which part failed,<br/>what kind of incident"]:::agent
      A2["<b>Evidence</b><br/>Which evidence<br/>is relevant"]:::agent
      A3["<b>Root Cause</b><br/>Why it failed,<br/>what to do"]:::agent
      A4["<b>Report</b><br/>Structured<br/>IncidentReport"]:::agent
      A1 --> A2 --> A3 --> A4
    end
    EV --> AGENTS
  end

  DB[("<b>MySQL</b><br/>Reports · Approvals · Applications")]:::data

  subgraph PEOPLE["People"]
    direction LR
    OPS["<b>Platform operators</b><br/>Portal /api/dashboard<br/>Approve or reject recovery actions"]:::people
    OWN["<b>Application owners</b><br/>/my-incidents<br/>Read-only view of their incidents"]:::people
  end

  RESP["<b>Response to the application</b><br/>Report and status through MCP tools<br/>Signed webhooks on every status change"]:::ext

  APPS -- "Incident via MCP + bearer token" --> MCP
  MCP -- "Start analysis" --> RUN
  RUN -- "Save report" --> DB
  DB --> RESP
  DB --> PEOPLE
  OPS -. "Approve or reject resumes the workflow" .-> RUN

  style RUN fill:#fffaf0,stroke:#d49a1f,stroke-width:2px
  style AGENTS fill:#f4faf6,stroke:#5b8f6f,stroke-dasharray:4 3
  style PEOPLE fill:#fffafa,stroke:#c4504a,stroke-dasharray:4 3
```

### Components

| Component | Responsibility |
|---|---|
| **External applications** | Capture failures and submit them through MCP with their own bearer token. Optionally ship logs, send browser telemetry, and receive webhooks. |
| **MCP server** (`incident-mcp`) | The public integration point. Validates bearer tokens, enforces permissions and incident ID prefixes, starts Temporal workflows, serves reports. Also hosts `/v1/logs`, `/github/webhook`, and an internal `/metrics`. |
| **Incident API** (`incident-api`) | FastAPI service for humans and platform internals: the Incident Reports Portal, portal login and roles, approve/reject actions, application registration, browser telemetry intake. Calls the MCP server with the operator token. |
| **Temporal** | Durable execution of `IncidentWorkflow` (analysis) and `IncidentApprovalWorkflow` (human approval, execution, verification). |
| **incident-worker** | Temporal worker running the agent pipeline activities, report persistence, execution adapters, webhook delivery, and the Prometheus alert watcher. |
| **Component, Evidence, RAC, Report agents** | The four-stage analysis pipeline ([section 3](#3-agent-responsibilities)). |
| **MySQL** | Central storage: reports, incident records, approvals, portal users and sessions, registered applications and token hashes, and the Temporal databases. |
| **Loki / Promtail** | Log storage. Promtail ships the operator API log and the platform MySQL error and slow-query logs. Applications can push their own logs through `/v1/logs`. |
| **Prometheus / mysqld-exporter** | Metrics, alert rules (`monitoring/prometheus/alerts.yml`), and the platform's own metrics. |
| **GitHub integration** | Optional. Adds recent commits, pull requests, and diffs as evidence; turns failed Actions runs and deployments into incidents. |
| **OpenTelemetry** | Optional trace *evidence*: OTLP/JSON traces supplied in the incident, or fetched from a trace backend by `trace_id`. The platform does not export its own traces. |

### Incident flow

1. An application calls `submit_incident_analysis` (or `analyze_incident`) with an `IncidentEvent` and optional `EvidenceBundle`.
2. The MCP server authenticates the bearer token, checks the `incidents:submit` permission and the application's incident ID prefix, and stamps the authenticated `application_id` onto the event (any caller-supplied value is discarded).
3. If the failure matches a recent incident from the same application, it is merged as a repeat occurrence instead of starting a new analysis.
4. Otherwise `IncidentWorkflow` starts. The worker collects evidence, runs the four agents, and saves the report.
5. If the report recommends recovery actions, a child `IncidentApprovalWorkflow` sets the status to `PENDING_APPROVAL` and waits for a decision.
6. An approver approves or rejects in the portal. The Incident API records the decision and signals the workflow.
7. Approved actions that are executable run through an enabled execution adapter and are then verified; manual actions are never executed.
8. Every state change is saved to MySQL and, if configured, sent to the application as a signed webhook.

```mermaid
flowchart TB
  classDef start fill:#fdecec,stroke:#c4504a,stroke-width:2px,color:#4a1210
  classDef step fill:#e3f0ff,stroke:#3b78c4,stroke-width:2px,color:#0f2a4a
  classDef agent fill:#ffffff,stroke:#5b8f6f,stroke-width:1.5px,color:#17301f
  classDef human fill:#efe6ff,stroke:#7a4fc4,stroke-width:2px,color:#2b1650
  classDef decide fill:#fff6e0,stroke:#d49a1f,stroke-width:2px,color:#4a3300
  classDef good fill:#e5f6ee,stroke:#2f8a5b,stroke-width:2px,color:#0f3322
  classDef bad fill:#fff1ef,stroke:#b5483d,stroke-width:2px,color:#4a1210

  S["<b>Incident reported</b><br/>Application submits through MCP"]:::start
  DUP{"Same failure<br/>seen recently?"}:::decide
  REP["<b>Repeat occurrence</b><br/>Counted on the existing incident"]:::good
  EV["<b>Collect evidence</b><br/>Error, logs, metrics, traces, code, commits"]:::step

  subgraph AGENTS["AI agents"]
    direction LR
    A1["<b>Component</b>"]:::agent --> A2["<b>Evidence</b>"]:::agent --> A3["<b>Root Cause</b>"]:::agent --> A4["<b>Report</b>"]:::agent
  end

  ACT{"Recovery actions<br/>recommended?"}:::decide
  DONE["<b>SUCCESS</b><br/>Report saved, nothing to approve"]:::good
  WAIT["<b>Human approval</b> (PENDING_APPROVAL)<br/>Operator reviews the exact action set"]:::human
  DEC{"Decision"}:::decide
  REJ["<b>REJECTED</b><br/>Reason recorded, nothing runs"]:::bad
  EXP["<b>EXPIRED</b><br/>No decision within<br/>APPROVAL_TIMEOUT_MINUTES"]:::bad
  EXE["<b>Execute approved actions</b> (EXECUTING)<br/>Built-in HTTP health check or custom adapters<br/>Manual actions are never executed"]:::step
  NX["<b>APPROVED_BUT_NOT_EXECUTABLE</b><br/>No executable action or adapter"]:::bad
  EF["<b>EXECUTION_FAILED</b>"]:::bad
  VER["<b>Verify recovery</b> (VERIFYING)"]:::step
  OK["<b>RESOLVED</b>"]:::good
  VF["<b>VERIFICATION_FAILED</b>"]:::bad

  S --> DUP
  DUP -- "Yes" --> REP
  DUP -- "No" --> EV --> AGENTS --> ACT
  ACT -- "No" --> DONE
  ACT -- "Yes" --> WAIT --> DEC
  DEC -- "Reject" --> REJ
  DEC -- "Timeout" --> EXP
  DEC -- "Approve" --> EXE
  EXE -- "Nothing executable" --> NX
  EXE -- "Error" --> EF
  EXE -- "Succeeded" --> VER
  VER -- "Healthy" --> OK
  VER -- "Still failing" --> VF

  style AGENTS fill:#f4faf6,stroke:#5b8f6f,stroke-dasharray:4 3
```

---

## 3. Agent responsibilities

All agents live in `incident-platform/agents/incident_agents/`. The data contracts are Pydantic models in `models.py`.

### Evidence collection (before the agents)

Implemented in `evidence_collector.py`, `traces.py`, and `github_evidence.py` and run by the worker activity `run_incident_pipeline`:

- **Supplied evidence** from the application is used first.
- If none is supplied, the worker queries **Loki** (LogQL, scoped to the owning application's stream for application incidents) and **Prometheus** (only the PromQL queries the caller provides) around the incident time.
- **OpenTelemetry spans** from `metadata.otlp_traces`, or fetched from `TRACE_QUERY_URL` by `trace_id`.
- **Application logs** the owner shipped to `/v1/logs`, matched by time and trace, request, or correlation ID.
- **Source code** from authorized read-only folders (`INCIDENT_SOURCE_ROOTS`), with secret-looking values redacted.
- **GitHub commits and pull requests** from the hour before the incident (`GITHUB_LOOKBACK_MINUTES`), when GitHub is enabled.

### Component Agent (`component.py`)

The Component Agent is the first to run. Its job is to answer two questions: **which component is affected**, and **what kind of incident is this**. It reads the incident event and the collected evidence items and matches their text against a library of known failure patterns — application exceptions and tracebacks, HTTP 5xx responses, connectivity failures, database schema and constraint errors (including specific MySQL error codes), deadlocks and lock timeouts, slow queries, frontend JavaScript errors and failed API requests, GitHub workflow and deployment failures, and Prometheus alerts.

Each evidence item can match more than one pattern, so the agent ranks the matches instead of taking the first one. Ranking weighs severity (a crash outranks a slow query), the source type of the evidence, how concrete the match is, and how close in time the evidence is to the incident itself. It also tries to name the specific component — first from explicit evidence labels (`service`, `component`, `container`, and similar keys), then by recognizing naming patterns like `order-service` or `Payment API` inside the message text.

The result is a `ComponentFinding`: the component name, the incident type, the category (Backend, Frontend, Database, GitHub, Monitoring, …), a severity, a confidence score, an explanation of the reasoning, and — importantly — the list of `evidence_ids` that the classification rests on. Those IDs are how the next agent knows which evidence the classifier considered decisive.

### Evidence Agent (`evidence.py`)

The Evidence Agent decides **which evidence actually matters**. Raw collection is deliberately generous — logs and metrics around the incident time, traces, source snippets, commits — and much of it may be noise: unrelated services logging at the same time, stale errors from before the incident, or healthy-looking noise that happens to mention the component.

Taking the event, the full evidence bundle, and the Component Agent's finding, it sorts every item into one of four buckets. **Primary** evidence directly supports the classification — typically the items the Component Agent based its decision on. **Supporting** evidence is relevant context within the correlation window (`INCIDENT_CORRELATION_SECONDS`) — for example the backend database error that explains a frontend API failure, correlated through shared request or trace context. **Stale** items mention the right component but fall outside the time window, and **unrelated** items concern something else entirely. The agent also records what went wrong during collection itself: integrations that failed or were unavailable, and evidence that should exist but does not.

Its output, the `EvidenceFinding`, carries the four buckets plus a validation record, the list of missing evidence, and an explanation. This is what the RAC agent actually analyzes — not the raw firehose, but a curated, time-correlated view of it.

### Root Cause Analysis (RAC) Agent (`rac.py`)

The RAC Agent answers the two questions the whole platform exists for: **why did the operation fail**, and **what should be done about it**. It receives the event, both earlier findings, and the per-source collection statuses, and first builds an analysis context — the actual error with its type, message, file, line and function, the endpoint, correlation IDs, and any repository evidence.

When an LLM is configured (`INCIDENT_LLM_ENABLED=true`), it uses a PydanticAI model with quality checks on the output and up to two refinement passes — the model's first answer is critiqued and improved before it is accepted. When no LLM is configured, or the LLM fails, it falls back to a conservative deterministic analysis. Either way, one rule holds: database errors whose own message states the cause (missing table or column, access denied, duplicate key, foreign key or NOT NULL violation, deadlock, lock timeout, connection limits — see `database_errors.py`) are treated as **established causes**, not guesses. And regardless of the path, it never directs changes into library code (`site-packages`, `node_modules`), and `executed_actions` is always empty — the agent recommends, it never claims to have acted.

When the evidence does not prove a cause, the root cause text says so plainly, beginning with "Root cause could not be conclusively determined from the available evidence." In that case the agent emits `hypotheses` instead — possible causes consistent with the observed error, each with a `basis` naming the exact fact it rests on (for example, a `KeyError` suggests the input lacked an expected key — without inventing why). Facts and guesses never mix: an established cause produces no hypotheses, and `analysis_limitations` records what could not be examined — missing corroboration, unavailable integrations, absent source or trace evidence. Nothing is ever fabricated: logs, metrics, commits, or query results that do not exist are never described as if they did.

The output is a `RACFinding`: the root cause, a plain-language summary, a technical explanation, the business impact, and three distinct action lists — recovery (fix it now), verification (prove the fix worked), and preventive (stop it recurring) — plus recommended commands and the missing-evidence list. These findings become the core of the report.

### Report Agent (`pipeline.py`, class `ReportAgent`)

The Report Agent is the final step. It does no investigation of its own — its job is to turn the three findings into the consistent, typed `IncidentReport` every consumer of the platform relies on.

It extracts the actual error into a structured form (type, message, file, line, function, endpoint), determines the final status and category, and composes the summary. It links related browser events to the backend incident they belong to, builds the GitHub summary when commit or workflow evidence exists, and computes the failure `fingerprint` — the stable identity of this failure used for duplicate detection. Crucially for auditability, it stores each agent's complete raw output in `agent_results`, so a report never just states conclusions — it preserves exactly what each agent decided and why. Finally, if the report carries recovery actions and the incident came with an allowed `metadata.health_check_url`, it adds the executable health-check action to the set awaiting approval.

The finished `IncidentReport` is saved to MySQL (with a JSON copy), where it becomes visible in the portal and — if it carries recovery actions — enters the human approval lifecycle.

---

## 4. What the platform supports

Everything below is implemented and covered by tests unless marked otherwise.

### Incident sources

| Source | How incidents arrive | Required setup |
|---|---|---|
| **Application backends** (any language) | The application submits an incident through MCP | Register the application; submit from its error handling |
| **Browsers** | `frontend-telemetry.js` sends JavaScript errors, unhandled rejections, failed `fetch` calls, failed resources, and performance events to the Incident API; error-type events are analyzed and linked to backend incidents | Load the script and point it at the telemetry endpoint |
| **GitHub** | Failed Actions runs (`workflow_run`) and failed deployments (`deployment_status`) arrive as signed webhooks | Repository webhook + `GITHUB_WEBHOOK_SECRET` |
| **Prometheus alerts** | The worker polls firing alerts from the rules in `monitoring/prometheus/alerts.yml` and starts one incident per alert instance | Enabled by default (`PROMETHEUS_ALERT_POLL_SECONDS`) |
| **Database errors** | Errors raised in application code arrive with the backend's submission; the platform's own MySQL logs and metrics are watched by alert rules | Application submits errors; alert rules ship with the platform |

### Evidence: who provides what

| Evidence | Provided by | Optional? |
|---|---|---|
| Event, error details, tracebacks, source snippets, request context | **The external application** (in `event.metadata` and `evidence.items`) | Recommended; analysis quality depends on it |
| Application logs | The application pushes them to `/v1/logs`; the platform queries them **automatically** | Optional |
| Loki logs (platform API, MySQL error and slow logs) | **Collected automatically** by Promtail | Platform-side |
| Prometheus metrics | Queried **only** for the PromQL queries the caller supplies | Optional |
| OpenTelemetry traces | Supplied by the application (`metadata.otlp_traces`) or fetched from `TRACE_QUERY_URL` | Optional |
| Source code | Read from authorized snapshots in `evidence-sources/` | Optional |
| GitHub commits, PRs, diffs | Fetched **automatically** when GitHub is enabled | Optional |

Loki, Prometheus, GitHub, tracing, and database monitoring are all **optional**. An application that uses none of them can still submit incident events and whatever evidence it has through MCP and receive a report.

**The event itself is evidence.** Before the agents run, the pipeline converts the submitted incident into evidence items: the error message and structured error metadata become an application-sourced exception item, a submitted traceback becomes the traceback item, and log lines in `metadata.logs` become log items (provenance: `submitted_by_application`). Synthesis only fills voids — it never competes with or shadows supplied or collected evidence. This is what allows a complete analysis of an incident that contains nothing but an error message.

**Every evidence source reports an independent status** in the report's `evidence_collection` list:

| Status | Meaning |
|---|---|
| `collected` | Evidence was successfully retrieved (`item_count` may be zero — a successful empty search is never confused with a failure) |
| `unavailable` | The integration is configured but currently unreachable |
| `failed` | Collection was attempted but returned an error |
| `not_configured` | The integration has not been configured |
| `skipped` | Collection was intentionally not attempted |

One integration's failure never stops the others, and no missing integration ever fails the workflow — the report simply records what was and was not available.

### Capabilities

| Capability | Details |
|---|---|
| Frontend and backend incidents | Separate categories; browser symptoms are linked to backend causes |
| Database-related incidents | Classified as `Database`; self-explanatory database errors produce established root causes |
| Classification and severity | `incident_type`, `category` (Backend, Frontend, Database, GitHub, Monitoring, Cloud, …), `severity`, `confidence` |
| Duplicate detection | Fingerprint of application, component, error type, file, function, endpoint (line numbers and IDs ignored). Repeats within `INCIDENT_DEDUPLICATE_WINDOW_SECONDS` increase `occurrence_count` and are listed in `duplicate_incident_ids` |
| Human approval | Approve or reject with reason; tied to `approval_id`, `action_set_version`, and a SHA-256 `action_set_hash`; expires after `APPROVAL_TIMEOUT_MINUTES` |
| Recovery execution | Only executable actions with an enabled adapter run. Built-in adapter: `http_health_check` (read-only GET to hosts in `INCIDENT_HEALTH_CHECK_ALLOWED_HOSTS`). Custom adapters: `module:Class`. Manual actions are never executed. |
| Data isolation | Applications can only create incidents in their own prefix, read their own reports, and never overwrite another application's report |
| Application owner view | `/my-incidents`: passwordless, read-only browser access for the people who own an application, limited to that application's incidents |
| Self-service token replacement | Owners replace an expired, lost, or leaked token from `/my-incidents` through the same one-time-link flow as onboarding; revealing the new token revokes the old ones, admins are notified, or approve first for production environments |
| Multiple applications | Registered in the portal (database) or in static configuration |
| Webhooks | Signed `incident.report.updated` notifications, status/severity filters, retries |
| Report storage and retrieval | MySQL table `incident_reports` with JSON backup files; MCP read tools; portal |
| Metrics | Prometheus metrics from the MCP server, worker, and Incident API |
| Distributed tracing | Trace data is used as **evidence** only; the platform does not emit traces |
| Security | Per-application bearer tokens with permissions, expiry, rotation, revocation, rate limits; portal roles |

---

## 5. External application integration guide

### A. Requesting access and registration

Connecting an application is a human onboarding step before any machine traffic: the application's team asks for access, a platform admin reviews the request, and only then is a token created. The application itself is never involved — software only talks to the platform after it has a token.

**Step 1 — the team requests access.** Every team — internal or external — starts at the same place: the public onboarding page `https://<incident-domain>/request-access` (locally `http://127.0.0.1:8000/request-access`). No account is needed. The short form asks for your work email, the application name, what it does, the owning team, a contact, and the environment. Then:

1. **Confirm your email** — the platform emails you a confirmation link; click it. Unconfirmed requests can still be reviewed, but admins are warned.
2. **Wait for review** — a platform admin approves or rejects every request by hand.
3. **If approved, you receive a second email** with a **one-time retrieval link**. Open it when you are ready, click reveal, and copy the token into your secret manager immediately — the link works exactly once and expires in 48 hours. The token is created only at that moment; it never travels through email text, the admin, or any storage. If the link expires unused, ask the platform team for a new one; if the token itself later expires, is lost, or is leaked, replace it yourself from `/my-incidents` (section F). The same page shows a ready-to-copy configuration block (`INCIDENT_MCP_URL`, `INCIDENT_MCP_AUTH_TOKEN`, `INCIDENT_ID_PREFIX`) for your application's secret store, and a link to `/my-incidents`.
4. **If rejected**, the email tells you why.

Email delivery needs SMTP configured on the platform (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_STARTTLS`). Without it — typical in local development — the links are shown to the admin and in the submission response instead of being emailed.

Links in emails use `PUBLIC_BASE_URL` (for example `https://incidents.example.com`; set it in production). The MCP endpoint shown on the credentials page is `PUBLIC_BASE_URL` + `/mcp`, or `http://127.0.0.1:8001/mcp` when `PUBLIC_BASE_URL` is the local API address. Set `PUBLIC_MCP_URL` if your MCP endpoint lives somewhere else.

Use a separate request per environment (`dev`, `staging`, `prod`). No token exists until the request is approved. (Teams that cannot reach the onboarding page can send the same information through email or a ticket, and the admin registers the application directly.)

**Step 2 — the platform team approves or rejects.** Admins see the request at the top of the portal's **Applications** section, with the requester's email and whether it was verified. **Review & approve** opens the registration form pre-filled with the requested values, which the admin may adjust (fewer permissions, shorter token lifetime, a corrected prefix). **Reject** requires a reason, which the requester is told.

**Step 3 — credentials are delivered.**

- **Requested applications:** approval emails the requester the one-time retrieval link described above. The admin never sees a token for these — there is nothing to copy, forward, or leak. If the link expires or is lost before use, the admin can send a replacement with **New retrieval link**.
- **Direct registrations** (the admin registers an application themselves, for example after an out-of-band request): the token is shown **once, to the admin only**, who puts it directly into a secret manager and shares access through that manager — never by email, chat, tickets, or source control.

The non-secret details (MCP URL, Application ID, incident ID prefix, permissions, token expiry) can be shared freely in either case.

**Step 4 — the team configures the application** as in sections B–D and connects.

Direct registration (skipping the request) remains available to admins through `POST /api/admin/applications` — for example for infrastructure-as-code or an out-of-band internal request:


1. The admin enters the application's **name** and **description** and chooses its **permissions**. Optional: an incident ID prefix and the first token's expiry (default 90 days).
2. The platform generates:
   - a unique **Application ID** (slug of the name plus a random suffix, for example `checkout-service-3f9a1c`),
   - an **incident ID prefix** (for example `INC-CheckoutService-`) that every incident from this application must start with,
   - a **bearer token**: `ipt_` followed by `secrets.token_urlsafe(32)` (256 bits).
3. The token is shown **once**, with a copy button and a warning. Only its SHA-256 hash and a 12-character display prefix are stored.

| Permission | Allows |
|---|---|
| `incidents:submit` | `analyze_incident`, `submit_incident_analysis`, and the analysis helper tools |
| `incidents:read` | `get_incident_report`, `list_incident_reports`, `incident://reports/{incident_id}` |
| `incidents:status` | `get_incident_status` |
| `logs:write` | `POST /v1/logs` |

**Token lifecycle.** An application can hold up to 10 active tokens. Owners can replace a lost or leaked token themselves from `/my-incidents` (section F). Tokens can expire, be revoked individually, or be **rotated**: a new token is issued and the old one keeps working for a grace period (0 hours revokes it immediately). Deactivating an application disables all its tokens. Changes reach the MCP server within `MCP_TOKEN_CACHE_SECONDS` (default 5).

**Sharing credentials.** Put the token directly into a secret manager and share access with the receiving team through that manager. Do not send tokens by email, chat, tickets, or source control. Share the non-secret details separately: MCP URL, Application ID, incident ID prefix, permissions, and token expiry.

> Static configuration (`MCP_APPLICATIONS`, `MCP_APPLICATIONS_FILE`) is still supported for bootstrapping and infrastructure-as-code. See [`docs/multi-application-mcp.md`](docs/multi-application-mcp.md).

### B. MCP connection

The application connects to the MCP endpoint — `https://<incident-domain>/mcp` in production or `http://127.0.0.1:8001/mcp` locally — using MCP Streamable HTTP, and sends `Authorization: Bearer <application token>` on every request.

The platform reads the identity **from the token**, never from the request payload: every incident is stamped with the owning application, and an application can only use its own incident ID prefix and read its own reports.

### C. Incident submission

The application submits an incident with an ID that starts with its registered prefix, a timestamp, and what it knows about the failure: the error message, severity, affected component, and optionally the traceback, logs, and other context.

**An error message alone is enough.** The platform does not require Loki, Prometheus, GitHub, database monitoring, or OpenTelemetry — it analyzes whatever the application sends and records which evidence sources were and were not available. Every extra detail (structured error metadata, a traceback, log lines) improves the confidence and precision of the analysis, but nothing beyond the message is required.

Submit with the `submit_incident_analysis` tool, which accepts the incident and returns an incident ID immediately; then poll `get_incident_status` or wait for a webhook notification, and fetch the finished report with `get_incident_report`. (`analyze_incident` instead waits and returns the full report in one call.) People on your team can also read the reports in a browser at `/my-incidents` (section E).

### D. Client SDKs

Ready-made clients handle the MCP handshake, authentication, retries, and helpers that convert exceptions or plain error messages into valid submissions.

**Python** (`clients/python`): install with `pip install -e clients/python`, set `INCIDENT_MCP_URL` and `INCIDENT_MCP_AUTH_TOKEN`, and use `IncidentMCPClient`. The helpers `exception_to_incident()` and `error_to_incident()` build a complete submission from an exception or a plain error message. Details and examples: [`clients/python/README.md`](clients/python/README.md).

**TypeScript** (`clients/typescript`): build with `npm ci && npm run build` and install it into your application. Use `IncidentMCPClient.fromEnv()` plus `exceptionToIncident()` or `errorToIncident()`. Details and examples: [`clients/typescript/README.md`](clients/typescript/README.md).

Any other MCP client in any language also works, as long as it sends the `Authorization` header. A reference integration is the Order Management demo, a separate external application kept outside this repository.

### E. Viewing your incidents (application owners)

The MCP token is for your application's code. The people who own the application read their incidents in a browser at `https://<incident-domain>/my-incidents` (locally `http://127.0.0.1:8000/my-incidents`), without a password and without the token.

1. Open `/my-incidents` and enter the email address that requested access for the application.
2. The platform emails a sign-in link. It works once and expires after `VIEWER_LINK_TTL_MINUTES` (default 15). The page answers the same way whether or not the address is registered, so it cannot be used to find out which emails have applications. Without SMTP (local development) the link is shown on the page instead.
3. Opening the link and clicking **Continue** starts a read-only session that lasts `VIEWER_SESSION_HOURS` (default 8) and ends when the browser tab closes or you sign out.
4. You see your application's incidents, newest first, with search and status and severity filters. Selecting one shows the report: what happened, the actual error, the root cause (or possible causes, clearly marked as unconfirmed), recommended recovery, verification and prevention steps, business impact, which evidence sources were available, and the approval outcome, including the reason if recovery actions were rejected.

Who can sign in: the verified email of an **approved** access request whose application is still **active**. This is checked on every request, so deactivating an application cuts off its viewers immediately. If one email owns several applications (for example a `dev` and a `prod` registration), a selector switches between them.

The view is read-only by design: application owners cannot approve or reject actions, and they never see another application's incidents. Raw evidence and internal agent output stay inside the platform; the application can still fetch the complete report through MCP with `get_incident_report`.

### F. Replacing a token (self-service)

If a token has expired, is lost, or may have leaked, the application owner replaces it without waiting for the platform team, from the **Credentials** tab of `/my-incidents`:

1. Sign in as above and open **Credentials**. The tab also shows the connection details (MCP URL, application ID, incident ID prefix, permissions) and the token list with masked prefixes — full tokens are never stored or shown again.
2. Click the request button. The platform emails a one-time retrieval link to the same verified email — never to an address typed into a form.
3. Open the link and click **Reveal**. The new token is created only at that moment, exactly as in first onboarding: it never passes through email, the admin, or any storage. The page shows the copy-ready configuration block again.

**Revealing the new token revokes every older active token immediately.** The page warns about this before and after the reveal: the application pauses reporting until it is updated, so plan to install the new token promptly. Tokens that have already expired are unaffected — there is nothing left to revoke. The result is simple to reason about: after a reissue, exactly one working token exists per application.

Safeguards: a fresh sign-in link is required shortly before requesting; requests are limited to `TOKEN_REISSUE_DAILY_LIMIT` per application per 24 hours (default 3); the 10-active-token cap still applies; a deactivated application cannot reissue. Permissions and the incident ID prefix never change through a reissue — those stay admin decisions. Every reissue is audited and the admins are notified by email.

For production environments the owner can be kept out of the loop: when the application's environment is listed in `TOKEN_REISSUE_APPROVAL_ENVIRONMENTS` (default `prod`; `*` means every environment, an empty value means none), the request first appears in the admin portal's **Token reissue requests** queue. **Approve** only emails the owner the one-time link — the admin still never sees the token. **Reject** requires a reason, which the owner is told.

## 6. Authentication and security

The platform has **two independent authentication systems**. Application tokens cannot access the portal, and portal sessions cannot access MCP.

### External applications (MCP)

| Aspect | Implementation |
|---|---|
| Credential | Opaque bearer token, application-specific. Not OAuth, not JWT. |
| Generation | `ipt_` + `secrets.token_urlsafe(32)` (registered applications) |
| Onboarding | The team files a request at `/request-access` and confirms its email; an admin approves it. The token is created only when the requester opens the one-time retrieval link, and is never emailed or shown to the admin |
| Storage | SHA-256 hash and 12-character display prefix in `mcp_application_tokens`; static-configuration tokens are hashed in memory |
| Validation | Every MCP HTTP request; the identity is derived from the token record only |
| Lifecycle | Expiry, individual revocation, rotation with grace period, application deactivation, up to 10 active tokens. Self-service replacement from `/my-incidents` with admin notification and optional approval (`TOKEN_REISSUE_APPROVAL_ENVIRONMENTS`) |
| Permissions | `incidents:submit`, `incidents:read`, `incidents:status`, `logs:write`, checked per tool |
| Rate limiting | Per application, `MCP_RATE_LIMIT_PER_MINUTE` (HTTP 429), counted per MCP server process |
| Transport | HTTPS through Caddy in production; the clients refuse plain HTTP for non-local hosts |
| Failure mode | If the registry database is unreachable, tokens are rejected (fail closed) |
| Operator token | `MCP_AUTH_TOKEN` (`platform-operator`, access to all reports) is used by the Incident API; never give it to applications |

### Portal users (humans)

| Aspect | Implementation |
|---|---|
| Login | Email and password (scrypt hashes), session tokens stored as SHA-256 hashes, lifetime `AUTH_SESSION_LIFETIME_SECONDS` |
| Registration | The first account becomes `admin`. Further operators are **invited from the portal's Users section**: the admin enters their email and role, the platform emails a single-use link (48 hours, stored as a hash), and the operator sets their own password when accepting — no shared invite codes and no passwords pass through the admin. `OPERATOR_INVITE_CODE` self-registration still works for backward compatibility (role from `OPERATOR_INVITE_ROLE`, never admin) but is deprecated. `OPERATOR_ADMIN_EMAILS` forces admin. |
| `viewer` | Read incidents and reports |
| `approver` | Viewer + analyze, submit, approve, and reject |
| `admin` | Approver + manage users, register applications, and approve or reject access requests |

**Inviting operators.** Admins manage the team from the portal's **Users** section: invite by email with a pre-assigned role (`viewer`, `approver`, or `admin`), see pending and accepted invitations, revoke a pending one, and change roles later. The invitation link works exactly once and expires after `OPERATOR_INVITATION_TTL_HOURS` (default 48). Without SMTP the link is shown to the admin to pass on directly. Because the recipient chooses their own password at acceptance time, no credential ever passes through the admin, and every account is attributable to the admin who invited them. Re-inviting the same email supersedes the older link.

### Application owners (`/my-incidents`)

| Aspect | Implementation |
|---|---|
| Sign-in | Passwordless: a single-use emailed link, valid for `VIEWER_LINK_TTL_MINUTES` (default 15). Exchanged with a POST, so email scanners that prefetch links cannot use it up |
| Eligibility | The verified email of an approved access request whose application is active, checked on every request |
| Session | Bearer token kept in the browser tab's `sessionStorage`, valid for `VIEWER_SESSION_HOURS` (default 8), revoked on sign-out |
| Storage | SHA-256 hashes only, in `viewer_sign_in_links` and `viewer_sessions` |
| Access | Read-only, limited to the owner's own applications through the same ownership checks MCP applies. Portal sessions and MCP tokens are not accepted |
| Abuse protection | Link requests are rate limited per IP and per email address, and the response never reveals whether an email is registered |

### Application-level data isolation

- An application can only create incidents that start with its registered prefix (`MCP_ENFORCE_INCIDENT_ID_PREFIX=true`).
- Reports are stamped with the authenticated `application_id`; listing and reading are filtered to the caller.
- Saving a report that belongs to another application is refused.
- Log evidence only reads the owning application's Loki stream; ingested logs are always labelled with the authenticated application.

---

## 7. Incident Reports Portal

The portal is the operator-facing UI for platform staff: one place to review incidents from all registered applications and to make approval decisions. It is served by the Incident API and deployed with the platform; **external applications do not need to embed it**.

| | |
|---|---|
| Local URL | `http://127.0.0.1:8000/api/dashboard` |
| Production | Not exposed by the AWS gateway by default (the Incident API stays private). Reach it through a VPN, SSH tunnel, or a reverse-proxy route you add. |
| Implementation | Static HTML and vanilla JavaScript (`api/incident_platform_api/static/incident-dashboard.html`, `application-management.js`). It is not a React application. |

**Using it**

1. Sign in (or create the first account, which becomes admin).
2. The left panel lists incidents with search and date filters; selecting one shows the report: root cause, technical explanation, actual error, evidence, recommended actions, approval state.
3. Approvers can trigger analysis and **approve** (exact action set) or **reject** (reason required) pending recovery actions. The Incident API records the decision in `incident_approvals` and signals the Temporal `IncidentApprovalWorkflow`.
4. Admins see **Applications** to register applications and manage tokens.

**Access model.** Portal users are platform operators and see incidents from all applications; their abilities depend on their role. Per-application restrictions for portal users are **not implemented**. External application owners do not get portal accounts: they read their own incidents at `/my-incidents` (section 5E).

Optional: [`packages/incident-ui`](packages/incident-ui) (`@incident-platform/incident-ui`) provides React components an application can use to show **its own** reports in its own UI through its backend.

## 8. Technology stack

| Area | Technology (version pinned in the repository) |
|---|---|
| Language | Python 3.12 in containers (`>=3.11` supported by the agents package) |
| API framework | FastAPI 0.116.1, Uvicorn 0.35.0, Pydantic 2.12.5, pydantic-settings 2.10.1 |
| MCP | `mcp` 2.0.0 (Streamable HTTP server and client), Starlette 0.47.3 |
| Workflows | Temporal server `temporalio/auto-setup:1.25`, UI `temporalio/ui:2.40.1`, Python SDK `temporalio` 1.20.0 |
| Database | MySQL 8.4, SQLAlchemy 2.0.41, PyMySQL 1.1.1 |
| LLM (optional) | PydanticAI (`pydantic-ai-slim[google,openai]` 2.28.0); Google Gemini via `GEMINI_API_KEY`, OpenAI via `OPENAI_API_KEY` (`openai` 3.56.0) |
| Observability | Loki 2.9.8, Promtail 2.9.8, Prometheus v2.54.1, mysqld-exporter v0.15.1, `prometheus-client` 0.26.0 |
| Gateway | Caddy 2.11.4 (AWS override) |
| Clients | Python (`mcp`, `httpx2`), TypeScript 5.9.2 (no runtime dependencies) |
| Frontends | Order Management demo: React 19.1.1, Vite 7, TypeScript; `packages/incident-ui`: React components |
| Packaging | Docker, Docker Compose v2 |
| OpenTelemetry | Trace evidence from OTLP/JSON; no OpenTelemetry SDK is used to export platform traces |

---

## 9. Prerequisites

| Requirement | Needed for |
|---|---|
| Docker Engine with Docker Compose v2 | Running the platform (MySQL, Temporal, Loki, Prometheus run as containers; no separate installation needed) |
| Python 3.11+ (3.12 recommended) | Tests, validation script, Python client |
| Node.js 18+ (CI uses 22) and npm | TypeScript client, demo frontend |
| `GEMINI_API_KEY` or `OPENAI_API_KEY` | Optional: LLM-based root-cause analysis |
| GitHub fine-grained token (read: Contents, Pull requests, Actions) | Optional: GitHub evidence and webhooks |
| A domain name and ports 80/443 | Production HTTPS through Caddy |

---

## 10. Installation and local setup

### 1. Clone and configure

```bash
git clone <repository-url> Incident-Agents-Pipeline
cd Incident-Agents-Pipeline/incident-platform
cp .env.example .env
```

Edit `.env` and replace at least `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, and `MCP_AUTH_TOKEN`. Every option is documented in [`incident-platform/.env.example`](incident-platform/.env.example). Do not commit `.env`.

### 2. Start the platform (Docker Compose, recommended)

```bash
docker compose --env-file .env -f infra/compose.yml up --detach --build
docker compose --env-file .env -f infra/compose.yml ps
```

This starts `mysql`, `temporal`, `temporal-ui`, `loki`, `promtail`, `prometheus`, `mysqld-exporter`, `incident-worker`, `incident-mcp`, and `incident-api`. Databases and tables are created automatically; Temporal's schema is created by the `auto-setup` image.

| Service | Local address |
|---|---|
| MCP endpoint | `http://127.0.0.1:8001/mcp` |
| Incident API / OpenAPI docs | `http://127.0.0.1:8000` / `http://127.0.0.1:8000/docs` |
| Incident Reports Portal | `http://127.0.0.1:8000/api/dashboard` |
| Request access (public) | `http://127.0.0.1:8000/request-access` |
| Application owners' incident view (public) | `http://127.0.0.1:8000/my-incidents` |
| Temporal UI | `http://127.0.0.1:8233` |
| Prometheus | `http://127.0.0.1:9090` |
| Loki readiness | `http://127.0.0.1:3100/ready` |
| MySQL | `127.0.0.1:3307` |

All ports bind to `127.0.0.1` by default.

### 3. Create the first admin and onboard an application

1. Open the portal and create an account; the first account becomes admin.
2. File a request at `/request-access`, approve it under **Applications**, and open the retrieval link to get the token (section 5A).

### 4. Validate the MCP endpoint

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
INCIDENT_MCP_URL=http://127.0.0.1:8001/mcp MCP_AUTH_TOKEN=<operator-token> MCP_TLS_VERIFY=false \
  python scripts/validate-mcp-deployment.py
```

The script lists the tools and submits the incident `INC-Validate-MCP-001`.

### Running services without Docker

The services can be started individually for development, with MySQL, Temporal, Loki, and Prometheus still provided by Compose or elsewhere. These commands match the container entry points; set the variables from `.env` (with `localhost` hosts) first.

```bash
cd incident-platform && pip install -r requirements-dev.txt
python -m incident_agents.temporal.worker                                           # worker
MCP_TRANSPORT=streamable-http MCP_SERVER_HOST=127.0.0.1 incident-agents-mcp          # MCP server
PYTHONPATH=api uvicorn incident_platform_api.main:app --host 127.0.0.1 --port 8000   # Incident API + portal
```

The portal needs no separate build: it is served by the Incident API.

### Order Management demo (optional reference application)

The demo lives **outside this repository** (for example `~/Documents/order-management-demo`), exactly like any other external application. It shares no code or paths with the platform; it connects only through MCP.

```bash
cd /path/to/order-management-demo
cp .env.example .env
docker compose --env-file .env -f infra/compose.yml up --detach --build   # API on http://127.0.0.1:8002
cd frontend && npm ci && npm run dev                                       # UI on http://127.0.0.1:5173
```

Onboard the demo like any other application (section 5A), then set `INCIDENT_MCP_AUTH_TOKEN` and `INCIDENT_ID_PREFIX` in the demo's `.env` to the token and prefix shown on the credentials page, and `INCIDENT_MCP_URL` to the MCP endpoint. `VITE_INCIDENT_VIEWER_URL` adds an **Our incidents** link to the demo's sidebar that opens `/my-incidents`. Because the demo runs in a separate Compose project, it reaches the platform through `host.docker.internal:8001`, which requires `MCP_BIND_ADDRESS=0.0.0.0` in the platform `.env` (local development only). The demo is an ordinary working order application: errors are reported automatically when they occur; it has no failure-injection UI.

## 11. Repository structure

```text
Incident-Agents-Pipeline/
├── incident-platform/                 # The platform (deployable on its own)
│   ├── agents/                        # Python package ai-incident-agents
│   │   └── incident_agents/
│   │       ├── component.py           # Component Agent
│   │       ├── evidence.py            # Evidence Agent
│   │       ├── rac.py                 # Root Cause Analysis Agent
│   │       ├── pipeline.py            # Report Agent, local IncidentPipeline
│   │       ├── database_errors.py     # Database errors that state their cause
│   │       ├── evidence_collector.py  # Loki, Prometheus, app logs, source code
│   │       ├── traces.py              # OpenTelemetry (OTLP/JSON) evidence
│   │       ├── github_evidence.py     # GitHub commit evidence and webhooks
│   │       ├── alert_watcher.py       # Prometheus alerts -> incidents
│   │       ├── app_identity.py        # Application identity, permissions, rate limits
│   │       ├── app_registry.py        # Registered applications and token hashes
│   │       ├── report_store.py        # Report storage (MySQL / files)
│   │       ├── approval.py, execution.py, notifications.py, fingerprint.py, log_ingest.py, metrics.py
│   │       ├── adapters/              # Loki, Prometheus, GitHub clients
│   │       ├── mcp/                   # MCP server, auth middleware, HTTP routes, schema export
│   │       └── temporal/              # Workflows, activities, worker, client
│   ├── api/incident_platform_api/     # FastAPI Incident API and portal
│   │   ├── api/                       # auth, incidents, applications, temporal_trigger
│   │   ├── models/, schemas/, services/, core/
│   │   └── static/                    # Portal HTML/JS, telemetry script
│   ├── client-assets/                 # frontend-telemetry.js
│   ├── infra/                         # Dockerfiles, compose.yml, compose.aws.yml, Caddyfile, migrations/
│   ├── monitoring/                    # Loki, Prometheus (with alerts.yml), Promtail config
│   ├── schemas/mcp-tools.json         # Published MCP contract
│   ├── scripts/                       # prepare-images, deploy-aws, validate-mcp-deployment
│   ├── tests/                         # unit/, integration/, e2e/
│   ├── docs/                          # Architecture and deployment guides
│   ├── .env.example
│   └── requirements-api.txt, requirements-dev.txt, pytest.ini
├── clients/
│   ├── python/                        # incident-mcp-client
│   └── typescript/                    # @incident-platform/mcp-client
├── packages/incident-ui/              # Optional React report components for applications
├── docs/                              # Cross-project docs (multi-application MCP, report access, boundaries)
├── .github/workflows/                 # CI and image publishing
└── README.md
```
