# `@incident-platform/incident-ui`

Reusable React package for rendering incident reports owned by an external application.

The package talks **only** to the host application's backend REST API. It never holds MCP credentials and never calls the central MCP server from the browser.

## Install

```bash
npm install file:../Incident-Agents-Pipeline/packages/incident-ui
```

## Usage

```jsx
import { IncidentReports } from "@incident-platform/incident-ui";
import "@incident-platform/incident-ui/styles.css";

export default function Dashboard() {
  return <IncidentReports apiBaseUrl="/api/incidents" />;
}
```

## Expected backend routes

- `GET /api/incidents` — list/filter/paginate summaries
- `GET /api/incidents/{incident_id}` — full `IncidentReport`
- `GET /api/incidents/{incident_id}/status` — analysis/recovery status
- `POST /api/incidents` — optional submit helper

The host backend authenticates to the central MCP server with the application's own credentials.
