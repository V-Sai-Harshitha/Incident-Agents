# Public MCP Endpoint

The AWS MCP path is:

```text
External application -> HTTPS /mcp -> Caddy -> incident-mcp:8001 -> Temporal -> incident-worker
```

Caddy obtains and renews the certificate for `MCP_DOMAIN`, removes the server header, applies security headers, and requires `Authorization: Bearer <MCP_AUTH_TOKEN>` for `/mcp` and `/mcp/*`.

Only ports 80 and 443 are public. The MCP container port, Incident API, Temporal, databases, Loki, Prometheus, exporters, and Temporal UI remain internal in `compose.aws.yml`.

Clients configure `INCIDENT_MCP_URL=https://<domain>/mcp` and their bearer token through secret management. See `aws-ec2-deployment.md` for the complete process.
