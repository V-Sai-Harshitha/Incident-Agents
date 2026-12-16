# AWS EC2 Deployment

This runbook deploys only the Incident Platform to one EC2 host with Docker Compose and Caddy. It does not deploy Order Management.

## Prerequisites

- EC2 Linux host with Docker Engine and Compose v2.24+
- DNS record resolving the incident MCP hostname to the host
- Security-group ingress: SSH from administrators, HTTP 80 and HTTPS 443 from approved clients
- Secret-managed MySQL passwords and MCP bearer token

Do not open ports 3306, 7233, 8000, 8001, 8233, 3100, 9090, or 9104 publicly.

## Configuration

```bash
cp .env.example .env
chmod 600 .env
```

Supply through the approved deployment secret mechanism:

- `MYSQL_ROOT_PASSWORD`
- `MYSQL_PASSWORD`
- `MCP_DOMAIN`
- `MCP_AUTH_TOKEN`
- optional `GEMINI_API_KEY` or `OPENAI_API_KEY`
- optional `GITHUB_TOKEN` and `GITHUB_REPOSITORY`

Do not place AWS credentials, TLS private keys, or production tokens in the repository.

## Deploy

```bash
docker compose --env-file .env \
  -f infra/compose.yml \
  -f infra/compose.aws.yml \
  config --quiet

docker compose --env-file .env \
  -f infra/compose.yml \
  -f infra/compose.aws.yml \
  up --detach --build
```

The AWS override removes direct host publication for all internal services and publishes only Caddy on ports 80 and 443.

## Validate

```bash
curl -fsS https://${MCP_DOMAIN}/healthz
INCIDENT_MCP_URL=https://${MCP_DOMAIN}/mcp \
MCP_AUTH_TOKEN="$MCP_AUTH_TOKEN" \
MCP_TLS_VERIFY=true \
  python scripts/validate-mcp-deployment.py
```

An unauthenticated request to `/mcp` must return 401. Successful local Compose validation does not prove AWS, DNS, certificate, or security-group deployment. Do not claim AWS deployment complete until this process succeeds on the EC2 host.
