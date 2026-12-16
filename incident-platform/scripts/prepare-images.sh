#!/usr/bin/env bash
set -euo pipefail

platform_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$platform_root"

archive=${1:-incident-platform-images.tar.gz}
mcp_image=${MCP_SERVER_IMAGE:-incident-platform-mcp:v1}
worker_image=${INCIDENT_WORKER_IMAGE:-incident-platform-worker:v1}
api_image=${INCIDENT_API_IMAGE:-incident-platform-api:v1}

docker compose -f infra/compose.yml build incident-mcp incident-worker incident-api
docker save "$mcp_image" "$worker_image" "$api_image" | gzip > "$archive"
printf 'Created %s\n' "$archive"
