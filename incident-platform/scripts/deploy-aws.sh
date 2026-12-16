#!/usr/bin/env bash
set -euo pipefail

platform_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$platform_root"

archive=${1:-incident-platform-images.tar.gz}
env_file=${ENV_FILE:-.env}
compose=(docker compose --env-file "$env_file" -f infra/compose.yml -f infra/compose.aws.yml)

if [[ ! -f "$env_file" ]]; then
  printf 'Missing environment file: %s\n' "$env_file" >&2
  exit 1
fi
if [[ ! -f "$archive" ]]; then
  printf 'Missing image archive: %s\n' "$archive" >&2
  exit 1
fi
if grep -Eq 'REPLACE_WITH_|change-me' "$env_file"; then
  printf 'Replace all placeholder values in %s before deployment.\n' "$env_file" >&2
  exit 1
fi

gzip --decompress --stdout "$archive" | docker load
"${compose[@]}" config --quiet
"${compose[@]}" pull --ignore-buildable
"${compose[@]}" up --detach --no-build
"${compose[@]}" ps
