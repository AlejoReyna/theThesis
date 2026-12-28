#!/usr/bin/env bash
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
docker compose -f "${DEMO_DIR}/docker-compose.demo.yml" down
echo "Contenedores de demo detenidos."
