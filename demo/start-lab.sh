#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEMO_DIR="${ROOT_DIR}/demo"

echo "=== Preparando entorno limpio de demostración Daredevil ==="
mkdir -p "${DEMO_DIR}/data" "${DEMO_DIR}/logs"
rm -f "${DEMO_DIR}/data/daredevil-demo.db" "${DEMO_DIR}/data/daredevil-demo.db-shm" "${DEMO_DIR}/data/daredevil-demo.db-wal"
: > "${DEMO_DIR}/logs/access.log"
: > "${DEMO_DIR}/logs/error.log"

if [ ! -x "${ROOT_DIR}/target/debug/daredevil" ]; then
  echo "Compilando Daredevil..."
  (cd "${ROOT_DIR}" && cargo build -p daredevil --bin daredevil)
fi

echo "Validando configuración YAML, políticas, reglas y playbooks..."
"${ROOT_DIR}/target/debug/daredevil" validate --config "${DEMO_DIR}/config/daredevil.yaml"

echo "Levantando contenedores Docker (victim-web + kali-attacker)..."
docker compose -f "${DEMO_DIR}/docker-compose.demo.yml" up -d

echo ""
echo "=== LAB LISTO! Abre 3 terminales (o splits) para la demostración ==="
echo ""
echo "  [Terminal 1 — Agente IA Blue Team (Local OpenAI-Compatible)]"
echo "    python3 ${DEMO_DIR}/mock-llm/server.py"
echo ""
echo "  [Terminal 2 — Daredevil Sentinel + MCP Broker + Policy Engine]"
echo "    ${ROOT_DIR}/target/debug/daredevil run --config ${DEMO_DIR}/config/daredevil.yaml"
echo ""
echo "  [Terminal 3 — Kali Linux Atacante]"
echo "    docker exec -it daredevil-kali bash /root/artex_demo.sh 1   # Acto 1: Recon ARTEX"
echo "    docker exec -it daredevil-kali bash /root/artex_demo.sh 2   # Acto 2: Prompt Injection"
echo "    docker exec -it daredevil-kali bash /root/artex_demo.sh 3   # Acto 3: Agent Storm (100 reqs)"
echo ""
echo "  [Ver métricas, RAM real y auditoría SQLite]"
echo "    ${DEMO_DIR}/status.sh"
echo ""
