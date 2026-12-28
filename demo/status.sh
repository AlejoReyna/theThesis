#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEMO_DIR="${ROOT_DIR}/demo"

echo "=== Huella en Memoria de Daredevil (Sub-hipótesis H1: < 30 MB RAM) ==="
if pgrep -f "target/debug/daredevil run" >/dev/null 2>&1; then
  ps -o pid,rss,%cpu,command -p "$(pgrep -f 'target/debug/daredevil run' | head -n1)" | awk 'NR==1{print $0} NR==2{printf "PID=%s | RAM=%.2f MB | CPU=%s%%\n", $1, $2/1024, $3}'
else
  echo "(Daredevil no está corriendo en este momento)"
fi

echo ""
"${ROOT_DIR}/target/debug/daredevil" status --config "${DEMO_DIR}/config/daredevil.yaml" --limit 20
