#!/usr/bin/env bash
# Thin wrapper around the H1 measurement helper.
# Usage:
#   bash scripts/measure_h1_multiarch.sh [--config PATH] [--startups N]
#     [--stabilize-s S] [--sample-s S] [--interval-s S] [--out-dir DIR]
#     [--tokio-worker-threads N] [--malloc-arena-max N]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/measure_h1_multiarch.py" "$@"
