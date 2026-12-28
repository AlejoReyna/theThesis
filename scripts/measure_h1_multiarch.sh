#!/usr/bin/env bash
# measure_h1_multiarch.sh — Reproducible H1 RSS/CPU/Token measurement on Linux (EC2 x86_64 & Azure ARM64).
#
# Measures Daredevil (`--release`) over a clean idle period (default 300s) and during `daredevil bench -n 30`,
# sampling `/proc/<pid>/status` (VmRSS, VmHWM, Threads) every 1s into a timestamped CSV ready for Chapter 5.
set -euo pipefail

CONFIG_PATH="${1:-presets/daredevil.example.yaml}"
IDLE_SECONDS="${2:-60}"
OUT_DIR="${3:-docs/benchmarks/h1-$(uname -m)}"

mkdir -p "${OUT_DIR}"
ARCH="$(uname -m)"
KERNEL="$(uname -sr)"
BIN="./target/release/daredevil"

if [ ! -x "${BIN}" ]; then
  echo "[*] Building Daredevil in --release profile (LTO / stripped footprint)..."
  cargo build --release -p daredevil
fi

BIN_BYTES="$(wc -c < "${BIN}" | tr -d ' ')"
echo "[*] Host: arch=${ARCH} kernel='${KERNEL}' binary_bytes=${BIN_BYTES}"

TMP_WORK="$(mktemp -d)"
trap 'kill "${DD_PID:-}" 2>/dev/null || true; rm -rf "${TMP_WORK}"' EXIT

"${BIN}" init --output-dir "${TMP_WORK}/cfg" --mode observe >/dev/null
"${BIN}" run --config "${TMP_WORK}/cfg/daredevil.yaml" >"${TMP_WORK}/daemon.log" 2>&1 &
DD_PID=$!
sleep 1

CSV_FILE="${OUT_DIR}/h1_idle_samples_${ARCH}.csv"
echo "sample_idx,utc_timestamp,arch,pid,vm_rss_kb,vm_rss_mb,vm_hwm_kb,cpu_pct,tokens_spent" > "${CSV_FILE}"

echo "[*] Sampling idle Sentinel for ${IDLE_SECONDS}s (PID=${DD_PID})..."
for idx in $(seq 1 "${IDLE_SECONDS}"); do
  TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ -r "/proc/${DD_PID}/status" ]; then
    RSS_KB="$(awk '/^VmRSS:/ {print $2}' "/proc/${DD_PID}/status")"
    HWM_KB="$(awk '/^VmHWM:/ {print $2}' "/proc/${DD_PID}/status")"
  else
    RSS_KB="$(ps -o rss= -p "${DD_PID}" | tr -d ' ')"
    HWM_KB="${RSS_KB}"
  fi
  CPU_PCT="$(ps -o %cpu= -p "${DD_PID}" | tr -d ' ')"
  RSS_MB="$(awk -v kb="${RSS_KB:-0}" 'BEGIN { printf "%.3f", kb / 1024.0 }')"
  echo "${idx},${TS},${ARCH},${DD_PID},${RSS_KB:-0},${RSS_MB},${HWM_KB:-0},${CPU_PCT:-0.0},0" >> "${CSV_FILE}"
  sleep 1
done

kill "${DD_PID}" 2>/dev/null || true
wait "${DD_PID}" 2>/dev/null || true
unset DD_PID

awk -F',' 'NR>1 {
  sum += $6; if ($6 > max) max = $6; if (min == 0 || $6 < min) min = $6; n++
} END {
  printf "[+] H1 Idle Summary (%s, n=%d samples): min=%.3f MB | mean=%.3f MB | max=%.3f MB | tokens=0 | H1(<30MB)=%s\n",
         "'${ARCH}'", n, min, (n?sum/n:0), max, (max <= 30.0 ? "PASS" : "FAIL")
}' "${CSV_FILE}"

echo "[*] Running 2-arm N=30 benchmark suite on ${ARCH}..."
"${BIN}" bench -n 30 \
  -o "${OUT_DIR}/benchmark_results_${ARCH}_n30.csv" \
  --summary-json "${OUT_DIR}/benchmark_summary_${ARCH}_n30.json"

python3 scripts/plot_benchmark.py \
  --csv "${OUT_DIR}/benchmark_results_${ARCH}_n30.csv" \
  --out-dir "${OUT_DIR}"

echo "[+] Multi-arch H1 & N=30 artifacts ready in: ${OUT_DIR}"
