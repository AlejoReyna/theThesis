#!/usr/bin/env bash
# measure_h1_multiarch.sh — H1 idle measurement on Linux.
#
# Starts daredevil and daredevil-actuatord from CONFIG_PATH, samples PSS from
# /proc/<pid>/smaps_rollup, and reads tokens from that daredevil process's
# budget_ledger. Memory is reported in MiB (KiB / 1024).
#
# Usage:
#   bash scripts/measure_h1_multiarch.sh [CONFIG_PATH] [IDLE_SECONDS] [OUT_DIR]
# Defaults:
#   CONFIG_PATH=presets/daredevil.h1-study.yaml
#   IDLE_SECONDS=60
#   OUT_DIR=docs/benchmarks/h1-$(uname -m)
#
# Startup duration ("duración de cada arranque"):
#   actuatord_startup_s — wall time from launching daredevil-actuatord until its
#     Unix socket exists and the process is alive.
#   daredevil_startup_s — wall time from launching daredevil until the process is
#     alive, its sqlite database exists, and PSS is readable from smaps_rollup.
set -euo pipefail

CONFIG_PATH="${1:-presets/daredevil.h1-study.yaml}"
IDLE_SECONDS="${2:-60}"
OUT_DIR="${3:-docs/benchmarks/h1-$(uname -m)}"
SKIP_BENCH="${SKIP_BENCH:-0}"
BUILD_PROFILE="release"
READY_TIMEOUT_S=30

die() {
  echo "ERROR: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

now_s() {
  python3 -c 'import time; print(f"{time.time():.6f}")'
}

elapsed_s() {
  python3 -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.3f}")' "$1" "$2"
}

proc_alive() {
  local pid="$1"
  [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null && [ -d "/proc/${pid}" ]
}

read_pss_kib() {
  local pid="$1"
  local label="$2"
  local rollup="/proc/${pid}/smaps_rollup"
  proc_alive "${pid}" || die "${label} pid ${pid} is not running; refusing to record a memory sample"
  [ -r "${rollup}" ] || die "cannot read PSS for ${label} pid ${pid} from ${rollup}"
  local pss
  pss="$(awk '/^Pss:/ { print $2; found=1 } END { if (!found) exit 1 }' "${rollup}")" \
    || die "Pss line missing in ${rollup} for ${label} pid ${pid}"
  [[ "${pss}" =~ ^[0-9]+$ ]] || die "invalid Pss value '${pss}' for ${label} pid ${pid}"
  printf '%s\n' "${pss}"
}

kib_to_mib() {
  awk -v kb="$1" 'BEGIN { printf "%.3f", kb / 1024.0 }'
}

read_budget_tokens() {
  local db="$1"
  python3 - "${db}" <<'PY'
import sqlite3
import sys

path = sys.argv[1]
try:
    conn = sqlite3.connect(path, timeout=5.0)
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) FROM budget_ledger"
        ).fetchone()
    finally:
        conn.close()
except Exception as exc:
    print(f"ERROR: cannot read budget_ledger from {path}: {exc}", file=sys.stderr)
    sys.exit(1)

if row is None or row[0] is None:
    print(f"ERROR: budget_ledger query returned no value from {path}", file=sys.stderr)
    sys.exit(1)
print(int(row[0]))
PY
}

db_held_by_pid() {
  local pid="$1"
  local db_real="$2"
  local fd target
  for fd in "/proc/${pid}/fd/"*; do
    target="$(readlink "${fd}" 2>/dev/null || true)"
    if [ "${target}" = "${db_real}" ] || [ "${target}" = "${db_real}-wal" ] || [ "${target}" = "${db_real}-shm" ]; then
      return 0
    fi
  done
  return 1
}

stop_pid() {
  local pid="$1"
  [ -n "${pid}" ] || return 0
  if kill -0 "${pid}" 2>/dev/null; then
    kill -INT "${pid}" 2>/dev/null || true
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "${pid}" 2>/dev/null || break
      sleep 0.1
    done
  fi
  if kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    sleep 0.2
  fi
  if kill -0 "${pid}" 2>/dev/null; then
    kill -KILL "${pid}" 2>/dev/null || true
  fi
  wait "${pid}" 2>/dev/null || true
}

DD_PID=""
AD_PID=""
TMP_WORK=""

cleanup() {
  local status=$?
  stop_pid "${DD_PID}"
  stop_pid "${AD_PID}"
  DD_PID=""
  AD_PID=""
  if [ -n "${TMP_WORK}" ] && [ -d "${TMP_WORK}" ]; then
    rm -rf "${TMP_WORK}"
  fi
  exit "${status}"
}
trap cleanup EXIT

need_cmd python3
need_cmd awk
need_cmd cargo
need_cmd git
need_cmd uname

[[ "${IDLE_SECONDS}" =~ ^[1-9][0-9]*$ ]] || die "IDLE_SECONDS must be a positive integer, got '${IDLE_SECONDS}'"
[ -f "${CONFIG_PATH}" ] || die "CONFIG_PATH does not exist: ${CONFIG_PATH}"
[ -r "/proc/self/smaps_rollup" ] || die "PSS requires /proc/<pid>/smaps_rollup; this host cannot provide a real H1 memory measurement"

CONFIG_PATH="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${CONFIG_PATH}")"
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "${REPO_ROOT}"

mkdir -p "${OUT_DIR}"
ARCH="$(uname -m)"
KERNEL="$(uname -sr)"
CPU_MODEL="$(awk -F: '/model name|Hardware|cpu model/ { gsub(/^ /, "", $2); print $2; exit }' /proc/cpuinfo)"
[ -n "${CPU_MODEL}" ] || CPU_MODEL="$(uname -p)"
GIT_COMMIT="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain)" ]; then
  GIT_DIRTY="true"
else
  GIT_DIRTY="false"
fi

echo "[*] Building daredevil and daredevil-actuatord with --${BUILD_PROFILE} so binaries match commit ${GIT_COMMIT} (dirty=${GIT_DIRTY})"
cargo build --release -p daredevil -p daredevil-actuatord

BIN="${REPO_ROOT}/target/release/daredevil"
AD_BIN="${REPO_ROOT}/target/release/daredevil-actuatord"
[ -x "${BIN}" ] || die "missing measured binary ${BIN} after ${BUILD_PROFILE} build"
[ -x "${AD_BIN}" ] || die "missing measured binary ${AD_BIN} after ${BUILD_PROFILE} build"

TMP_WORK="$(mktemp -d)"
ISOLATED_CONFIG="${TMP_WORK}/daredevil.h1-study.isolated.yaml"
RELOCATION_REPORT="${TMP_WORK}/relocation.txt"

python3 - "${CONFIG_PATH}" "${ISOLATED_CONFIG}" "${TMP_WORK}" "${RELOCATION_REPORT}" <<'PY'
import os
import sys
from pathlib import Path

import yaml

src = Path(sys.argv[1]).resolve()
dst = Path(sys.argv[2])
tmp = Path(sys.argv[3]).resolve()
report_path = Path(sys.argv[4])
base = src.parent

with src.open("r", encoding="utf-8") as fh:
    cfg = yaml.safe_load(fh)
if not isinstance(cfg, dict):
    print(f"ERROR: CONFIG_PATH is not a YAML mapping: {src}", file=sys.stderr)
    sys.exit(1)

def resolve(value):
    path = Path(value)
    if not path.is_absolute():
        path = (base / path).resolve()
    return str(path)

for key in ("policies_file", "detectors_dir", "knowledge_dir", "agents_dir"):
    if cfg.get(key):
        cfg[key] = resolve(cfg[key])

collectors = cfg.get("collectors") or {}
if not isinstance(collectors, dict):
    print("ERROR: collectors section is not a mapping", file=sys.stderr)
    sys.exit(1)
wazuh = collectors.get("wazuh_alerts")
if isinstance(wazuh, dict) and wazuh.get("enabled"):
    print(
        "ERROR: CONFIG_PATH enables the Wazuh collector; H1 idle measurement requires a study configuration without it",
        file=sys.stderr,
    )
    sys.exit(1)
for name in ("http_log", "ssh_log", "wazuh_alerts"):
    section = collectors.get(name)
    if isinstance(section, dict) and section.get("path"):
        section["path"] = resolve(section["path"])

actuators = cfg.get("actuators") or {}
actuatord = actuators.get("actuatord") if isinstance(actuators, dict) else None
if not isinstance(actuatord, dict) or not actuatord.get("enabled"):
    print(
        "ERROR: CONFIG_PATH must enable actuators.actuatord so daredevil and daredevil-actuatord run together",
        file=sys.stderr,
    )
    sys.exit(1)
if not actuatord.get("socket_path"):
    print("ERROR: actuators.actuatord.socket_path is missing", file=sys.stderr)
    sys.exit(1)
if not actuatord.get("secret_env"):
    print("ERROR: actuators.actuatord.secret_env is missing", file=sys.stderr)
    sys.exit(1)

storage = cfg.get("storage") or {}
if not storage.get("sqlite_path"):
    print("ERROR: storage.sqlite_path is missing", file=sys.stderr)
    sys.exit(1)

orig_db = resolve(storage["sqlite_path"])
orig_sock = resolve(actuatord["socket_path"])
new_db = str(tmp / "data" / "daredevil.db")
new_sock = str(tmp / "run" / "daredevil-actuatord.sock")
storage["sqlite_path"] = new_db
actuatord["socket_path"] = new_sock
cfg["storage"] = storage
actuators["actuatord"] = actuatord
cfg["actuators"] = actuators
cfg["collectors"] = collectors

policies = Path(cfg["policies_file"])
if not policies.is_file():
    print(f"ERROR: policies_file not found: {policies}", file=sys.stderr)
    sys.exit(1)

dst.parent.mkdir(parents=True, exist_ok=True)
with dst.open("w", encoding="utf-8") as fh:
    yaml.safe_dump(cfg, fh, sort_keys=False)

dd_log = tmp / "daredevil.log"
ad_log = tmp / "actuatord.log"
report = "\n".join(
    [
        f"source_config={src}",
        f"isolated_config={dst}",
        f"relocated_sqlite_path: {orig_db} -> {new_db}",
        f"relocated_actuatord_socket: {orig_sock} -> {new_sock}",
        f"relocated_daredevil_log: stdout/stderr -> {dd_log}",
        f"relocated_actuatord_log: stdout/stderr -> {ad_log}",
        "unchanged_study_settings: policies, detectors, knowledge, agents, broker, collectors (except resolved relative paths), notifiers, autonomy mode",
        f"policies_file={cfg['policies_file']}",
        f"secret_env={actuatord['secret_env']}",
    ]
)
report_path.write_text(report + "\n", encoding="utf-8")
print(report)
PY

# shellcheck disable=SC1090
POLICIES_FILE="$(awk -F= '/^policies_file=/{print substr($0, index($0,$2)); exit}' "${RELOCATION_REPORT}")"
SECRET_ENV="$(awk -F= '/^secret_env=/{print substr($0, index($0,$2)); exit}' "${RELOCATION_REPORT}")"
DB_PATH="$(awk -F' -> ' '/^relocated_sqlite_path:/{print $2; exit}' "${RELOCATION_REPORT}")"
SOCK_PATH="$(awk -F' -> ' '/^relocated_actuatord_socket:/{print $2; exit}' "${RELOCATION_REPORT}")"
DD_LOG="${TMP_WORK}/daredevil.log"
AD_LOG="${TMP_WORK}/actuatord.log"

[ -n "${POLICIES_FILE}" ] && [ -f "${POLICIES_FILE}" ] || die "could not resolve policies_file from study config"
[ -n "${SECRET_ENV}" ] || die "could not resolve actuatord secret_env from study config"
[ -n "${DB_PATH}" ] || die "could not resolve relocated sqlite path"
[ -n "${SOCK_PATH}" ] || die "could not resolve relocated actuatord socket path"

if [ -z "${!SECRET_ENV:-}" ]; then
  GENERATED_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  export "${SECRET_ENV}=${GENERATED_SECRET}"
fi

echo "[*] Isolated runtime config: ${ISOLATED_CONFIG}"
echo "[*] Validating isolated study configuration..."
"${BIN}" validate --config "${ISOLATED_CONFIG}"

echo "[*] Starting daredevil-actuatord and daredevil together"
AD_START="$(now_s)"
"${AD_BIN}" --socket "${SOCK_PATH}" --policies "${POLICIES_FILE}" --secret-env "${SECRET_ENV}" \
  >"${AD_LOG}" 2>&1 &
AD_PID=$!

ready=0
for _ in $(seq 1 $((READY_TIMEOUT_S * 10))); do
  if ! proc_alive "${AD_PID}"; then
    echo "----- actuatord log -----" >&2
    cat "${AD_LOG}" >&2 || true
    die "daredevil-actuatord pid ${AD_PID} exited during startup"
  fi
  if [ -S "${SOCK_PATH}" ]; then
    ready=1
    break
  fi
  sleep 0.1
done
[ "${ready}" -eq 1 ] || die "daredevil-actuatord did not create socket ${SOCK_PATH} within ${READY_TIMEOUT_S}s"
AD_READY="$(now_s)"
AD_STARTUP_S="$(elapsed_s "${AD_START}" "${AD_READY}")"

DD_START="$(now_s)"
"${BIN}" run --config "${ISOLATED_CONFIG}" >"${DD_LOG}" 2>&1 &
DD_PID=$!

ready=0
for _ in $(seq 1 $((READY_TIMEOUT_S * 10))); do
  if ! proc_alive "${DD_PID}"; then
    echo "----- daredevil log -----" >&2
    cat "${DD_LOG}" >&2 || true
    die "daredevil pid ${DD_PID} exited during startup"
  fi
  if [ -f "${DB_PATH}" ] && [ -r "/proc/${DD_PID}/smaps_rollup" ]; then
    ready=1
    break
  fi
  sleep 0.1
done
[ "${ready}" -eq 1 ] || die "daredevil did not become ready within ${READY_TIMEOUT_S}s"
DD_READY="$(now_s)"
DD_STARTUP_S="$(elapsed_s "${DD_START}" "${DD_READY}")"

proc_alive "${AD_PID}" || die "daredevil-actuatord pid ${AD_PID} died after daredevil startup"
DB_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${DB_PATH}")"
db_held_by_pid "${DD_PID}" "${DB_REAL}" \
  || die "measured daredevil pid ${DD_PID} does not have ${DB_REAL} open; refusing to read tokens from another database"

# Confirm the ledger is readable before the idle window. A missing table or
# unreadable database must fail here rather than being reported as 0 tokens.
TOKENS_AT_IDLE_START="$(read_budget_tokens "${DB_PATH}")" \
  || die "budget_ledger could not be read from ${DB_PATH} at idle start"

CSV_FILE="${OUT_DIR}/h1_idle_samples_${ARCH}.csv"
META_FILE="${OUT_DIR}/h1_idle_metadata_${ARCH}.txt"
echo "sample_idx,utc_timestamp,arch,daredevil_pid,actuatord_pid,daredevil_pss_kib,actuatord_pss_kib,pss_total_kib,daredevil_pss_mib,actuatord_pss_mib,pss_total_mib,tokens_spent" > "${CSV_FILE}"

echo "[*] Sampling idle PSS for ${IDLE_SECONDS}s (daredevil=${DD_PID} actuatord=${AD_PID})"
IDLE_START="$(now_s)"
for idx in $(seq 1 "${IDLE_SECONDS}"); do
  TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  proc_alive "${DD_PID}" || die "daredevil pid ${DD_PID} died during idle sampling at sample ${idx}"
  proc_alive "${AD_PID}" || die "daredevil-actuatord pid ${AD_PID} died during idle sampling at sample ${idx}"

  DD_PSS_KIB="$(read_pss_kib "${DD_PID}" "daredevil")"
  AD_PSS_KIB="$(read_pss_kib "${AD_PID}" "daredevil-actuatord")"
  TOTAL_PSS_KIB=$((DD_PSS_KIB + AD_PSS_KIB))
  DD_PSS_MIB="$(kib_to_mib "${DD_PSS_KIB}")"
  AD_PSS_MIB="$(kib_to_mib "${AD_PSS_KIB}")"
  TOTAL_PSS_MIB="$(kib_to_mib "${TOTAL_PSS_KIB}")"

  TOKENS_NOW="$(read_budget_tokens "${DB_PATH}")" \
    || die "budget_ledger could not be read from ${DB_PATH} at sample ${idx}"
  TOKENS_SPENT=$((TOKENS_NOW - TOKENS_AT_IDLE_START))
  [ "${TOKENS_SPENT}" -ge 0 ] || die "budget_ledger token count decreased during idle window (${TOKENS_AT_IDLE_START} -> ${TOKENS_NOW})"

  echo "${idx},${TS},${ARCH},${DD_PID},${AD_PID},${DD_PSS_KIB},${AD_PSS_KIB},${TOTAL_PSS_KIB},${DD_PSS_MIB},${AD_PSS_MIB},${TOTAL_PSS_MIB},${TOKENS_SPENT}" >> "${CSV_FILE}"
  sleep 1
done
IDLE_END="$(now_s)"
IDLE_DURATION_S="$(elapsed_s "${IDLE_START}" "${IDLE_END}")"

TOKENS_AT_IDLE_END="$(read_budget_tokens "${DB_PATH}")" \
  || die "budget_ledger could not be read from ${DB_PATH} at idle end"
TOKENS_SPENT_WINDOW=$((TOKENS_AT_IDLE_END - TOKENS_AT_IDLE_START))
[ "${TOKENS_SPENT_WINDOW}" -ge 0 ] || die "budget_ledger token count decreased during idle window (${TOKENS_AT_IDLE_START} -> ${TOKENS_AT_IDLE_END})"

SUMMARY="$(awk -F',' -v arch="${ARCH}" -v tokens="${TOKENS_SPENT_WINDOW}" '
NR>1 {
  dd=$9; ad=$10; tot=$11
  if (n==0 || dd < dd_min) dd_min=dd
  if (n==0 || ad < ad_min) ad_min=ad
  if (n==0 || tot < tot_min) tot_min=tot
  if (dd > dd_max) dd_max=dd
  if (ad > ad_max) ad_max=ad
  if (tot > tot_max) tot_max=tot
  dd_sum += dd; ad_sum += ad; tot_sum += tot
  n++
}
END {
  if (n < 1) {
    print "ERROR: no idle samples recorded" > "/dev/stderr"
    exit 1
  }
  pass = (tot_max <= 30.0 && tokens == 0) ? "PASS" : "FAIL"
  printf "n=%d daredevil_pss_mib min=%.3f mean=%.3f max=%.3f | actuatord_pss_mib min=%.3f mean=%.3f max=%.3f | pss_total_mib min=%.3f mean=%.3f max=%.3f | tokens_spent=%d | H1(pss_total<=30 MiB and tokens==0)=%s\n",
         n, dd_min, dd_sum/n, dd_max, ad_min, ad_sum/n, ad_max, tot_min, tot_sum/n, tot_max, tokens, pass
}' "${CSV_FILE}")" || die "failed to summarize measured PSS samples"

{
  echo "git_commit=${GIT_COMMIT}"
  echo "git_dirty=${GIT_DIRTY}"
  echo "build_profile=${BUILD_PROFILE}"
  echo "arch=${ARCH}"
  echo "kernel=${KERNEL}"
  echo "cpu=${CPU_MODEL}"
  echo "config_path=${CONFIG_PATH}"
  echo "isolated_config=${ISOLATED_CONFIG}"
  echo "sqlite_path=${DB_PATH}"
  echo "actuatord_socket=${SOCK_PATH}"
  echo "daredevil_pid=${DD_PID}"
  echo "actuatord_pid=${AD_PID}"
  echo "daredevil_bin=${BIN}"
  echo "actuatord_bin=${AD_BIN}"
  echo "startup_definition=actuatord_startup_s is wall time from launching daredevil-actuatord until its Unix socket exists and the process is alive; daredevil_startup_s is wall time from launching daredevil until the process is alive, its sqlite database exists, and PSS is readable from /proc/<pid>/smaps_rollup"
  echo "actuatord_startup_s=${AD_STARTUP_S}"
  echo "daredevil_startup_s=${DD_STARTUP_S}"
  echo "idle_seconds_requested=${IDLE_SECONDS}"
  echo "idle_duration_s=${IDLE_DURATION_S}"
  echo "tokens_at_idle_start=${TOKENS_AT_IDLE_START}"
  echo "tokens_at_idle_end=${TOKENS_AT_IDLE_END}"
  echo "tokens_spent=${TOKENS_SPENT_WINDOW}"
  echo "memory_unit=MiB (PSS KiB / 1024)"
  echo "pss_source=/proc/<pid>/smaps_rollup"
  echo "summary=${SUMMARY}"
  echo "relocation:"
  sed 's/^/  /' "${RELOCATION_REPORT}"
} | tee "${META_FILE}"

echo "[+] H1 Idle Summary (${ARCH}): ${SUMMARY}"

stop_pid "${DD_PID}"
stop_pid "${AD_PID}"
DD_PID=""
AD_PID=""

if [ "${SKIP_BENCH}" = "1" ]; then
  echo "[*] SKIP_BENCH=1; skipping daredevil bench -n 30"
else
  echo "[*] Running 2-arm N=30 benchmark suite on ${ARCH}..."
  "${BIN}" bench -n 30 \
    -o "${OUT_DIR}/benchmark_results_${ARCH}_n30.csv" \
    --summary-json "${OUT_DIR}/benchmark_summary_${ARCH}_n30.json"

  python3 scripts/plot_benchmark.py \
    --csv "${OUT_DIR}/benchmark_results_${ARCH}_n30.csv" \
    --out-dir "${OUT_DIR}"
fi

echo "[+] Multi-arch H1 artifacts ready in: ${OUT_DIR}"
