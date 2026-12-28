#!/usr/bin/env python3
"""H1 idle measurement for Daredevil on Linux.

Each startup launches fresh daredevil and daredevil-actuatord processes with a
fresh database, stabilizes, then samples. The datum for a startup is the median
of its samples; samples inside a startup are not replicates.

Memory is reported in MiB (KiB / 1024). This script records measurements and
does not declare an H1 verdict.

Startup duration ("duración de cada arranque"):
  actuatord_startup_s — monotonic time from launching daredevil-actuatord until
    its log reports that it is listening and the Unix socket exists.
  daredevil_startup_s — monotonic time from launching daredevil until its log
    reports that the sentinel is running, enabled collectors that emit a ready
    line are up, the process holds the study database, and budget_ledger is
    readable.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import secrets
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    raise SystemExit("ERROR: PyYAML is required to relocate the study configuration") from exc


READY_TIMEOUT_S = 30.0
BUILD_PROFILE = "release"
DD_READY_MARK = "Daredevil sentinel running"
AD_READY_MARK = "daredevil-actuatord listening"
HONEYPOT_READY_MARK = "honeypot collector listening"
BROKER_READY_MARK = "MCP Action Broker listening"
COLLECTOR_STOPPED_MARK = "collector stopped"
FIXED_RUST_LOG = "info"


class MeasureError(RuntimeError):
    pass


def die(message: str) -> None:
    raise MeasureError(message)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def kib_to_mib(kib: float) -> float:
    return kib / 1024.0


def median(values: list[float]) -> float:
    if not values:
        die("cannot take the median of an empty sample list")
    return float(statistics.median(values))


def proc_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if not stat_path.is_file():
        return False
    try:
        raw = stat_path.read_text(encoding="utf-8")
    except OSError:
        return False
    rparen = raw.rfind(")")
    if rparen < 0:
        return False
    fields = raw[rparen + 2 :].split()
    return bool(fields) and fields[0] != "Z"


def read_smaps_rollup(pid: int, label: str) -> dict[str, int]:
    if not proc_alive(pid):
        die(f"{label} pid {pid} is not running; refusing to record a memory sample")
    path = Path(f"/proc/{pid}/smaps_rollup")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        die(f"cannot read PSS for {label} pid {pid} from {path}: {exc}")
    values: dict[str, int] = {}
    for line in text.splitlines():
        if line.startswith("Pss:") or line.startswith("Pss_Anon:"):
            parts = line.split()
            if len(parts) < 2 or not parts[1].isdigit():
                die(f"invalid {parts[0]} value in {path} for {label} pid {pid}")
            values[parts[0][:-1]] = int(parts[1])
    if "Pss" not in values:
        die(f"Pss line missing in {path} for {label} pid {pid}")
    if "Pss_Anon" not in values:
        die(f"Pss_Anon line missing in {path} for {label} pid {pid}")
    return values


def read_status(pid: int, label: str) -> dict[str, int]:
    if not proc_alive(pid):
        die(f"{label} pid {pid} is not running; refusing to record a status sample")
    path = Path(f"/proc/{pid}/status")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        die(f"cannot read {path} for {label} pid {pid}: {exc}")
    values: dict[str, int] = {}
    for line in text.splitlines():
        if line.startswith("VmHWM:") or line.startswith("Threads:"):
            parts = line.split()
            if len(parts) < 2 or not parts[1].isdigit():
                die(f"invalid {parts[0]} value in {path} for {label} pid {pid}")
            values[parts[0][:-1]] = int(parts[1])
    if "VmHWM" not in values:
        die(f"VmHWM line missing in {path} for {label} pid {pid}")
    if "Threads" not in values:
        die(f"Threads line missing in {path} for {label} pid {pid}")
    return values


def read_cpu_ticks(pid: int, label: str) -> int:
    if not proc_alive(pid):
        die(f"{label} pid {pid} is not running; refusing to record a CPU sample")
    path = Path(f"/proc/{pid}/stat")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        die(f"cannot read {path} for {label} pid {pid}: {exc}")
    rparen = raw.rfind(")")
    if rparen < 0:
        die(f"malformed {path} for {label} pid {pid}")
    fields = raw[rparen + 2 :].split()
    if len(fields) < 13:
        die(f"malformed {path} for {label} pid {pid}")
    try:
        return int(fields[11]) + int(fields[12])
    except ValueError:
        die(f"invalid utime/stime in {path} for {label} pid {pid}")
    raise AssertionError("unreachable")


def cpu_pct(delta_ticks: int, elapsed_s: float, clk_tck: int) -> float:
    if elapsed_s <= 0:
        die("CPU sample interval must be positive")
    return (delta_ticks / float(clk_tck)) / elapsed_s * 100.0


def open_ledger(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        die(f"cannot read budget_ledger/incidents from {db_path}: database file is missing")
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        conn.execute("SELECT 1 FROM budget_ledger LIMIT 1")
        conn.execute("SELECT 1 FROM incidents LIMIT 1")
        return conn
    except Exception as exc:
        die(f"cannot read budget_ledger/incidents from {db_path}: {exc}")
    raise AssertionError("unreachable")


def read_tokens(db_path: Path) -> int:
    conn = open_ledger(db_path)
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) FROM budget_ledger"
        ).fetchone()
    except Exception as exc:
        die(f"cannot read budget_ledger from {db_path}: {exc}")
    finally:
        conn.close()
    if row is None or row[0] is None:
        die(f"budget_ledger query returned no value from {db_path}")
    return int(row[0])


def read_incidents(db_path: Path) -> int:
    conn = open_ledger(db_path)
    try:
        row = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()
    except Exception as exc:
        die(f"cannot read incidents from {db_path}: {exc}")
    finally:
        conn.close()
    if row is None or row[0] is None:
        die(f"incidents query returned no value from {db_path}")
    return int(row[0])


def db_held_by_pid(pid: int, db_path: Path) -> bool:
    db_real = str(db_path.resolve())
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        entries = list(fd_dir.iterdir())
    except OSError:
        return False
    for fd in entries:
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target in {db_real, db_real + "-wal", db_real + "-shm"}:
            return True
    return False


def detect_cpu_model() -> str:
    try:
        lscpu = subprocess.check_output(["lscpu"], text=True, stderr=subprocess.DEVNULL)
        for line in lscpu.splitlines():
            if line.lower().startswith("model name:"):
                value = line.split(":", 1)[1].strip()
                if value and value.lower() != "unknown":
                    return value
    except (OSError, subprocess.CalledProcessError):
        pass

    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        text = cpuinfo.read_text(encoding="utf-8", errors="replace")
        fields: dict[str, str] = {}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if value and key not in fields:
                fields[key] = value
        for key in ("model name", "hardware", "cpu model"):
            value = fields.get(key, "")
            if value and value.lower() != "unknown":
                return value
        implementer = fields.get("cpu implementer")
        part = fields.get("cpu part")
        architecture = fields.get("cpu architecture")
        if implementer and part:
            bits = [f"ARM implementer {implementer} part {part}"]
            if architecture:
                bits.append(f"architecture {architecture}")
            return ", ".join(bits)

    die("could not determine CPU model from lscpu or /proc/cpuinfo")
    raise AssertionError("unreachable")


def detect_libc() -> str:
    libc = os.confstr("CS_GNU_LIBC_VERSION")
    if libc:
        return libc
    try:
        out = subprocess.check_output(["ldd", "--version"], text=True, stderr=subprocess.STDOUT)
        first = out.splitlines()[0].strip()
        if first:
            return first
    except (OSError, subprocess.CalledProcessError, IndexError):
        pass
    die("could not determine libc version")
    raise AssertionError("unreachable")


def git_output(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_path(base: Path, value: str) -> str:
    path = Path(value)
    if not path.is_absolute():
        path = (base / path).resolve()
    return str(path)


def collector_enabled(section: Any, default: bool) -> bool:
    if not isinstance(section, dict):
        return False
    if "enabled" not in section:
        return default
    return bool(section.get("enabled"))


def inspect_runtime_config(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        die(f"isolated config is not a YAML mapping: {path}")
    collectors = cfg.get("collectors") or {}
    if not isinstance(collectors, dict):
        die("collectors section is not a mapping")
    enabled = []
    if collector_enabled(collectors.get("honeypot"), True):
        enabled.append("honeypot")
    for name, default in (
        ("http_log", True),
        ("ssh_log", True),
        ("fim", False),
        ("docker_events", False),
        ("wazuh_alerts", False),
    ):
        if collector_enabled(collectors.get(name), default):
            enabled.append(name)
    broker = cfg.get("broker") or {}
    broker_enabled = bool(broker.get("enabled")) if isinstance(broker, dict) else False
    return {"enabled_collectors": enabled, "broker_enabled": broker_enabled}


def write_isolated_config(src: Path, dst: Path, runtime_dir: Path) -> dict[str, str]:
    with src.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        die(f"CONFIG_PATH is not a YAML mapping: {src}")

    base = src.parent
    for key in ("policies_file", "detectors_dir", "knowledge_dir", "agents_dir"):
        if cfg.get(key):
            cfg[key] = resolve_path(base, cfg[key])

    collectors = cfg.get("collectors") or {}
    if not isinstance(collectors, dict):
        die("collectors section is not a mapping")
    wazuh = collectors.get("wazuh_alerts")
    if isinstance(wazuh, dict) and wazuh.get("enabled"):
        die("CONFIG_PATH enables the Wazuh collector; H1 idle measurement requires a study configuration without it")
    for name in ("http_log", "ssh_log", "wazuh_alerts"):
        section = collectors.get(name)
        if isinstance(section, dict) and section.get("path"):
            section["path"] = resolve_path(base, section["path"])

    actuators = cfg.get("actuators") or {}
    actuatord = actuators.get("actuatord") if isinstance(actuators, dict) else None
    if not isinstance(actuatord, dict) or not actuatord.get("enabled"):
        die("CONFIG_PATH must enable actuators.actuatord so daredevil and daredevil-actuatord run together")
    if not actuatord.get("socket_path"):
        die("actuators.actuatord.socket_path is missing")
    if not actuatord.get("secret_env"):
        die("actuators.actuatord.secret_env is missing")

    storage = cfg.get("storage") or {}
    if not storage.get("sqlite_path"):
        die("storage.sqlite_path is missing")

    orig_db = resolve_path(base, storage["sqlite_path"])
    orig_sock = resolve_path(base, str(actuatord["socket_path"]))
    new_db = str((runtime_dir / "data" / "daredevil.db").resolve())
    new_sock = str((runtime_dir / "run" / "daredevil-actuatord.sock").resolve())
    storage["sqlite_path"] = new_db
    actuatord["socket_path"] = new_sock
    cfg["storage"] = storage
    actuators["actuatord"] = actuatord
    cfg["actuators"] = actuators
    cfg["collectors"] = collectors

    policies = Path(cfg["policies_file"])
    if not policies.is_file():
        die(f"policies_file not found: {policies}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(cfg, fh, sort_keys=False)

    return {
        "source_config": str(src),
        "isolated_config": str(dst),
        "orig_db": orig_db,
        "sqlite_path": new_db,
        "orig_sock": orig_sock,
        "socket_path": new_sock,
        "policies_file": str(policies),
        "secret_env": str(actuatord["secret_env"]),
    }


def child_env(secret_env: str, worker_threads: int, malloc_arena_max: int) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TOKIO_WORKER_THREADS": str(worker_threads),
        "MALLOC_ARENA_MAX": str(malloc_arena_max),
        "RUST_LOG": FIXED_RUST_LOG,
        secret_env: secrets.token_hex(32),
    }
    return env


def stop_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    proc.terminate()
    try:
        proc.wait(timeout=1)
        return
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=1)


def log_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def log_contains(path: Path, mark: str) -> bool:
    return mark in log_text(path)


def sleep_until(deadline_mono: float, health) -> None:
    while True:
        health()
        remaining = deadline_mono - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.2, remaining))


def wait_until(predicate, timeout_s: float, health) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        health()
        if predicate():
            return
        time.sleep(0.1)
    die(f"timed out after {timeout_s:.0f}s waiting for readiness")


SAMPLE_FIELDS = [
    "sample_idx",
    "utc_timestamp",
    "daredevil_pid",
    "actuatord_pid",
    "daredevil_pss_kib",
    "actuatord_pss_kib",
    "pss_total_kib",
    "daredevil_pss_mib",
    "actuatord_pss_mib",
    "pss_total_mib",
    "daredevil_pss_anon_kib",
    "actuatord_pss_anon_kib",
    "pss_anon_total_kib",
    "daredevil_pss_anon_mib",
    "actuatord_pss_anon_mib",
    "pss_anon_total_mib",
    "daredevil_vmhwm_kib",
    "actuatord_vmhwm_kib",
    "daredevil_vmhwm_mib",
    "actuatord_vmhwm_mib",
    "daredevil_threads",
    "actuatord_threads",
    "daredevil_cpu_ticks_delta",
    "actuatord_cpu_ticks_delta",
    "daredevil_cpu_pct",
    "actuatord_cpu_pct",
    "tokens_total",
    "incidents_total",
]


def sample_once(
    idx: int,
    dd_pid: int,
    ad_pid: int,
    db_path: Path,
    prev_cpu: dict[str, int],
    prev_mono: float,
    clk_tck: int,
) -> tuple[dict[str, Any], dict[str, int], float]:
    now = time.monotonic()
    elapsed = now - prev_mono
    dd_mem = read_smaps_rollup(dd_pid, "daredevil")
    ad_mem = read_smaps_rollup(ad_pid, "daredevil-actuatord")
    dd_status = read_status(dd_pid, "daredevil")
    ad_status = read_status(ad_pid, "daredevil-actuatord")
    dd_ticks = read_cpu_ticks(dd_pid, "daredevil")
    ad_ticks = read_cpu_ticks(ad_pid, "daredevil-actuatord")
    dd_delta = dd_ticks - prev_cpu["daredevil"]
    ad_delta = ad_ticks - prev_cpu["actuatord"]
    if dd_delta < 0 or ad_delta < 0:
        die("CPU tick counters moved backwards; refusing to record a CPU sample")

    pss_total = dd_mem["Pss"] + ad_mem["Pss"]
    anon_total = dd_mem["Pss_Anon"] + ad_mem["Pss_Anon"]
    row = {
        "sample_idx": idx,
        "utc_timestamp": utc_now(),
        "daredevil_pid": dd_pid,
        "actuatord_pid": ad_pid,
        "daredevil_pss_kib": dd_mem["Pss"],
        "actuatord_pss_kib": ad_mem["Pss"],
        "pss_total_kib": pss_total,
        "daredevil_pss_mib": f"{kib_to_mib(dd_mem['Pss']):.3f}",
        "actuatord_pss_mib": f"{kib_to_mib(ad_mem['Pss']):.3f}",
        "pss_total_mib": f"{kib_to_mib(pss_total):.3f}",
        "daredevil_pss_anon_kib": dd_mem["Pss_Anon"],
        "actuatord_pss_anon_kib": ad_mem["Pss_Anon"],
        "pss_anon_total_kib": anon_total,
        "daredevil_pss_anon_mib": f"{kib_to_mib(dd_mem['Pss_Anon']):.3f}",
        "actuatord_pss_anon_mib": f"{kib_to_mib(ad_mem['Pss_Anon']):.3f}",
        "pss_anon_total_mib": f"{kib_to_mib(anon_total):.3f}",
        "daredevil_vmhwm_kib": dd_status["VmHWM"],
        "actuatord_vmhwm_kib": ad_status["VmHWM"],
        "daredevil_vmhwm_mib": f"{kib_to_mib(dd_status['VmHWM']):.3f}",
        "actuatord_vmhwm_mib": f"{kib_to_mib(ad_status['VmHWM']):.3f}",
        "daredevil_threads": dd_status["Threads"],
        "actuatord_threads": ad_status["Threads"],
        "daredevil_cpu_ticks_delta": dd_delta,
        "actuatord_cpu_ticks_delta": ad_delta,
        "daredevil_cpu_pct": f"{cpu_pct(dd_delta, elapsed, clk_tck):.3f}",
        "actuatord_cpu_pct": f"{cpu_pct(ad_delta, elapsed, clk_tck):.3f}",
        "tokens_total": read_tokens(db_path),
        "incidents_total": read_incidents(db_path),
    }
    return row, {"daredevil": dd_ticks, "actuatord": ad_ticks}, now


def run_startup(
    *,
    startup_idx: int,
    run_dir: Path,
    config_path: Path,
    bin_path: Path,
    ad_bin: Path,
    stabilize_s: float,
    sample_s: float,
    interval_s: float,
    clk_tck: int,
    worker_threads: int,
    malloc_arena_max: int,
) -> dict[str, Any]:
    startup_dir = run_dir / f"startup-{startup_idx:02d}"
    if startup_dir.exists():
        die(f"refusing to overwrite existing startup directory {startup_dir}")
    startup_dir.mkdir(parents=True)

    runtime_dir = Path(tempfile.mkdtemp(prefix=f"h1-startup-{startup_idx:02d}-"))
    isolated_config = runtime_dir / "daredevil.h1-study.isolated.yaml"
    reloc = write_isolated_config(config_path, isolated_config, runtime_dir)
    runtime = inspect_runtime_config(isolated_config)
    db_path = Path(reloc["sqlite_path"])
    sock_path = Path(reloc["socket_path"])
    dd_log = startup_dir / "daredevil.log"
    ad_log = startup_dir / "actuatord.log"
    env = child_env(reloc["secret_env"], worker_threads, malloc_arena_max)

    print(f"[*] startup {startup_idx}: validating isolated config {isolated_config}")
    validate = subprocess.run(
        [str(bin_path), "validate", "--config", str(isolated_config)],
        check=False,
        text=True,
        capture_output=True,
        env=env,
    )
    if validate.returncode != 0:
        shutil.rmtree(runtime_dir, ignore_errors=True)
        die(f"isolated config failed validation:\n{validate.stdout}{validate.stderr}")

    ad_proc: subprocess.Popen[Any] | None = None
    dd_proc: subprocess.Popen[Any] | None = None
    try:
        print(f"[*] startup {startup_idx}: launching daredevil-actuatord and daredevil")
        ad_start = time.monotonic()
        with ad_log.open("w", encoding="utf-8") as ad_fh:
            ad_proc = subprocess.Popen(
                [
                    str(ad_bin),
                    "--socket",
                    str(sock_path),
                    "--policies",
                    reloc["policies_file"],
                    "--secret-env",
                    reloc["secret_env"],
                ],
                stdout=ad_fh,
                stderr=subprocess.STDOUT,
                env=env,
            )

        def health() -> None:
            if ad_proc is None or ad_proc.poll() is not None or not proc_alive(ad_proc.pid):
                die(f"daredevil-actuatord exited during startup {startup_idx}:\n{log_text(ad_log)}")
            if dd_proc is not None and (
                dd_proc.poll() is not None or not proc_alive(dd_proc.pid)
            ):
                die(f"daredevil exited during startup {startup_idx}:\n{log_text(dd_log)}")
            if log_contains(dd_log, COLLECTOR_STOPPED_MARK):
                die(
                    f"a collector stopped during startup {startup_idx}:\n{log_text(dd_log)}"
                )

        wait_until(
            lambda: sock_path.is_socket() and log_contains(ad_log, AD_READY_MARK),
            READY_TIMEOUT_S,
            health,
        )
        ad_startup_s = time.monotonic() - ad_start

        dd_start = time.monotonic()
        with dd_log.open("w", encoding="utf-8") as dd_fh:
            dd_proc = subprocess.Popen(
                [str(bin_path), "run", "--config", str(isolated_config)],
                stdout=dd_fh,
                stderr=subprocess.STDOUT,
                env=env,
            )

        def dd_ready() -> bool:
            if dd_proc is None:
                return False
            if not log_contains(dd_log, DD_READY_MARK):
                return False
            if runtime["broker_enabled"] and not log_contains(dd_log, BROKER_READY_MARK):
                return False
            if "honeypot" in runtime["enabled_collectors"] and not log_contains(
                dd_log, HONEYPOT_READY_MARK
            ):
                return False
            if not db_path.is_file() or not db_held_by_pid(dd_proc.pid, db_path):
                return False
            try:
                read_tokens(db_path)
            except MeasureError:
                return False
            return Path(f"/proc/{dd_proc.pid}/smaps_rollup").is_file()

        wait_until(dd_ready, READY_TIMEOUT_S, health)
        dd_startup_s = time.monotonic() - dd_start

        tokens_ready = read_tokens(db_path)
        incidents_ready = read_incidents(db_path)

        print(
            f"[*] startup {startup_idx}: stabilizing for {stabilize_s:.3f}s "
            f"(daredevil={dd_proc.pid} actuatord={ad_proc.pid})"
        )
        sleep_until(time.monotonic() + stabilize_s, health)

        tokens_stab = read_tokens(db_path)
        incidents_stab = read_incidents(db_path)

        samples_path = startup_dir / "samples.csv"
        rows: list[dict[str, Any]] = []
        cpu_window_start = {
            "daredevil": read_cpu_ticks(dd_proc.pid, "daredevil"),
            "actuatord": read_cpu_ticks(ad_proc.pid, "daredevil-actuatord"),
        }
        prev_cpu = dict(cpu_window_start)
        window_start = time.monotonic()
        prev_mono = window_start
        idx = 0
        print(
            f"[*] startup {startup_idx}: sampling for {sample_s:.3f}s every {interval_s:.3f}s"
        )
        while True:
            idx += 1
            sleep_until(window_start + idx * interval_s, health)
            row, prev_cpu, prev_mono = sample_once(
                idx, dd_proc.pid, ad_proc.pid, db_path, prev_cpu, prev_mono, clk_tck
            )
            rows.append(row)
            if idx * interval_s >= sample_s:
                break

        if not rows:
            die(f"startup {startup_idx} recorded no samples")

        with samples_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=SAMPLE_FIELDS)
            writer.writeheader()
            writer.writerows(rows)

        window_elapsed = prev_mono - window_start
        dd_cpu_ticks = prev_cpu["daredevil"] - cpu_window_start["daredevil"]
        ad_cpu_ticks = prev_cpu["actuatord"] - cpu_window_start["actuatord"]
        if dd_cpu_ticks < 0 or ad_cpu_ticks < 0:
            die("CPU tick counters moved backwards over the sampling window")
        dd_cpu_pct = cpu_pct(dd_cpu_ticks, window_elapsed, clk_tck)
        ad_cpu_pct = cpu_pct(ad_cpu_ticks, window_elapsed, clk_tck)

        tokens_end = read_tokens(db_path)
        incidents_end = read_incidents(db_path)
        if tokens_end < tokens_stab or tokens_stab < tokens_ready:
            die(f"budget_ledger token count decreased during startup {startup_idx}")
        if incidents_end < incidents_stab or incidents_stab < incidents_ready:
            die(f"incident count decreased during startup {startup_idx}")

        summary = {
            "startup_idx": startup_idx,
            "samples": len(rows),
            "median_daredevil_pss_mib": f"{median([float(r['daredevil_pss_mib']) for r in rows]):.3f}",
            "median_actuatord_pss_mib": f"{median([float(r['actuatord_pss_mib']) for r in rows]):.3f}",
            "median_pss_total_mib": f"{median([float(r['pss_total_mib']) for r in rows]):.3f}",
            "median_daredevil_pss_anon_mib": f"{median([float(r['daredevil_pss_anon_mib']) for r in rows]):.3f}",
            "median_actuatord_pss_anon_mib": f"{median([float(r['actuatord_pss_anon_mib']) for r in rows]):.3f}",
            "median_pss_anon_total_mib": f"{median([float(r['pss_anon_total_mib']) for r in rows]):.3f}",
            "median_daredevil_vmhwm_mib": f"{median([float(r['daredevil_vmhwm_mib']) for r in rows]):.3f}",
            "median_actuatord_vmhwm_mib": f"{median([float(r['actuatord_vmhwm_mib']) for r in rows]):.3f}",
            "median_daredevil_threads": f"{median([float(r['daredevil_threads']) for r in rows]):.1f}",
            "median_actuatord_threads": f"{median([float(r['actuatord_threads']) for r in rows]):.1f}",
            "daredevil_cpu_pct": f"{dd_cpu_pct:.3f}",
            "actuatord_cpu_pct": f"{ad_cpu_pct:.3f}",
            "daredevil_cpu_ticks": dd_cpu_ticks,
            "actuatord_cpu_ticks": ad_cpu_ticks,
            "cpu_window_s": f"{window_elapsed:.3f}",
            "tokens_ready": tokens_ready,
            "tokens_stabilization": tokens_stab,
            "tokens_sampling": tokens_end - tokens_stab,
            "tokens_total": tokens_end,
            "incidents_ready": incidents_ready,
            "incidents_stabilization": incidents_stab,
            "incidents_sampling": incidents_end - incidents_stab,
            "incidents_total": incidents_end,
            "actuatord_startup_s": f"{ad_startup_s:.3f}",
            "daredevil_startup_s": f"{dd_startup_s:.3f}",
            "stabilize_s": f"{stabilize_s:.3f}",
            "sample_s": f"{sample_s:.3f}",
            "interval_s": f"{interval_s:.3f}",
            "samples_file": str(samples_path),
        }

        meta_path = startup_dir / "metadata.txt"
        with meta_path.open("w", encoding="utf-8") as fh:
            fh.write(f"startup_idx={startup_idx}\n")
            fh.write(f"daredevil_pid={dd_proc.pid}\n")
            fh.write(f"actuatord_pid={ad_proc.pid}\n")
            fh.write(
                "startup_definition=actuatord_startup_s is monotonic time from launching "
                "daredevil-actuatord until its log reports that it is listening and the "
                "Unix socket exists; daredevil_startup_s is monotonic time from launching "
                "daredevil until its log reports that the sentinel is running, enabled "
                "collectors with a ready line are up, the process holds the study database, "
                "and budget_ledger is readable\n"
            )
            fh.write(f"actuatord_startup_s={ad_startup_s:.3f}\n")
            fh.write(f"daredevil_startup_s={dd_startup_s:.3f}\n")
            fh.write(f"stabilize_s={stabilize_s:.3f}\n")
            fh.write(f"sample_s={sample_s:.3f}\n")
            fh.write(f"interval_s={interval_s:.3f}\n")
            fh.write(f"enabled_collectors={','.join(runtime['enabled_collectors'])}\n")
            fh.write("datum=median of samples in this startup; samples are not replicates\n")
            fh.write("memory_unit=MiB (KiB / 1024)\n")
            fh.write(
                "cpu_definition=samples.csv daredevil_cpu_pct/actuatord_cpu_pct are "
                "utime+stime deltas since the previous sample, as percent of one CPU; "
                "startups.csv and the values below are the same names computed from the "
                "total tick difference over the whole sampling window\n"
            )
            fh.write(f"daredevil_cpu_pct={dd_cpu_pct:.3f}\n")
            fh.write(f"actuatord_cpu_pct={ad_cpu_pct:.3f}\n")
            fh.write(f"daredevil_cpu_ticks={dd_cpu_ticks}\n")
            fh.write(f"actuatord_cpu_ticks={ad_cpu_ticks}\n")
            fh.write(f"cpu_window_s={window_elapsed:.3f}\n")
            fh.write(f"tokens_ready={tokens_ready}\n")
            fh.write(f"tokens_stabilization={tokens_stab}\n")
            fh.write(f"tokens_sampling={tokens_end - tokens_stab}\n")
            fh.write(f"tokens_total={tokens_end}\n")
            fh.write(f"incidents_ready={incidents_ready}\n")
            fh.write(f"incidents_stabilization={incidents_stab}\n")
            fh.write(f"incidents_sampling={incidents_end - incidents_stab}\n")
            fh.write(f"incidents_total={incidents_end}\n")
            fh.write(f"sqlite_path={db_path}\n")
            fh.write(f"actuatord_socket={sock_path}\n")
            fh.write(f"daredevil_log={dd_log}\n")
            fh.write(f"actuatord_log={ad_log}\n")
            fh.write("relocation:\n")
            fh.write(f"  sqlite_path: {reloc['orig_db']} -> {reloc['sqlite_path']}\n")
            fh.write(f"  actuatord_socket: {reloc['orig_sock']} -> {reloc['socket_path']}\n")
            fh.write(f"  daredevil_log: stdout/stderr -> {dd_log}\n")
            fh.write(f"  actuatord_log: stdout/stderr -> {ad_log}\n")
            fh.write(
                "  unchanged_study_settings: policies, detectors, knowledge, agents, broker, "
                "collectors (except resolved relative paths), notifiers, autonomy mode\n"
            )
        print(
            f"[+] startup {startup_idx}: median_pss_total_mib={summary['median_pss_total_mib']} "
            f"daredevil_cpu_pct={summary['daredevil_cpu_pct']} "
            f"tokens_total={tokens_end} incidents_total={incidents_end} samples={len(rows)}"
        )
        return summary
    finally:
        stop_proc(dd_proc)
        stop_proc(ad_proc)
        shutil.rmtree(runtime_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Measure Daredevil H1 idle PSS, CPU, tokens, and incidents across independent startups."
    )
    parser.add_argument("--config", default="presets/daredevil.h1-study.yaml")
    parser.add_argument("--startups", type=int, default=1)
    parser.add_argument("--stabilize-s", type=float, default=600.0)
    parser.add_argument("--sample-s", type=float, default=300.0)
    parser.add_argument("--interval-s", type=float, default=5.0)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--tokio-worker-threads", type=int, default=2)
    parser.add_argument("--malloc-arena-max", type=int, default=2)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.startups < 1:
        die("--startups must be >= 1")
    if args.stabilize_s < 0 or args.sample_s <= 0 or args.interval_s <= 0:
        die("--stabilize-s must be >= 0 and --sample-s/--interval-s must be > 0")
    if args.tokio_worker_threads < 1 or args.malloc_arena_max < 1:
        die("--tokio-worker-threads and --malloc-arena-max must be >= 1")
    if not Path("/proc/self/smaps_rollup").is_file():
        die("PSS requires /proc/<pid>/smaps_rollup; this host cannot provide a real H1 memory measurement")

    repo = Path(git_output(Path.cwd(), "rev-parse", "--show-toplevel"))
    os.chdir(repo)
    config_path = Path(args.config).resolve()
    if not config_path.is_file():
        die(f"CONFIG_PATH does not exist: {config_path}")

    arch = os.uname().machine
    out_root = Path(args.out_dir) if args.out_dir else Path(f"docs/benchmarks/h1-{arch}")
    out_root.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = out_root / f"run-{run_id}"
    if run_dir.exists():
        die(f"refusing to overwrite existing run directory {run_dir}")
    run_dir.mkdir()

    kernel = f"{os.uname().sysname} {os.uname().release}"
    cpu = detect_cpu_model()
    cpu_count = os.cpu_count()
    if not cpu_count:
        die("could not determine CPU count")
    pagesize = os.sysconf("SC_PAGESIZE")
    libc = detect_libc()
    clk_tck = os.sysconf("SC_CLK_TCK")
    commit = git_output(repo, "rev-parse", "HEAD")
    dirty = "true" if git_output(repo, "status", "--porcelain") else "false"
    config_hash = sha256_file(config_path)
    try:
        rustc_version = subprocess.check_output(["rustc", "--version"], text=True).strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        die(f"could not read rustc version: {exc}")

    print(
        f"[*] Building daredevil and daredevil-actuatord with --locked --{BUILD_PROFILE} "
        f"so binaries match commit {commit} (dirty={dirty})"
    )
    build = subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "daredevil",
            "-p",
            "daredevil-actuatord",
        ],
        cwd=repo,
        check=False,
    )
    if build.returncode != 0:
        die("release build failed")

    bin_path = repo / "target" / "release" / "daredevil"
    ad_bin = repo / "target" / "release" / "daredevil-actuatord"
    if not os.access(bin_path, os.X_OK):
        die(f"missing measured binary {bin_path}")
    if not os.access(ad_bin, os.X_OK):
        die(f"missing measured binary {ad_bin}")

    host_meta = run_dir / "metadata.txt"
    with host_meta.open("w", encoding="utf-8") as fh:
        fh.write(f"git_commit={commit}\n")
        fh.write(f"git_dirty={dirty}\n")
        fh.write(f"build_profile={BUILD_PROFILE}\n")
        fh.write("cargo_build=cargo build --locked --release -p daredevil -p daredevil-actuatord\n")
        fh.write(f"rustc_version={rustc_version}\n")
        fh.write(f"config_path={config_path}\n")
        fh.write(f"config_sha256={config_hash}\n")
        fh.write(f"arch={arch}\n")
        fh.write(f"kernel={kernel}\n")
        fh.write(f"cpu={cpu}\n")
        fh.write(f"cpu_count={cpu_count}\n")
        fh.write(f"pagesize={pagesize}\n")
        fh.write(f"libc={libc}\n")
        fh.write(f"clk_tck={clk_tck}\n")
        fh.write(f"tokio_worker_threads={args.tokio_worker_threads}\n")
        fh.write(f"malloc_arena_max={args.malloc_arena_max}\n")
        fh.write(f"rust_log={FIXED_RUST_LOG}\n")
        fh.write(f"startups={args.startups}\n")
        fh.write(f"stabilize_s={args.stabilize_s}\n")
        fh.write(f"sample_s={args.sample_s}\n")
        fh.write(f"interval_s={args.interval_s}\n")
        fh.write("memory_unit=MiB (KiB / 1024)\n")
        fh.write("pss_source=/proc/<pid>/smaps_rollup\n")
        fh.write("status_source=/proc/<pid>/status\n")
        fh.write(
            "cpu_source=samples.csv daredevil_cpu_pct/actuatord_cpu_pct are per-sample "
            "utime+stime deltas since the previous sample; startups.csv daredevil_cpu_pct/"
            "actuatord_cpu_pct are the total tick difference over the whole sampling window\n"
        )
        fh.write("clock=time.monotonic\n")
        fh.write("datum=median of samples within each startup; samples are not replicates\n")
        fh.write(
            "startup_definition=actuatord_startup_s is monotonic time from launching "
            "daredevil-actuatord until its log reports that it is listening and the "
            "Unix socket exists; daredevil_startup_s is monotonic time from launching "
            "daredevil until its log reports that the sentinel is running, enabled "
            "collectors with a ready line are up, the process holds the study database, "
            "and budget_ledger is readable\n"
        )
        fh.write("verdict=none; this script records measurements only\n")

    summaries: list[dict[str, Any]] = []
    for idx in range(1, args.startups + 1):
        summaries.append(
            run_startup(
                startup_idx=idx,
                run_dir=run_dir,
                config_path=config_path,
                bin_path=bin_path,
                ad_bin=ad_bin,
                stabilize_s=args.stabilize_s,
                sample_s=args.sample_s,
                interval_s=args.interval_s,
                clk_tck=clk_tck,
                worker_threads=args.tokio_worker_threads,
                malloc_arena_max=args.malloc_arena_max,
            )
        )

    summary_path = run_dir / "startups.csv"
    fieldnames = list(summaries[0].keys())
    with summary_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(summaries)

    print(f"[+] wrote {len(summaries)} startup rows to {summary_path}")
    print("[+] H1 measurements recorded; no verdict is declared")
    print(f"[+] H1 artifacts ready in: {run_dir}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except MeasureError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
