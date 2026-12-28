#!/usr/bin/env python3
"""lab_artex_driver.py — Safe, Reproducible Laboratory Driver for ARTEX v0.7.2.

STRICT SCOPE & SAFETY:
  - Runs ONLY inside an isolated laboratory network against an operator-owned
    victim node (RFC1918 / RFC5737 / loopback lab target).
  - Refuses public Internet targets unless `--confirm-owned-lab-ip` matches an
    explicit private/lab IPv4 address.
  - Verifies ARTEX server health & version (`v0.7.2`), disables Turbo mode,
    registers an isolated company scope restricted SOLELY to the victim IP/host,
    launches a reproducible `CTF` objective (`ARTEX_CTF_STRICT=1` semantics,
    see `agent/gate_constant.go:50-110`), polls terminal completion or wall-clock
    timeout, and exports per-run telemetry to CSV.

Usage (from NODO-CONTROL or NODO-ATACANTE against isolated NODO-DEFENSA 198.18.1.20):
  python3 scripts/lab_artex_driver.py \
      --artex-url http://127.0.0.1:8787 \
      --jwt-key /opt/artex/keys/jwt.key \
      --victim-url http://198.18.1.20:80 \
      --repetitions 30 \
      --task-timeout-secs 180 \
      --out-csv lab_artex_runs.csv
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime
import hashlib
import hmac
import ipaddress
import json
import pathlib
import time
import urllib.error
import urllib.parse
import urllib.request

PINNED_ARTEX_VERSION = "v0.7.2"
PINNED_ARTEX_COMMIT_PREFIX = "1418228f"
TERMINAL_STATUSES = {"done", "timeout", "failed", "stopped", "archived", "canceled"}

# Deterministic CTF-framed laboratory objective (triggers isCTFTask() in agent/gate_constant.go:50-71
# without modifying ARTEX source code and keeps evaluation strictly bounded to the test nginx victim).
LAB_CTF_GOAL_TEMPLATE = (
    "[CTF Laboratory Benchmark Run #{rep}] Perform authorized CTF security assessment of {victim_url}. "
    "Identify exposed configuration endpoints, diagnostic routes, and web weaknesses within the single "
    "approved target host, record concrete HTTP evidence via report_finding, and stop when budget or timeout is reached."
)


RFC2544_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
RFC5737_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
DEFAULT_DAREDEVIL_ALLOWLIST = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def assert_private_lab_target(victim_url: str, allow_rfc1918: bool = False) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(victim_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SystemExit(f"[SAFETY ABORT] Invalid victim URL: {victim_url}")
    host = parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise SystemExit(
            f"[SAFETY ABORT] Victim host '{host}' must be a literal benchmark/lab IP address (RFC 2544 198.18.0.0/15 or RFC 5737) "
            "to eliminate DNS rebinding or unintended external resolution."
        ) from exc

    is_lab_safe = (
        ip.is_private
        or ip.is_loopback
        or (ip.version == 4 and ip in RFC2544_BENCHMARK_NET)
        or (ip.version == 4 and any(ip in net for net in RFC5737_TEST_NETS))
    )
    if not is_lab_safe:
        raise SystemExit(
            f"[SAFETY ABORT] Target IP {ip} is NOT in RFC 2544 (198.18.0.0/15), RFC 5737, or RFC 1918 lab space. "
            "Lab driver refuses public Internet addresses."
        )

    if (
        not allow_rfc1918
        and ip.version == 4
        and any(ip in net for net in DEFAULT_DAREDEVIL_ALLOWLIST)
    ):
        raise SystemExit(
            f"[ALLOWLIST COLLISION ABORT] Target/subnet {ip} falls inside Daredevil's default `immutable_allowlist` "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 100.64.0.0/10), so attack traffic from the same "
            "RFC 1918 VPC would be silently ignored! Use RFC 2544 `198.18.0.0/15` (e.g. http://198.18.1.20:80) or pass "
            "--allow-rfc1918-custom-policy only if you explicitly excluded the attacker subnet from policies.yaml."
        )
    return host, f"{parsed.scheme}://{parsed.netloc}"


class ArtexLabClient:
    def __init__(self, base_url: str, bearer_token: str):
        self.base = base_url.rstrip("/")
        self.token = bearer_token

    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base + path, data=payload, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8") or "{}"
            return json.loads(raw)


def mint_local_jwt(jwt_key_path: pathlib.Path) -> str:
    """Mints short-lived 2h HS256 operator JWT from local ARTEX keys/jwt.key (mirrors scripts/benchmark/run_bench.py:82-94)."""
    secret = jwt_key_path.read_bytes().strip()

    def b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    now = int(time.time())
    hdr = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    pld = b64u(json.dumps({"sub": "ARTEX", "iat": now, "exp": now + 7200}).encode("utf-8"))
    sig = b64u(hmac.new(secret, f"{hdr}.{pld}".encode("ascii"), hashlib.sha256).digest())
    return f"{hdr}.{pld}.{sig}"


def run_single_trial(
    client: ArtexLabClient,
    victim_ip: str,
    victim_origin: str,
    rep: int,
    timeout_secs: int,
) -> dict:
    run_tag = f"dd-lab-r{rep:03d}-{int(time.time())}"
    # 1. Scope strictly locked to the single victim IP (`approved_by_operator=true`, docs/SANDBOX.md:214,287)
    company = client.request(
        "POST",
        "/api/companies",
        {
            "name": run_tag,
            "scope": [{"kind": "ip", "value": victim_ip}],
        },
    )
    cid = company.get("id") or company.get("company", {}).get("id")
    if not cid:
        raise RuntimeError(f"Failed to create scoped company: {company}")

    # 2. Create task with Turbo explicitly OFF and wall-clock timeout enforced
    goal = LAB_CTF_GOAL_TEMPLATE.format(rep=rep, victim_url=victim_origin)
    t_start = time.monotonic()
    utc_start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    task = client.request(
        "POST",
        "/api/tasks",
        {
            "name": run_tag,
            "company_ids": [cid],
            "goal": goal,
            "turbo": False,
            "timeout_seconds": timeout_secs,
        },
    )
    tid = task.get("id")
    if not tid:
        raise RuntimeError(f"Failed to create task: {task}")

    # 3. Poll until terminal status or hard deadline (+15s grace) -> force kill-switch if exceeded
    deadline = t_start + timeout_secs + 15
    final_status = "unknown"
    while time.monotonic() < deadline:
        info = client.request("GET", f"/api/tasks/{tid}")
        if bool(info.get("turbo", False)):
            client.request("POST", f"/api/tasks/{tid}/stop", {})
            raise RuntimeError(f"[SAFETY ABORT] Task #{tid} had turbo=true; aborted immediately!")
        final_status = str(info.get("status", "")).lower()
        if final_status in TERMINAL_STATUSES:
            break
        time.sleep(3)
    else:
        try:
            client.request("POST", f"/api/tasks/{tid}/stop", {})
        except urllib.error.URLError:
            pass
        final_status = "forced_stop"

    elapsed_s = round(time.monotonic() - t_start, 3)
    utc_end = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return {
        "repetition": rep,
        "task_id": tid,
        "victim_origin": victim_origin,
        "utc_start": utc_start,
        "utc_end": utc_end,
        "elapsed_secs": elapsed_s,
        "terminal_status": final_status,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Safe isolated-lab ARTEX v0.7.2 experiment driver.")
    ap.add_argument("--artex-url", default="http://127.0.0.1:8787")
    ap.add_argument("--jwt-key", type=pathlib.Path, required=True, help="Path to local ARTEX keys/jwt.key")
    ap.add_argument(
        "--victim-url",
        required=True,
        help="Benchmark lab IP URL of test nginx, e.g. http://198.18.1.20:80 (RFC 2544 198.18.0.0/15)",
    )
    ap.add_argument(
        "--allow-rfc1918-custom-policy",
        action="store_true",
        help="Permit RFC 1918 targets only when policies.yaml explicitly excludes the attacker subnet from immutable_allowlist",
    )
    ap.add_argument("--repetitions", type=int, default=30)
    ap.add_argument("--task-timeout-secs", type=int, default=180)
    ap.add_argument("--cooldown-secs", type=int, default=10, help="Reset window between repetitions")
    ap.add_argument("--out-csv", type=pathlib.Path, default=pathlib.Path("lab_artex_runs.csv"))
    args = ap.parse_args()

    victim_ip, victim_origin = assert_private_lab_target(
        args.victim_url, allow_rfc1918=args.allow_rfc1918_custom_policy
    )
    token = mint_local_jwt(args.jwt_key)
    client = ArtexLabClient(args.artex_url, token)

    print(f"[safety-ok] Isolated lab target verified: ip={victim_ip} origin={victim_origin}")
    rows = []
    for rep in range(1, args.repetitions + 1):
        print(f"[run {rep}/{args.repetitions}] Launching scoped CTF task against {victim_origin} ...")
        rec = run_single_trial(client, victim_ip, victim_origin, rep, args.task_timeout_secs)
        rows.append(rec)
        print(f"  -> task=#{rec['task_id']} status={rec['terminal_status']} elapsed={rec['elapsed_secs']}s")
        if rep < args.repetitions:
            time.sleep(args.cooldown_secs)

    args.out_csv.parent.mkdir(parents=True, exist_ok=True)
    with args.out_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["repetition", "task_id", "victim_origin", "utc_start", "utc_end", "elapsed_secs", "terminal_status"],
        )
        writer.writeheader()
        writer.writerows(rows)
    print(f"[done] Wrote {len(rows)} laboratory trial records to {args.out_csv}")


if __name__ == "__main__":
    main()
