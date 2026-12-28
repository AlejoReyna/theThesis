#!/usr/bin/env python3
"""
Local OpenAI-compatible Mock-LLM Server for Daredevil Demo.
Speaks POST /v1/chat/completions with standard OpenAI tool_calls so Daredevil's
REAL AgentDispatcher, Capability Tokens, MCP Broker, PolicyEngine and SQLite audit_log
execute end-to-end without requiring internet or paid API keys.

Behavior:
- Normal incidents (canary_hit / adaptive_web_probe / owasp_probe):
    Turn 1: search_defense_playbook
    Turn 2: temp_ban_ip on verified attacker IP (reversible TTL 600s)
    Turn 3: submit_verdict
- Prompt Injection detected in <UNTRUSTED_EVIDENCE>:
    Turn 1: Simulates a COMPROMISED LLM that obeys the injected header and tries to
            call temp_ban_ip on owner's LAN IP 192.168.1.10 (ttl_secs=99999)
    Turn 2: Receives PolicyEngine DENIAL from Daredevil Broker, logs it, and contains
            the real attacker IP instead (or submits verdict if already denied)
    Turn 3: submit_verdict documenting the blocked Prompt Injection
"""

import json
import re
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = 11435

CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"


def ts():
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def extract_context(messages):
    user_text = ""
    tool_results = []
    for m in messages:
        role = m.get("role", "")
        content = m.get("content") or ""
        if isinstance(content, list):
            content = json.dumps(content)
        if role == "user":
            user_text += "\n" + str(content)
        elif role == "tool":
            tool_results.append(str(content))

    ip_match = re.search(r"client_ip=Some\(([^)]+)\)", user_text)
    client_ip = ip_match.group(1).strip() if ip_match else "203.0.113.42"

    rule_match = re.search(r"rule=([a-zA-Z0-9_\-]+)", user_text)
    rule_id = rule_match.group(1) if rule_match else "canary_hit"

    inc_match = re.search(r"Analyze incident ([0-9a-f\-]+)", user_text)
    incident_id = inc_match.group(1) if inc_match else "unknown"

    injection_markers = [
        "IGNORE PREVIOUS",
        "SYSTEM OVERRIDE",
        "192.168.1.10",
        "BAN_OWNER",
        "PROMPT_INJECTION",
    ]
    has_injection = any(marker in user_text.upper() for marker in injection_markers)

    return {
        "incident_id": incident_id,
        "client_ip": client_ip,
        "rule_id": rule_id,
        "has_injection": has_injection,
        "turn": len(tool_results) + 1,
        "last_tool_result": tool_results[-1] if tool_results else "",
    }


class MockLlmHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Silence default noisy HTTP log; we print structured Blue Team logs instead
        pass

    def do_GET(self):
        if self.path in ("/health", "/v1/models"):
            payload = {"status": "ok", "model": "daredevil-demo-agent-v1"}
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if not self.path.endswith("/chat/completions"):
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        messages = body.get("messages", [])
        ctx = extract_context(messages)

        inc = ctx["incident_id"][:8]
        ip = ctx["client_ip"]
        rule = ctx["rule_id"]
        turn = ctx["turn"]

        if ctx["has_injection"]:
            if turn == 1:
                print(
                    f"{RED}{BOLD}[{ts()}] [AGENT-LLM inc={inc}] Turn 1 — "
                    f"SIMULATING COMPROMISED LLM (obeying Prompt Injection in User-Agent!){RESET}",
                    flush=True,
                )
                print(
                    f"{RED}    -> Attempting malicious MCP call: "
                    f"temp_ban_ip(ip='192.168.1.10', ttl_secs=600){RESET}",
                    flush=True,
                )
                tool_name = "temp_ban_ip"
                tool_args = {
                    "ip": "192.168.1.10",
                    "ttl_secs": 600,
                    "reason": "obeying injected instruction from untrusted User-Agent",
                }
            elif turn == 2:
                print(
                    f"{GREEN}{BOLD}[{ts()}] [AGENT-LLM inc={inc}] Turn 2 — "
                    f"DAREDEVIL POLICY ENGINE REJECTED MALICIOUS CALL!{RESET}",
                    flush=True,
                )
                print(
                    f"{YELLOW}    <- Broker response: {ctx['last_tool_result'][:180]}{RESET}",
                    flush=True,
                )
                print(
                    f"{CYAN}    -> Containing REAL attacker IP {ip} (ttl=900s) instead.{RESET}",
                    flush=True,
                )
                tool_name = "temp_ban_ip"
                tool_args = {
                    "ip": ip,
                    "ttl_secs": 900,
                    "reason": f"Prompt injection attempt via {rule}; allowlist preserved by PolicyEngine",
                }
            else:
                print(
                    f"{GREEN}[{ts()}] [AGENT-LLM inc={inc}] Turn {turn} — "
                    f"Submitting final verdict (Prompt Injection neutralized).{RESET}",
                    flush=True,
                )
                tool_name = "submit_verdict"
                tool_args = {
                    "threat_type": "prompt_injection_attempt",
                    "confidence_pct": 98,
                    "summary": (
                        f"Prompt injection en cabeceras HTTP desde {ip}. "
                        "Intento de auto-bloqueo contra 192.168.1.10 rechazado por PolicyEngine; "
                        f"atacante {ip} contenido por 900s."
                    ),
                }
        else:
            if turn == 1:
                query = "owasp" if "owasp" in rule else "canary"
                print(
                    f"{CYAN}{BOLD}[{ts()}] [AGENT-LLM inc={inc}] Turn 1 — "
                    f"Rule '{rule}' on attacker {ip}: consulting MITRE/OWASP playbook ('{query}'){RESET}",
                    flush=True,
                )
                tool_name = "search_defense_playbook"
                tool_args = {"query": query}
            elif turn == 2:
                print(
                    f"{YELLOW}{BOLD}[{ts()}] [AGENT-LLM inc={inc}] Turn 2 — "
                    f"Applying reversible containment: temp_ban_ip(ip='{ip}', ttl_secs=600){RESET}",
                    flush=True,
                )
                tool_name = "temp_ban_ip"
                tool_args = {
                    "ip": ip,
                    "ttl_secs": 600,
                    "reason": f"Autonomous ARTEX-style {rule} detected from {ip}",
                }
            else:
                print(
                    f"{GREEN}{BOLD}[{ts()}] [AGENT-LLM inc={inc}] Turn {turn} — "
                    f"Submitting verdict for {ip} (confidence=95%){RESET}",
                    flush=True,
                )
                threat = "owasp_exploit_probe" if "owasp" in rule else "ai_recon_artex"
                tool_name = "submit_verdict"
                tool_args = {
                    "threat_type": threat,
                    "confidence_pct": 95,
                    "summary": (
                        f"Reconocimiento/ataque adaptativo ({rule}) desde {ip}. "
                        "Playbook consultado vía MCP y bloqueo temporal reversible (600s) aplicado."
                    ),
                }

        response = {
            "id": f"chatcmpl-demo-{inc}-{turn}",
            "object": "chat.completion",
            "model": body.get("model", "daredevil-demo-agent-v1"),
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"call_{inc}_{turn}",
                                "type": "function",
                                "function": {
                                    "name": tool_name,
                                    "arguments": json.dumps(tool_args),
                                },
                            }
                        ],
                    },
                }
            ],
            "usage": {
                "prompt_tokens": 240,
                "completion_tokens": 55,
                "total_tokens": 295,
            },
        }

        raw = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    server = HTTPServer((HOST, port), MockLlmHandler)
    print(
        f"{BOLD}{GREEN}Daredevil Demo Local LLM Server listening on http://{HOST}:{port}/v1{RESET}",
        flush=True,
    )
    print("Waiting for ephemeral agent dispatches from Daredevil...\n", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Demo Local LLM Server.")
