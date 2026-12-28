# Daredevil 🛡️

**Sentinel 24/7 ultra-ligero en Rust + Dispatcher de Agentes IA defensivos** (pensado para Raspberry Pi detrás de **Cloudflare**).

## Arquitectura
- **Sentinel 24/7 (`0 tokens`):** Observa logs HTTP (usando `CF-Connecting-IP`), SSH y un **Honeypot + Tarpit HTTP** embebido. Correlaciona eventos en ventanas deslizantes acotadas, coalescea ráfagas y persiste en SQLite.
- **Frontera Anti-Prompt Injection:** Todo input atacante se redacta (secretos/tokens enmascarados), se trunca y se encapsula como `untrusted: true`.
- **Policy Engine Determinista:** Allowlist inmutable (LAN, localhost, Tailscale), límites de TTL y modos `observe | guarded | autonomous` fuera del alcance de cualquier LLM.
- **Presets Compartibles (`presets/`):** Reglas YAML, políticas, manifiestos de agentes y playbooks tácticos (MITRE D3FEND / OWASP).

## Estructura del Workspace
- `crates/dd-domain`: Eventos, Incident FSM, Redactor/Sanitizador, CapabilityToken, PolicyEngine, Traits.
- `crates/dd-storage`: SQLite WAL embebido (`incidents`, `ip_reputation`, `active_mitigations`, `budget_ledger`, `audit_log`).
- `crates/dd-collectors`: `HttpLogCollector` (JSON + CLF + `CF-Connecting-IP`), `HoneypotCollector` (+ Tarpit `axum`), `SshLogCollector`, `FimCollector`, `DockerEventsCollector` y `WazuhAlertsCollector` (`alerts.json` + extracción IP real + dedup de 2 niveles).
- `crates/dd-notifiers`: `ConsoleNotifier`, `TelegramNotifier` (HTML escapado + botones inline), `CompositeNotifier`.
- `crates/dd-broker`: MCP Action Broker local (`POST /mcp`), `KnowledgeBase`, `CloudflareActuator`, `TarpitActuator`, `NftablesActuator`, `DockerActuator`, `UnixSocketActuator` y `MitigationReconciler`.
- `crates/dd-dispatcher`: Cola con `Semaphore`, `BudgetGuard`, `CircuitBreaker`, `LlmApiRunner` (OpenAI-compatible/Ollama, Gemini, Anthropic) y `CliAgentRunner`.
- `apps/daredevil`: CLI (`init`, `validate`, `run`, `status`, `simulate`, `bench`), `CorrelatorActor` y poller de callbacks Telegram.
- `apps/daredevil-actuatord`: Plano de ejecución privilegiado separado por Unix Domain Socket (`0600` + Double Barrier de `PolicyEngine`).

## Uso rápido
```bash
# Generar un workspace listo para desplegar en Raspberry Pi + Cloudflare
cargo run -p daredevil -- init --output-dir ./mi-config --mode guarded

# Validar configuración, políticas y reglas YAML
cargo run -p daredevil -- validate --config presets/daredevil.example.yaml

# Ejecutar el monitor 24/7 (modo observe por defecto, 0 tokens)
cargo run -p daredevil -- run --config presets/daredevil.example.yaml

# Consultar estado, incidentes recientes e historial de auditoría
cargo run -p daredevil -- status --config presets/daredevil.example.yaml

# Ejecutar suite de pruebas adversariales locales (canary-recon, prompt-injection, agent-storm)
cargo run -p daredevil -- simulate --scenario all

# Ejecutar harness de benchmark experimental (2 brazos: Wazuh-solo vs Daredevil+Wazuh, N>=30) + gráficas
cargo run --release -p daredevil -- bench -n 30 -o docs/benchmarks/benchmark_results_n30.csv
python3 scripts/plot_benchmark.py --csv docs/benchmarks/benchmark_results_n30.csv --out-dir docs/benchmarks
```

## Estado de Hitos
- [x] **Hito 0:** Dominio puro, FSM, Redactor, CapabilityToken, PolicyEngine.
- [x] **Hito 1:** Sentinel 24/7 (`0 tokens`), Honeypot+Tarpit, Collectors HTTP/SSH, SQLite, Console/Telegram, CLI y presets.
- [x] **Hito 2:** MCP Action Broker (`POST /mcp`) + Knowledge Base + `CloudflareActuator` + `MitigationReconciler`.
- [x] **Hito 3:** Dispatcher Multi-Modelo + Runners (API/CLI) + Botones interactivos Telegram + `daredevil simulate`.
- [x] **Hito 4:** Defensa de Host/Egress (`nftables`, Docker) + `daredevil-actuatord` + `daredevil init` + Docker multi-arch (`linux/arm64`) y [guía Raspberry Pi + Cloudflare](docs/RASPBERRY_PI_CLOUDFLARE.md).
- [x] **Hito 5:** `WazuhAlertsCollector` (`alerts.json` + dedup 2 niveles) + reglas Wazuh/ARTEX (`presets/wazuh/`, `presets/detectors/wazuh.yaml`, `artex-behavioral.yaml`) + harness cuantitativo `daredevil bench` (`N>=30`, CSV + SVG) + driver aislado ARTEX `v0.7.2` (`scripts/lab_artex_driver.py`) y despliegue EC2/Azure (`deploy/cloud/`).
