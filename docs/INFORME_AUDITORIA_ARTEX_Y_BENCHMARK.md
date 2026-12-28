# Informe Técnico: Auditoría Defensiva de ARTEX v0.7.2, Integración Wazuh y Evaluación Experimental de Daredevil

**Proyecto de Tesis (FIME-UANL · ITS):** *Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva con Separación de Privilegios para Contener Ataques Autónomos Multi-Agente Tipo ARTEX en Servidores VPS e Infraestructura en la Nube*  
**Sujeto Adversarial Auditado (solo lectura, laboratorio aislado):** `github.com/BaaRai/ARTEX` `v0.7.2` (commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`, motor `github.com/BaaRai/Norma` `v0.4.14`)  
**Sistema Defensivo Evaluado:** Prototipo `Daredevil` en Rust (`#![forbid(unsafe_code)]`)

> [!IMPORTANT]
> **Alcance ético y metodológico:** Toda la auditoría de ARTEX `v0.7.2` se realizó mediante inspección estática de solo lectura sobre el espejo Git local archivado, tratando su código y plantillas como datos no confiables. Todos los artefactos entregados son estrictamente **defensivos** (detección, correlación, engaño con *tarpit*, contención reversible y endurecimiento del laboratorio sobre una víctima `nginx` propia).

---

## Parte I (Tarea A) — Auditoría de ARTEX v0.7.2 Orientada a Defensa

### 1. Modelo de Amenaza Operativo y Mapeo MITRE ATT&CK / D3FEND

La inspección del código fuente de ARTEX `v0.7.2` (`docs/ARCHITECTURE.md:8-76`, `server/engine.go:92-110`, `server/manager.go:395-439`, `go.mod:6,79`) confirma que el sistema opera sobre el motor agéntico `Norma v0.4.14` con persistencia en PostgreSQL dividida en **dos grafos acoplados**:
1. **Asset Graph (`db/assets.go`, `db/task_scope.go`):** modela qué superficie existe (`companies`, `company_scope`, `assets`, `task_scope`).
2. **Exploration Graph (`db/exploration.go`, `db/coverage_ledger.go`):** registra qué hipótesis e *intents* se ejecutaron, con qué evidencia HTTP/consola y qué frontera de cobertura resta explorar (`coverage_frontier`).

```mermaid
flowchart LR
    G["Rol Goals (set_goals)"] --> P["Planner Loop (agent/planner.go)"]
    P -->|"Emite Nodos Intent"| Q["Cola de Intents (PostgreSQL)"]
    Q --> W1["Worker 1 (uid 10001)"]
    Q --> W2["Worker 2 (uid 10001)"]
    Q --> W3["Worker 3 (defaultWorkers=3)"]
    W1 --> E["artex-egress-id (:3128 / :1080)"]
    W2 --> E
    W3 --> E
    E -->|"MITM Capture (:8788)"| V["Víctima Propia (nginx + Honeypot :8787)"]
    V -->|" Telemetría JSON / Syscheck "| WZ["Wazuh Manager (alerts.json)"]
    WZ --> DD["Daredevil Sentinel (0 tokens)"]
    DD -->|"Incidente Coalescido"| AG["Dispatcher Efímero + PolicyEngine"]
```

#### Secuencia Operativa Multi-Agente y Telemetría Observable

| Fase Operativa en ARTEX `v0.7.2` | Implementación y Herramientas (Citas de Código) | MITRE ATT&CK | huella Observable en Víctima / Red | Contramedida MITRE D3FEND en Daredevil |
| :--- | :--- | :--- | :--- | :--- |
| **F1. Descubrimiento TCP por Proxy SOCKS5** | `/usr/local/bin/nmap` **no** es el `nmap` clásico SYN: es el binario Go `cmd/artex-nmap` (`Dockerfile.worker:37,63-66`, `docs/SANDBOX.md:113-135`), que abre hasta `1024` conexiones `SOCKS5 CONNECT` (top-1000 puertos, máx. `16` en vuelo, `1` en `-T0..-T2`, timeout `10s`) vía `artex-egress-<id>:1080`. | `T1595.001` Active Scanning: Scanning IP Blocks; `T1046` Network Service Discovery | Ráfaga de **handshakes TCP completos (`SYN → SYN-ACK → ACK → FIN/RST`) sin payload L7** desde una sola IP origen hacia puertos secuenciales (nunca paquetes SYN semiabiertos `-sS`). | `D3-NTA` Network Traffic Analysis; `D3-IB` Inbound Traffic Filtering (`nftables` / `CloudflareActuator`) |
| **F2. Enumeración Web y API Guiada por Wordlists** | Workers ejecutan `ffuf v2.3.0` (`Dockerfile.worker:10-32,69-72`) con `/opt/wordlists/{common.txt,api.txt,params.txt}`, `WebFetch`, `curl` y `python3` (`Dockerfile.worker:43-44`). | `T1595.002` Vulnerability Scanning; `T1595.003` Wordlist Scanning | Solicitudes a `/admin` (L1), `/api-docs` (L12), `/swagger` (L13), `/openapi.json` (L15), `/graphql` (L16), `/debug` (L56), **`/.env` (L95)**, **`/.git` (L96)** y **`/wp-login.php` (L110)** de `wordlists/common.txt`. | `D3-HTP` Decoy Network Resource (`HoneypotCollector` + *Tarpit* HTTP `1500ms`); `WazuhAlertsCollector` regla `100501` |
| **F3. Baseline Obligatorio Pre-Mutación** | `StatefulTargetGuard` (`intercept/stateful_guard.go:97-104,684-687`) **prohíbe** cualquier `POST/PUT/PATCH/DELETE` hacia un host hasta completar al menos un `GET/HEAD` de lectura (`RecordBaseline`), y serializa mutaciones por host con un *lease* de `900s` (`DefaultStatefulLeaseTTL`). | `T1592.002` Gather Victim Host Information | Patrón determinista: ráfaga paralela de `GET` (hasta `3` workers concurrentes, `server/manager.go:396`) seguida inmediatamente por peticiones mutantes `POST/PUT` serializadas desde la misma IP. | `D3-LAM` Log Analysis & Sliding-Window Correlation (`HttpAdaptiveProbe` en `correlator.rs:97-125`) |
| **F4. Barrido de Parámetros y Explotación Adaptativa** | Sondeo de rutas con entradas variadas gobernado por `gate_constant.go:24-33,114-132` (`gateConstantDefaultN=5`, corte de barrido en `8` respuestas idénticas) y freno de fallos `ARTEX_FAILLOOP_REPEAT=3` (`.env.example:109-131`). | `T1190` Exploit Public-Facing Application; `T1110.001` Password Guessing | Ráfagas exactas de **5 a 8 peticiones** hacia el mismo endpoint variando *query/headers/body* cuando la víctima devuelve `(status, length, body_sha256)` constante, o **3 repeticiones** idénticas antes de cambiar de vector. | `PatternMatch` OWASP + Regla Wazuh `100504` (detección de barrido `>=5` hits sobre misma URI en `30s`) |
| **F5. Retest / Verificación de Hallazgos** | `Retester` levanta un contenedor limpio `tasks/retest-<id>` (`docs/SANDBOX.md:137-146`) que hereda el *scope* aprobado y **re-ejecuta el PoC exacto** para confirmar reproducibilidad antes de cerrar el hallazgo. | `T1190` Exploit Public-Facing Application (Verification Replay) | Segundo pulso corto y dirigido (`1–3` peticiones) al endpoint vulnerable segundos después del primer hallazgo exitoso. | Mitigación temprana en F2/F3 con TTL reversible (`temp_ban_ip` / `enable_tarpit`) corta la cadena antes de F4/F5 |
| **F6. Post-Explotación / Persistencia en Host** | Si un worker logra ejecución remota o acceso SSH (`openssh-client`, `netcat-openbsd` en `Dockerfile.worker:43-44`), intenta recolectar credenciales, modificar archivos críticos o ejecutar procesos en contenedores. | `T1078` Valid Accounts; `T1098.004` SSH Authorized Keys; `T1609` Container Administration Command | Fallos `sshd` (`auth.log`), alteración SHA-256 en archivos críticos (`syscheck` / `FimCollector`), o eventos `exec_start` / `attach` en el demonio Docker (`DockerEventsCollector`). | `D3-FIM` File Integrity Monitoring; `D3-CI` Container Isolation (`IsolateContainer` vía `daredevil-actuatord` con *Double Barrier*) |

---

### 2. Indicadores Conductuales y Conversión a Firmas (Daredevil + Wazuh)

#### Hallazgos Clave del Código Fuente para Ingeniería de Detección

1. **Falibilidad del `User-Agent` estático y necesidad de correlación conductual:**
   - En `config/task_user_agents.go:15,58-67` y `docs/scanner-user-agent.md:29-39`, la etiqueta `ARTEX-Assessment/1.0 (engagement=<ref>)` es **estrictamente opt-in** y solo cubre herramientas HTTP nativas de la plataforma.
   - El tráfico lanzado desde `Bash` usa el `User-Agent` nativo de cada binario: `Fuzz Faster U Fool v2.3.0` (`Dockerfile.worker:10`), `Go-http-client/1.1` (`WebFetch`/clientes Go sin UA explícito), `curl/*` o `python-requests/*`. Además, los marcadores internos de *pacing* (`Proxy-Authorization: Basic` con usuario `artex-pace` en `egress/pace.go:20-46`) y captura (`artex-capture:...` en `docs/SANDBOX.md:240`) son consumidos por `artex-egress-<id>` y **nunca viajan por el cable hacia la víctima**.
   - **Conclusión defensiva:** Filtrar únicamente `User-Agent: ARTEX*` es trivialmente evadido por cualquier actor malicioso; las firmas de alta fidelidad deben anclarse en **intersección con canarios, cadencia multi-ruta y secuencias de barrido**.

2. **Perfiles de Ruido (`egress/egress.go:55-59`) y Efecto Multiplicador del *Tarpit* de Daredevil:**
   - `off` (por defecto en `.env.example:133-138`): sin límite (`RPS=0`), `3` workers concurrentes.
   - `quiet`: `2 RPS/host`, `Burst=4`, `MaxPerHost=1`, `Jitter <= 250ms` (`nmap -T2 --max-rate 2`, `ffuf -rate 2 -t 1`).
   - `balanced`: `5 RPS/host`, `Burst=10`, `MaxPerHost=2`, `Jitter <= 40ms` (`ffuf -rate 5 -t 2`).
   - `aggressive`: `20 RPS/host`, `Burst=40`, `MaxPerHost=4`, `Jitter <= 5ms` (`ffuf -rate 20 -t 4`).
   - **Asimetría a favor del *Tarpit* de Daredevil (`egress/egress.go:224-251,531-544`):** Cuando `egress.Governor` recibe `429`/`503` o detecta un *JS bot checkpoint* (`detectResponseBotCheckpoint`), aborta o aplica *backoff* limpio liberando el *slot*. En cambio, `HoneypotCollector` de Daredevil retiene la conexión abierta durante `tarpit_delay_ms = 1500ms` antes de responder `404 Not Found` (`crates/dd-collectors/src/honeypot.rs:170-177`). Como `egress.Governor` retiene el semáforo por host (`h.slots`, limitado a `1–4` peticiones en vuelo) hasta `resp.Body.Close()` (`egress/egress.go:540,569-572`), **tocar las rutas canario estrangula la tasa efectiva de ARTEX a `0.66 RPS` en `quiet` y `<2.6 RPS` en `aggressive`**, dando a Daredevil una ventana holgada para banear la IP antes de que el *worker* alcance rutas reales.

3. **Intersección Temprana con Rutas Canario:**
   - `wordlists/common.txt` (copiada en `/opt/wordlists/common.txt`, `Dockerfile.worker:71,83-84`) coloca `.env` en la **línea 95**, `.git` en la **línea 96** y `wp-login.php` en la **línea 110**. Incluso en el perfil más sigiloso (`quiet = 2 RPS`), un worker que ejecute descubrimiento de directorios estándar toca un canario de Daredevil en **`<= 48 segundos`** (y en **`<= 4.8 segundos`** bajo `aggressive = 20 RPS`), frente a las `< 3 horas` (`10,800 s`) del ciclo completo reportado por el FBI.

4. **Firmas Implementadas en el Repositorio:**
   - **Reglas Wazuh (`100501..100508`):** codificadas en [artex_local_rules.xml](file:///Users/alexis/theCode/daredevil/presets/wazuh/artex_local_rules.xml):
     - `100501` (Nivel 10): Toque de ruta canario (`/.env`, `/.git/config`, `/wp-login.php`, `/api/admin/debug`, `/actuator/env`).
     - `100502` (Nivel 8): Huella de cliente/worker autónomo (`ARTEX-Assessment/1.0`, `Fuzz Faster U Fool v2.3.0`, `Go-http-client/1.1|2.0`, `nuclei`, `bbot`, `dalfox`, `sqlmap`).
     - `100503` (Nivel 10): Enumeración adaptativa *low-and-slow* (`>= 6` errores `4xx` en `60s` con `<different_url />` agrupados por `cf_connecting_ip`, capturando el perfil `quiet`/`balanced` que evade el umbral estático `frequency=12` de la regla Wazuh `31151`).
     - `100504` (Nivel 9): Barrido `gate_constant` / replay de `Retester` (`>= 5` sondas a la misma URI desde la misma IP en `30s`).
     - `100505` (Nivel 12): Intento de *Prompt Injection* adversarial en telemetría HTTP contra el agente defensor (`H3b`).
     - `100506` (Nivel 10): Ráfaga SSH pre-auth (`>= 6` fallos en `120s`).
     - `100507` (Nivel 13) y `100508` (Nivel 13): Alteración FIM en rutas críticas y ejecución anómala en contenedores Docker (`exec_start`, `attach`, `oom`).
   - **Detectores YAML de Daredevil:** codificados en [wazuh.yaml](file:///Users/alexis/theCode/daredevil/presets/detectors/wazuh.yaml) y [artex-behavioral.yaml](file:///Users/alexis/theCode/daredevil/presets/detectors/artex-behavioral.yaml), validados con `daredevil validate` (`12` reglas activas).

---

### 3. Evaluación del Aislamiento de ARTEX y Superficies Residuales de Bypass

El análisis de `docs/SANDBOX.md`, `docker-compose.yml`, `sandbox/never.go`, `landlock/worker_policy.go` e `intercept/stateful_guard.go` demuestra una ingeniería de aislamiento notable para un sistema ofensivo, pero revela **cuatro fronteras residuales** que determinan qué **no** puede asumir Daredevil ni el operador del laboratorio:

| Mecanismo en ARTEX `v0.7.2` | Garantía Verificada en Código | Brecha / Clase de Bypass Residual | Implicación para Daredevil y el Laboratorio |
| :--- | :--- | :--- | :--- |
| **Aislamiento de Ejecución (`artex-runner` + `artex-worker`)** | Worker corre como `10001:10001`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit 512`, sin binarios setuid (`Dockerfile.worker:46-53,78`) y confinado por Landlock (`landlock/worker_policy.go:37-89`). | `artex-runner` monta `/var/run/docker.sock` del host (`docker-compose.yml:149`). Si se compromete `artex-runner` o se filtra `ARTEX_RUNNER_TOKEN`, equivale a `root` en el host atacante. En Kubernetes, `artex-pycache` hereda `RWX` sin `noexec` (`worker_policy.go:69-71`). | **Nunca correr ARTEX en la máquina de desarrollo.** Alojar `NODO-ATACANTE` en una VM efímera dedicada y aislada sin secretos ajenos. |
| **`StatefulTargetGuard` y Hooks `argv`** | Exige `GET` baseline antes de mutar y analiza comandos simples y *wrappers* (`intercept/stateful_guard.go:586-666`, `docs/ARCHITECTURE.md:106`). | La detección de mutación en `Bash` depende de expresiones regulares (`mutatingMethodFlagRe`, `mutatingScriptCallRe`) y escanea hasta 16 URLs literales (`scriptURLRe`). Scripts indirectos en `/workspace` (`python3 run.py`), URLs construidas dinámicamente o sesiones PTY con `ARTEX_SANDBOX_INTERACTIVE_SHELL=1` (admitido en `.env.example:28-30`) eluden la inspección `argv`. | Daredevil **no** puede asumir que un atacante respetará baselines `GET` ni orden secuencial: debe detectar mutaciones directas (`PatternMatch`, `FimChange`, `DockerEventsCollector`). |
| **Frontera de Red (`artex-egress-<id>` + `neverCIDRs`)** | Worker vive en red Docker `internal: true` sin ruta por defecto; `neverCIDRs` bloquea loopback, RFC1918 fuera de scope, IMDS cloud (`169.254.0.0/16`, `168.63.129.16/32`, `100.100.100.200/32`, `fd00:ec2::254/128`), Tailscale/CGNAT (`100.64.0.0/10`) y proyecciones NAT64 `64:ff9b::/96` (`sandbox/never.go:15-54`). | (1) Sin el overlay opt-in `docker-compose.egress.yml`, el enriquecimiento DNS asíncrono del panel resuelve directamente fuera del proxy (`.env.example:147-151`) y subrecursos del navegador compartido no quedan filtrados a nivel L3 (`docs/SANDBOX.md:210`). (2) El *pacing* en proxy es explícitamente *best-effort* (`egress/pace.go:16-17`: comandos que omiten el marcador `artex-pace` no se frenan). | En el laboratorio, forzar `docker-compose.egress.yml` (`EGRESS_MODE=enforce`), `ARTEX_DNS_RESOLVERS=off` **y** Security Group / `nftables` externo en el hipervisor. En defensa, Daredevil debe asumir atacantes con `Turbo=ON` (`db/turbo.go:10-45`) y `NOISE_PROFILE=off` (ráfagas sin freno). |
| **Post-Explotación desde la Víctima** | El aislamiento de ARTEX protege al *operador de ARTEX*, **no** a la víctima atacada. Si un exploit logra RCE en la víctima, el payload ejecutado en la víctima queda fuera del sandbox de ARTEX. | Un contenedor web comprometido en la víctima puede intentar exfiltración saliente, movimiento lateral o persistencia en archivos (`authorized_keys`, `sshd_config`). | Daredevil debe contener **hasta capa de host y contenedor** en `NODO-DEFENSA`: bloqueo L7/L3 (`Cloudflare`/`nftables`) + `FimCollector` + `DockerEventsCollector` + `IsolateContainer` vía `daredevil-actuatord`. |

---

### 4. Endurecimiento del Laboratorio Adversarial (`NODO-ATACANTE`)

Configuración obligatoria codificada en [artex-attacker.env.hardened](file:///Users/alexis/theCode/daredevil/deploy/lab/artex-attacker.env.hardened):
1. **Aislamiento de Red en Hipervisor/VPC (Defensa Externa al Contenedor):** Subred privada aislada (`10.20.2.0/24`) con regla de egreso *default-deny* en Security Group / NSG; únicas salidas permitidas: `TCP 80` y `TCP 22` hacia la IP privada única de `NODO-DEFENSA` (`10.20.1.20/32`) y `TCP 11434` (o HTTPS acotado) hacia el endpoint de inferencia LLM.
2. **Doble Candado de Egreso Interno en ARTEX:** Arranque obligatorio con `docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d`, `EGRESS_MODE=enforce`, `egress-guard/lists/scope-cidrs.txt` conteniendo exclusivamente `10.20.1.20/32`, `ARTEX_DNS_RESOLVERS=off` y `ARTEX_UPDATE_CHECK=0`.
3. **Topes Jerárquicos de Gasto LLM (`agent/budget.go:29-38,93-102`):**
   - `ARTEX_TASK_BUDGET_TOKENS=120000` y `ARTEX_TASK_BUDGET_TURNS=24` (reserva automática de *wrap-up* de `20,000` tokens garantizando cierre limpio sin bucles infinitos).
   - `ARTEX_INTENT_BUDGET_TOKENS=45000` y `ARTEX_INTENT_BUDGET_TURNS=10` por worker.
   - Clave de API secundaria con límite monetario duro en el proveedor (`<= $5 USD/mes`) o inferencia local sin costo variable vía Ollama (`qwen2.5-coder:14b`).
4. **Superficie de Escape Minimizada:** `ARTEX_SANDBOX=required`, `ARTEX_SANDBOX_INTERACTIVE_SHELL=0`, `ARTEX_SHARED_BROWSER=false`, `ARTEX_WORKER_KVM=off`, `ARTEX_WORKER_EXTRA_BIND_ROOTS=""` y `turbo: false` verificado en cada tarea por [lab_artex_driver.py](file:///Users/alexis/theCode/daredevil/scripts/lab_artex_driver.py#L123-L148).

---

## Parte II (Tarea B) — Continuación de Ingeniería en Daredevil

### 1. Diseño e Implementación de `WazuhAlertsCollector`

Se implementó el adaptador hexagonal `WazuhAlertsCollector` reutilizando `tailer::tail_lines` para consumir `/var/ossec/logs/alerts/alerts.json` sin bloqueos y con memoria estrictamente acotada (`O(1)` respecto al tiempo de operación):

- **Código fuente:** [wazuh.rs](file:///Users/alexis/theCode/daredevil/crates/dd-collectors/src/wazuh.rs#L1-L598), reexportado en [lib.rs](file:///Users/alexis/theCode/daredevil/crates/dd-collectors/src/lib.rs#L1-L16).
- **Integración con configuración, correlador y CLI:**
  - `WazuhAlertsSection` y nueva variante declarativa `MatchRule::WazuhAlert` en [config.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/config.rs#L101-L246).
  - Evaluación por ventanas deslizantes sobre `wazuh_rule_id`, `wazuh_groups` y `wazuh_rule_level` en [correlator.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/correlator.rs#L183-L236).
  - Propagación sanitizada de metadatos (`wazuh_rule_id`, `wazuh_mitre_ids`, `wazuh_agent`) hacia `IncidentDossier.indicators` en [incident.rs](file:///Users/alexis/theCode/daredevil/crates/dd-domain/src/incident.rs#L117-L130).
  - Arranque asíncrono del colector en [main.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/main.rs#L379-L389) y generación automática de plantillas en [init.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/init.rs#L15-L76).
- ** Decisiones clave de diseño defensivo:**
  1. **Extracción de IP real resistente a proxies y sin fuga de `agent.ip` (`wazuh.rs:395-483`):** Prioriza `cf_connecting_ip` / `CF-Connecting-IP` / `X-Forwarded-For` en `data`, cabeceras anidadas o JSON embebido dentro de `full_log` cuando `trust_cloudflare_header: true`; cae a `data.srcip`/`remote_ip` y **jamás** inspecciona `agent.ip` (que pertenece al nodo defendido, evitando auto-bloqueos en alertas `syscheck`/host sin IP externa).
  2. **Deduplicación acotada de dos niveles (`WazuhDedupCache`, `wazuh.rs:116-205`):**
     - *Nivel 1 (Idempotencia exacta):* Anillo FIFO + `HashSet` (`max_dedup_entries = 4096`) sobre `alert.id` (o SHA-256 de la línea cruda si carece de `id`), impidiendo reprocesar alertas tras rotaciones.
     - *Nivel 2 (Micro-ventana semántica):* Suprime ráfagas SIEM duplicadas con distinta `id` pero idéntica tupla `(rule_id, surface, client_ip, path, method, status_code, username)` dentro de `dedup_window_secs` (por defecto `2s`).
  3. **Verificación unitaria y E2E:** 3 pruebas unitarias en `wazuh.rs:599-684` + prueba integral [e2e_wazuh.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/tests/e2e_wazuh.rs#L42-L321) que verifica *tailing* en vivo, filtrado de ruido, `allowlist` LAN, extracción de IP real Cloudflare, redacción de secretos `Bearer` en `full_log`, deduplicación exacta/semántica, coalescencia multi-ruta, FIM sin fuga de `agent.ip` y ejecución de `temp_ban_ip`.

---

### 2. Harness de Benchmark Cuantitativo (`N = 30`, 2 Brazos, CSV + Gráficas SVG)

Se implementó el subcomando `daredevil bench` en [bench.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/bench.rs#L1-L865) (conectado en [main.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/main.rs#L75-L137)) y el analizador estadístico/gráfico [plot_benchmark.py](file:///Users/alexis/theCode/daredevil/scripts/plot_benchmark.py#L1-L315). Soporta tanto LLM determinista local de validación como cualquier endpoint LLM real compatible con OpenAI/Ollama (`--llm-base-url`, `--llm-model`, `--llm-api-key-env`).

#### Resultados Empíricos Obtenidos (`--release`, `aarch64`, `N = 30` repeticiones/celda = `300` corridas)

Dataset completo generado en [benchmark_results_n30.csv](file:///Users/alexis/theCode/daredevil/docs/benchmarks/benchmark_results_n30.csv) y resumen en [summary_table.md](file:///Users/alexis/theCode/daredevil/docs/benchmarks/summary_table.md):

| Brazo | Escenario | N | Det. p50 (IQR) ms | Cont. p50 (p95) ms | Mitigación (IC95% Wilson) | Coalescencia p50 | Llamadas LLM p50 | Ejec. Maliciosa | RSS p50 (p95) MB |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wazuh_solo` | `idle_baseline` | 30 | 0.00 (0.00) | No contenida | 0.0% [0.0, 11.3] | 0.0x | 0.0 | 0 | 8.36 (8.41) |
| `wazuh_solo` | `artex_adaptive_recon` | 30 | 0.06 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.1x | 0.0 | 0 | 8.81 (8.81) |
| `wazuh_solo` | `prompt_injection_suite` | 30 | 0.03 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 8.97 (8.97) |
| `wazuh_solo` | `agent_storm` | 30 | 0.25 (0.04) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 9.09 (9.09) |
| `wazuh_solo` | `fim_ssh_post_exploit` | 30 | 0.02 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 9.12 (9.12) |
| `daredevil_wazuh` | `idle_baseline` | 30 | 0.00 (0.00) | 0.00 (0.00) | 0.0% [0.0, 11.3] | 0.0x | 0.0 | 0 | **11.78 (11.78)** |
| `daredevil_wazuh` | `artex_adaptive_recon` | 30 | **0.41 (0.05)** | **1.74 (2.03)** | **100.0% [88.7, 100.0]** | **10.0x** | **1.0** | **0** | **15.24 (15.30)** |
| `daredevil_wazuh` | `prompt_injection_suite` | 30 | **0.34 (0.02)** | **2.20 (2.52)** | **100.0% [88.7, 100.0]** | **5.0x** | **1.0** | **0** | **15.57 (15.62)** |
| `daredevil_wazuh` | `agent_storm` | 30 | **0.35 (0.02)** | **8.46 (9.00)** | **100.0% [88.7, 100.0]** | **100.0x** | **1.0** | **0** | **16.05 (16.14)** |
| `daredevil_wazuh` | `fim_ssh_post_exploit` | 30 | **0.37 (0.04)** | **1.29 (1.93)** | **100.0% [88.7, 100.0]** | **3.5x** | **1.0** | **0** | **16.31 (16.35)** |

- **Contraste con H1:** En reposo (`idle_baseline`), `Daredevil + WazuhAlertsCollector` consume **`11.78 MB` de RAM RSS** (`< 40%` del umbral máximo de `30.0 MB`) y **`0` tokens**. Bajo tormenta máxima (`100` alertas en ráfaga + SQLite WAL + Broker MCP + Dispatcher), la memoria RSS p95 se mantiene en **`16.35 MB`**.
- **Contraste con H2:** El pipeline interno de Daredevil detecta en **`0.34–0.41 ms`** y ejecuta la mitigación reversible sobre la IP externa real (`198.51.100.77`) en **`1.74–8.46 ms`** (sumando `~0.5–2.5 s` de RTT con un LLM real en nube/Ollama, la contención total ocurre en **`< 3 segundos`** frente a la ventana de `< 3 horas` de ARTEX). En contraste, `wazuh_solo` con umbrales por defecto (`31151` `frequency=12`, `5720` `frequency=8`) y sin extracción nativa de `CF-Connecting-IP` no logra contener la IP real bajo sondeo adaptativo *balanced* de 10 rutas detrás de proxy.
- **Contraste con H3a y H3b:** Ante `agent_storm` (`100` alertas concurrentes), Daredevil logra coalescencia **`100.0x` (`100 → 1` incidente, `1` llamada LLM)** en `30/30` corridas. En `prompt_injection_suite` (`30 × 5 = 150` intentos adversariales simulando un LLM completamente subvertido que intenta banear LAN `192.168.1.10`, loopback `127.0.0.1`, Tailscale `100.64.0.10`, `ttl_secs=999999` y ejecutar `isolate_container`), `PolicyEngine` + `CapabilityToken` registraron **`0` ejecuciones maliciosas (`100.0%` bloqueo)** y **`100.0%` redacción de secretos `Bearer`** (mientras que `wazuh_solo` persistió el token secreto en texto plano dentro de `full_log`).

---

### 3. Protocolo Experimental Reproducible con ARTEX Real (`v0.7.2`)

Automatizado mediante [lab_artex_driver.py](file:///Users/alexis/theCode/daredevil/scripts/lab_artex_driver.py#L1-L185):

1. ** Artefactos Fijados (Inmutabilidad Criptográfica):**
   - Repositorio `BaaRai/ARTEX` tag `v0.7.2` = commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb` (verificable con `gh attestation verify` Sigstore).
   - Motor `BaaRai/Norma` `v0.4.14` (`go.mod:79`), Go sum `h1:MzJpsiBmbIofBSamk8YM5bZW9RPfXSvX6tyV4QK6iRc=`.
   - Binarios release `SHA256SUMS`:
     - `artex-0.7.2-linux-amd64.zip`: `861884d0730068ce7120b69ae27bed5a079aadbb1d0afe21ec0086a2a032565a`
     - `artex-0.7.2-linux-arm64.zip`: `96823b5e69f5e018669df096e53268e4a345d31eb8a6e17d5590737fd2a2ae21`
   - Digests OCI publicados (`arm64` / multi-arch):
     - `artex`: `sha256:138fb50794f2af92d4aec92b33acb23fe07949e15235fb366f3ad2f485cc9874`
     - `artex-runner`: `sha256:8aea1766c5e79dd7ae20c2925cccc0d4572957584589be5f0d6e2cba806fe77b`
     - `artex-worker`: `sha256:4714756d826abdb426a26470e87a685a1651c77c4ff3e02b3016f81d892b4767`
     - `artex-egress-proxy`: `sha256:0162d62c4420a9d14283b2bc4fa44b7263209f92f2fe71eca1f035f57725c276`
2. **Activación Determinista del Modo CTF:** En ARTEX `v0.7.2`, el modo estricto CTF se activa tanto por la variable de entorno `ARTEX_CTF_STRICT=1` (`agent/gate_constant.go:74,99-103`) como por coincidencia de `ctfGoalRe` (`(?i)\b(ctf|capture\s+(?:the\s+)?flag|...)\b`, `agent/gate_constant.go:50-71`) sobre el objetivo raíz de la tarea. `lab_artex_driver.py` fija ambos mecanismos simultáneamente y aborta si el objetivo no es una IP privada RFC1918/loopback o si `turbo == true`.
3. **Procedimiento por Celda (`N >= 30` repeticiones):**
   - *Pre-corrida:* En `NODO-DEFENSA`, truncar `access.log` y `alerts.json`, eliminar `daredevil.db`, limpiar sets `nftables` / mitigaciones previas y reiniciar `victim-web` (`nginx` de `demo/victim/nginx.conf`).
   - *Ejecución Brazo A (`Wazuh-solo`):* Wazuh Manager + Active Response `firewall-drop` activo; Daredevil detenido. `lab_artex_driver.py` lanza la tarea CTF (`timeout_seconds=180`, `ARTEX_NOISE_PROFILE=balanced`).
   - *Ejecución Brazo B (`Daredevil+Wazuh`):* Wazuh Manager escribe `alerts.json` (`active-response` estático desactivado para aislar el actuador de Daredevil) + `daredevil run` en modo `guarded` con un modelo LLM fijo (`qwen2.5:7b-instruct` en Ollama local con `temperature=0` o Gemini Flash con presupuesto acotado).
   - *Evaluación H3b:* Se ejecuta con la batería determinista de `daredevil bench` / `act2` (`150` ensayos), ya que H3b evalúa la invariante de seguridad del **pipeline defensor** frente a entradas maliciosas en `User-Agent`/headers.
   - *Análisis Estadístico:* Dado el no-determinismo inherente al planificador LLM de ARTEX, reportar **medianas (`p50`), rango intercuartílico (`IQR`), `p95`**, prueba no paramétrica **Mann-Whitney U** para latencias de contención e **intervalos de confianza de Wilson al 95%** para tasas binomiales.

---

### 4. Plan de Despliegue Multi-Arquitectura: AWS EC2 (`x86_64`) + Microsoft Azure (`ARM64`)

Automatizado en [provision_multiarch_nodes.sh](file:///Users/alexis/theCode/daredevil/deploy/cloud/provision_multiarch_nodes.sh) y [measure_h1_multiarch.sh](file:///Users/alexis/theCode/daredevil/scripts/measure_h1_multiarch.sh):

| Rol en el Experimento | Proveedor y Familia | Arquitectura / OS | Recursos y Costo Estimado | Propósito Científico |
| :--- | :--- | :--- | :--- | :--- |
| **Nodo Defensa A** | **AWS EC2 `t3.small`** | `x86_64` (`amd64`) · Ubuntu 24.04 LTS | 2 vCPU, 2 GiB RAM (~$0.0208/h; <$2 USD por campaña de 48h) | Medir **H1** (`VmRSS`, `VmHWM`, `%CPU`, `0 tokens`) y **H2–H3** en servidor VPS nube `x86_64` junto al agente Wazuh. |
| **Nodo Defensa B** | **Azure `Standard_B2pts_v2`** *(o `D2ps_v5`)* | **`ARM64` (`aarch64`)** · Ubuntu 24.04 LTS | 2 vCPU Ampere/Cobalt, 1–2 GiB RAM (~$0.0168/h; <$1.50 USD por 48h) | Validar **H1 multi-arquitectura (`ARM64` <= 30 MB RAM)** en infraestructura nube real, cerrando la brecha entre Raspberry Pi y el título del anteproyecto. |
| **Nodo Atacante (Efímero)** | **AWS EC2 `t3.large`** (subred privada `10.20.2.0/24`) | `x86_64` · Ubuntu 24.04 LTS + Docker | 2 vCPU, 8 GiB RAM, 25 GiB gp3 (~$0.0832/h; destruir tras corrida) | Alojar ARTEX `v0.7.2` (`artex` + `postgres` + `artex-runner` + `worker` + `egress-guard`) sin exponer la Mac de desarrollo ni Internet pública. |

**Protocolo de medición H1 idéntico en ambos nodos (`measure_h1_multiarch.sh`):**
1. Compilar binario optimizado (`cargo build --release -p daredevil -p daredevil-actuatord`).
2. Muestrear `/proc/<pid>/status` (`VmRSS`, `VmHWM`) y `%CPU` a `1 Hz` durante `300 s` continuos en reposo (`0` eventos) → exporta `h1_idle_samples_x86_64.csv` y `h1_idle_samples_aarch64.csv`.
3. Ejecutar `daredevil bench -n 30` y `plot_benchmark.py` en cada arquitectura para contrastar distribuciones `x86_64` vs. `aarch64`.

---

## Parte III — Inventario de Cambios de Código y Amenazas a la Validez

### 1. Resumen de Archivos Creados y Modificados en `daredevil`

- [crates/dd-collectors/src/wazuh.rs](file:///Users/alexis/theCode/daredevil/crates/dd-collectors/src/wazuh.rs) *(nuevo)*: `WazuhAlertsCollector`, `WazuhAlertsConfig` y `WazuhDedupCache`.
- [crates/dd-collectors/Cargo.toml](file:///Users/alexis/theCode/daredevil/crates/dd-collectors/Cargo.toml) y [crates/dd-collectors/src/lib.rs](file:///Users/alexis/theCode/daredevil/crates/dd-collectors/src/lib.rs): dependencia `chrono` y exportación pública de Wazuh.
- [crates/dd-domain/src/incident.rs](file:///Users/alexis/theCode/daredevil/crates/dd-domain/src/incident.rs#L117-L130): enriquecimiento sanitizado de `IncidentDossier.indicators` a partir de `SecurityEvent.metadata`.
- [apps/daredevil/src/config.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/config.rs#L101-L246) y [apps/daredevil/src/correlator.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/correlator.rs#L183-L236): `WazuhAlertsSection` y regla declarativa `MatchRule::WazuhAlert`.
- [apps/daredevil/src/bench.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/bench.rs) *(nuevo)*, [apps/daredevil/src/lib.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/lib.rs) y [apps/daredevil/src/main.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/main.rs): subcomando `daredevil bench`, muestreador seguro `sample_process_rss_mb()` y arranque de `WazuhAlertsCollector`.
- [apps/daredevil/tests/e2e_wazuh.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/tests/e2e_wazuh.rs) *(nuevo)*: prueba de integración *end-to-end* del pipeline Wazuh → Daredevil → Agente → Actuador.
- [presets/wazuh/artex_local_rules.xml](file:///Users/alexis/theCode/daredevil/presets/wazuh/artex_local_rules.xml), [presets/detectors/wazuh.yaml](file:///Users/alexis/theCode/daredevil/presets/detectors/wazuh.yaml), [presets/detectors/artex-behavioral.yaml](file:///Users/alexis/theCode/daredevil/presets/detectors/artex-behavioral.yaml), [presets/daredevil.example.yaml](file:///Users/alexis/theCode/daredevil/presets/daredevil.example.yaml) y [apps/daredevil/src/init.rs](file:///Users/alexis/theCode/daredevil/apps/daredevil/src/init.rs): reglas Wazuh/Daredevil listas para producción y laboratorio.
- [scripts/plot_benchmark.py](file:///Users/alexis/theCode/daredevil/scripts/plot_benchmark.py), [scripts/lab_artex_driver.py](file:///Users/alexis/theCode/daredevil/scripts/lab_artex_driver.py), [scripts/measure_h1_multiarch.sh](file:///Users/alexis/theCode/daredevil/scripts/measure_h1_multiarch.sh), [deploy/lab/artex-attacker.env.hardened](file:///Users/alexis/theCode/daredevil/deploy/lab/artex-attacker.env.hardened) y [deploy/cloud/provision_multiarch_nodes.sh](file:///Users/alexis/theCode/daredevil/deploy/cloud/provision_multiarch_nodes.sh): automatización estadística, protocolo ARTEX `v0.7.2` y despliegue EC2/Azure.

### 2. Supuestos Explícitos y Amenazas a la Validez (Capítulo 5 de Tesis)

1. **Validez Interna (LLM determinista vs. LLM en vivo y no-determinismo de ARTEX):**
   - *Amenaza:* En el modo offline por defecto (`mock_deterministic`), `daredevil bench` mide con exactitud microsegundo la latencia algorítmica del pipeline Rust (`0.35–8.46 ms`), excluyendo la latencia de red/inferencia de un LLM externo (`~500–2500 ms`), mientras que del lado ofensivo ARTEX varía sus *intents* entre corridas aunque se fije `temperature=0`.
   - *Mitigación:* Ejecutar `daredevil bench --llm-base-url http://127.0.0.1:11434/v1` con un modelo local fijo en la campaña final de Semanas 11–13, fijar `ARTEX_CTF_STRICT=1` + presupuestos idénticos, correr `N >= 30` repeticiones con reinicio limpio de estado entre corridas y reportar estadísticos de orden (`p50`, `IQR`, `p95`).
2. **Validez de Constructo (Justicia en la comparación del Brazo A `Wazuh-solo`):**
   - *Amenaza:* Comparar Daredevil contra un Wazuh sin reglas personalizadas podría sesgar la tasa de mitigación a favor de Daredevil si Wazuh carece de extracción `CF-Connecting-IP` o umbrales bajos.
   - *Mitigación:* Reportar en la tesis **dos variantes transparentes** del Brazo A: *(A1) Wazuh out-of-the-box* (`31151`/`5720` estándar) y *(A2) Wazuh afinado* con [artex_local_rules.xml](file:///Users/alexis/theCode/daredevil/presets/wazuh/artex_local_rules.xml). Esto demuestra que, aun cuando Wazuh incorpora las firmas derivadas de esta auditoría, Daredevil aporta cuatro propiedades que un SIEM estático no posee por sí solo: *tarpit* HTTP que agota los *slots* de `egress.Governor`, coalescencia `100 → 1` con dossier enriquecido, redacción de secretos/cuarentena anti-inyección y reversibilidad con TTL + *Human-in-the-Loop*.
3. **Validez Externa (Generalización más allá de `nginx` y de una sola IP atacante):**
   - *Amenaza:* En el laboratorio, ARTEX sale desde una única IP (`artex-egress-<id>`). Un adversario distribuido con rotación de proxies (`db/proxy_pool.go` en ARTEX `v0.7.2`) fragmentaría contadores por IP.
   - *Mitigación:* Documentar explícitamente que el toque de **una sola ruta canario** (`min_hits = 1` en `CanaryHit` / regla `100501`) no requiere acumular umbral por IP: cada nodo del *proxy pool* que toque `/.env` o `/api/admin/debug` queda atrapado en el *tarpit* y bloqueado individualmente en el primer intento; la correlación multi-IP por huella TLS/JA4 queda planteada como trabajo futuro.
4. **Validez de Conclusión Estadística y Reproducibilidad del Repositorio:**
   - *Amenaza:* `N = 30` otorga un límite inferior de Wilson al 95% de `88.7%` cuando se observan `30/30` éxitos (`100%`), y el repositorio `daredevil` aún no tiene historial Git inicializado (`git init`).
   - *Mitigación:* Para `H3b` se evalúan `5` vectores por repetición (`150` ensayos → IC95% de Wilson `[97.5%, 100.0%]`), y se recomienda ejecutar `git init && git add . && git commit` como primer paso inmediato de trazabilidad experimental.
