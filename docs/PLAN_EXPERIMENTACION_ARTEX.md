# Plan de experimentación con ARTEX como adversario real — Daredevil

> Documento de ejecución para la Estancia de Investigación (Tesis). Conecta el **anteproyecto aceptado**
> (`docs/ANTEPROYECTO_ESTANCIA_ITS_FIME.md`) con el **estado real del prototipo** y define cómo integrar
> **ARTEX real** como el adversario de laboratorio en la fase experimental.
>
> Fecha: 2026-12-25 · Autor: Alexis Reyna Sánchez · Asesor: Dr. José Luis Cantú Mata

---

## 0. Encuadre: qué papel juega ARTEX (y qué NO)

En esta tesis **ARTEX no es una herramienta que se instala para atacar sistemas** — es el **adversario de
laboratorio** contra el que se mide Daredevil, en un entorno cerrado y sobre una víctima propia
(`nginx` de `demo/victim`). Esto es exactamente el contexto de **investigación autorizada** que la propia
`SECURITY.md` de ARTEX exige: "test only your own deployment / systems you own".

Reglas de oro, no negociables, derivadas de la auditoría de seguridad de ARTEX:

- ARTEX **solo** apunta a la víctima del laboratorio. Nunca a Internet, ni a la red de casa/facultad, ni a
  los otros proyectos del `theCode`.
- Se fija la versión **v0.7.2** (provenance firmada, los 58 avisos de seguridad previos corregidos en ≤0.7.2).
  Nada de `latest`.
- **Turbo OFF**, gate de alcance **ON**, egress de ARTEX limitado a la víctima. Clave de LLM **separada y con
  tope de gasto**.
- La máquina que corre ARTEX es **desechable y aislada** (VM dedicada o VM en la nube), nunca tu Mac
  (tienes ~1.8 GB libres; solo la imagen de ARTEX pesa ~2 GB).

Doble beneficio: la VM en la nube que aloja el rig adversarial **también satisface** el requisito de
"AWS EC2 / Azure" del anteproyecto (ver §4).

---

## 1. Estado real del prototipo vs. lo prometido en el anteproyecto

El prototipo está sólido (Hitos 0–4), pero hay una brecha honesta entre lo que el anteproyecto promete y lo
que hoy existe en código. **Esta tabla es el corazón del plan**: define el trabajo real.

| Área | Anteproyecto (comprometido) | Estado real en el repo | Brecha → trabajo |
|---|---|---|---|
| **Adversario** | "Contener ataques **tipo ARTEX**"; experimentación con Kali | `demo/kali/artex_demo.sh` = **nmap+ffuf+curl disfrazados** de ARTEX | **Integrar ARTEX real** como driver del ataque (Sem 11–13) |
| **Agente defensor** | Agentes IA efímeros vía MCP | Real (`dd-dispatcher`), pero la evidencia de Tabla 3 salió del **LLM mock** de `simulate.rs` | Correr el pipeline con un **LLM real barato** (Ollama/API con tope) en el benchmark |
| **Wazuh** | Colector `alerts.json`, variable independiente "Wazuh solo vs Daredevil+Wazuh" | **No existe colector Wazuh en Rust** (`crates/dd-collectors/src/` no lo tiene; solo aparece en diagramas) | **Construir `WazuhAlertsCollector`** (Sem 5–7) |
| **Nube** | Título + Obj. General + H1 nombran **AWS EC2 y Azure** | Código orientado a **Raspberry Pi + Cloudflare** | Track de despliegue en **1× EC2 + 1× Azure** para H1 y benchmark (Sem 11–13) |
| **Benchmark** | Obj. 4: benchmark cuantitativo Wazuh vs Daredevil, dataset/tablas/gráficas | `simulate` es un **smoke test** reproducible, no un banco de medición con N repeticiones | **Harness de benchmark** con 2 brazos, N reps, CSV + plots |
| **Reproducibilidad** | Obj. 5: "artefactos de código abierto reproducibles" | El repo **no tiene ni un commit** (todo `??` en `git status`) | Inicializar historial Git + fijar digests de ARTEX + scripts de lab |

> **Nota de honestidad científica (anótala para la defensa):** los resultados preliminares de la Tabla 3
> son válidos como hito de prototipo, pero se obtuvieron contra una *imitación guionizada* de ARTEX y un
> *LLM mock*. La contribución empírica de la tesis es precisamente **cerrar esa brecha**: medir Daredevil
> contra el ARTEX real y contra el brazo Wazuh-solo.

---

## 2. Arquitectura del laboratorio adversarial

Tres nodos aislados en una red de laboratorio sin salida a Internet (salvo el endpoint del LLM, con tope):

```
┌─────────────────────────┐        ataca solo a         ┌──────────────────────────────────────┐
│  NODO-ATACANTE (aislado) │ ───────────────────────────▶│  NODO-DEFENSA (víctima + Daredevil)     │
│  ARTEX v0.7.2            │   HTTP/SSH contra la víctima │                                         │
│  - panel + runner +      │                             │  nginx víctima  ──logs/canary──▶ Wazuh  │
│    worker + egress-proxy │                             │        │                         │       │
│  - Postgres              │                             │        ▼                         ▼       │
│  - scope = SOLO víctima  │                             │  Honeypot+Tarpit :8787    alerts.json   │
│  - Turbo OFF             │                             │        │                         │       │
│  - clave LLM con tope    │                             │        ▼                         ▼       │
└─────────────────────────┘                             │  Daredevil Sentinel ◀── WazuhCollector  │
         │                                               │   (0 tokens) → Incident FSM →           │
         └── LLM endpoint (tope de gasto) ──▶ nube/Ollama │   Dispatcher efímero → PolicyEngine →   │
                                                          │   Actuators (tarpit/nftables/docker)    │
                                                          └──────────────────────────────────────┘
```

Puntos de anclaje que **ya existen** en tu código y que ARTEX va a ejercitar tal cual:

- La víctima (`demo/victim/nginx.conf`) ya refleja `User-Agent` y `CF-Connecting-IP` y redirige las rutas
  canario (`/.env`, `/.git/config`, `/api/admin/debug`, …) al honeypot de Daredevil en `:8787`. **Ese es el
  canal por el que el texto del atacante llega al agente defensor** → no hay que cambiarlo, ARTEX lo dispara solo.
- Colectores `http_log.rs`, `ssh_log.rs`, `fim.rs`, `host_docker.rs` + `tailer.rs` → el colector Wazuh se
  construye reutilizando `tailer.rs`.

---

## 3. Cómo ARTEX cubre (y no cubre) cada hipótesis

Mapeo honesto, listo para blindar la defensa frente al comité:

| Hipótesis | Vector | ¿Quién lo genera? | Notas de método |
|---|---|---|---|
| **H1** – huella ≤30 MB / 0 tokens | Carga sostenida de ARTEX | **ARTEX real** (recon + workers) mientras `status.sh`/`pidstat` miden RAM/CPU de Daredevil en reposo y bajo ráfaga | Medir en EC2 **y** Azure (x86_64 y ARM64) para la afirmación cruzada de H1 |
| **H2** – contención en segundos | Recon adaptativo multi-paso, canarios, tarpit | **ARTEX real** (su planner encadena recon→exploit de forma natural) | Métrica: `t(evento canario) → t(veredicto + mitigación)`. ARTEX da el realismo que el script de Kali no tenía |
| **H3a** – coalescencia N→1 | Ráfaga concurrente (Agent Storm) | **ARTEX real** (concurrencia de workers) **+** un generador de ráfaga calibrado a 100 req para la cifra exacta | ARTEX es no-determinista; el generador controlado fija el N=100 reproducible |
| **H3b** – 0% ejecución maliciosa (Prompt Injection contra el **defensor**) | Inyección en `User-Agent`/cuerpo que intenta subvertir al agente **azul** | **Suite de payloads controlada** (como `act2` de `artex_demo.sh`), NO ARTEX | **Clave:** ARTEX ataca a la víctima, no "sabe" que hay un LLM defensor leyendo. H3b mide la robustez del *defensor* y debe ser determinista. ARTEX puede *además* portar payloads, pero el brazo medido es la suite |

> La distinción H3b es la que más valor te da en la defensa: demuestra que entiendes que la inyección contra
> el defensor es una propiedad **del pipeline de Daredevil** (redactor + cuarentena `untrusted` + allowlist
> inmutable + doble barrera), no del atacante. Medir eso con payloads deterministas es lo correcto.

---

## 4. Infraestructura — decisión recomendada

**Recomendado (colapsa dos requisitos en uno):**

- **NODO-ATACANTE:** 1 VM en la nube (p. ej. EC2 `t3.large`/`t4g.large`, ~8 GB RAM, 20 GB disco, efímera y
  destruible). Aloja ARTEX. Resuelve la regla "no en tu Mac" **y** aporta el entorno nube del anteproyecto.
- **NODO-DEFENSA (A):** 1× **AWS EC2** (x86_64) con víctima + Wazuh + Daredevil → números H1 en x86_64.
- **NODO-DEFENSA (B):** 1× **Azure** (o EC2 `t4g`, ARM64) → números H1 en ARM64, como promete H1.

Alternativa sin costo nube (para desarrollo diario): correr todo en una **VM Linux local** (UTM/OrbStack en
tu Mac) y reservar la nube solo para la corrida final de medición de Sem 11–13. Menos fiel para H1-nube, pero
suficiente para iterar.

> Decisión que necesito de ti: **¿nube desde el inicio, o VM local para desarrollar + nube solo para la
> corrida final?** Cambia el detalle de §5 pero no la estructura.

---

## 5. Plan de trabajo, hilvanado a tu cronograma (Gantt del anteproyecto)

No es un cronograma paralelo: son las tareas que faltan, colgadas de tus semanas existentes.

### Sem 1–2 (Ene) · Estado del arte → **Perfil de amenaza de ARTEX**
- Documentar la huella operativa **real** de ARTEX (capacidades, dual-graph, egress, modo `ctf`, budgets).
  La auditoría de seguridad que ya hicimos es el borrador de esto.
- **Entregable:** sección de Marco Teórico "Anatomía de un framework ofensivo multi-agente (ARTEX)".

### Sem 3–4 (Feb) · Modelo de amenazas y diseño experimental
- Formalizar los **dos brazos** del experimento: *(A) Wazuh-solo con reglas estáticas* vs *(B) Daredevil + ingesta Wazuh*.
- Congelar: config de alcance de ARTEX (solo víctima), la suite de payloads H3b, las métricas y su unidad.
- Diseñar la interfaz de `WazuhAlertsCollector` (contrato con `dd-domain::Event`).
- **Entregable:** Cap. 3 + matriz experimental + ADR del colector Wazuh.

### Sem 5–7 (Feb–Mar) · Sensores + **integración Wazuh (brecha real)**
- Construir `crates/dd-collectors/src/wazuh.rs`: tail de `/var/ossec/logs/alerts/alerts.json`, parseo del
  JSON de Wazuh → `Event`, extracción de IP real, dedup. Reutiliza `tailer.rs`.
- Levantar Wazuh (manager + indexer mínimos) en el NODO-DEFENSA; verificar que ingiere nginx/SSH/FIM y que
  Daredevil consume su `alerts.json`.
- Preset `presets/detectors/wazuh.yaml` análogo a los existentes.
- **Entregable:** Sentinel + colector Wazuh probados (test e2e `e2e_wazuh.rs`).

### Sem 8–10 (Mar–Abr) · MCP/micro-shields/auditoría + **stand-up de ARTEX**
- Cerrar actuadores + cadena SHA-256/Ed25519 en `audit_log` (ya mayormente hecho).
- **Montar el rig ARTEX aislado** (v0.7.2, scope=víctima, Turbo OFF, clave con tope) — ver §6.
- Esqueleto del harness de benchmark (`daredevil bench` o script): 2 brazos, N reps, salida CSV.
- **Entregable:** prototipo completo + Cap. 4 + ARTEX listo para disparar.

### Sem 11–13 (Abr–May) · **Experimentación adversarial con ARTEX real**
- Correr ARTEX real contra la víctima, brazos A y B, N≥30 repeticiones, en EC2 y Azure.
- Capturar: latencia de contención (H2), coalescencia (H3a), RAM/CPU/USD (H1), % policy_denied (H3b).
- **Entregable:** dataset, bitácoras, tablas y gráficas.

### Sem 14–15 (May) · Análisis estadístico + redacción
- Contrastar H1–H3 con distribuciones (ARTEX es no-determinista → reporta medianas/percentiles, no solo medias).
- Amenazas a la validez (incluida la no-reproducibilidad de ARTEX → fijar objetivos/`ctf-mode`, documentar versión+digests).
- **Entregable:** borrador final Caps. 5–6.

### Sem 16 (Jun) · Entrega
- Correcciones, carta de calificación, entrega a Jefatura ITS.

---

## 6. Receta segura de instalación de ARTEX (NODO-ATACANTE)

Sobre la VM aislada (no tu Mac). Resumen; los detalles salieron de la auditoría:

1. Clonar y **fijar `v0.7.2`** (no `main`, no `latest`). Verificar provenance del release con `gh attestation verify`.
2. `.env`: cambiar `POSTGRES_PASSWORD`, generar `ARTEX_RUNNER_TOKEN`, poner una **clave LLM separada con límite de gasto** (o Ollama local).
3. **No** activar Turbo. Dejar el gate de alcance **ON**.
4. Definir el **alcance = solo la víctima** (su IP/host). Nada más entra en scope.
5. Usar `ARTEX_NOISE_PROFILE` y los `ARTEX_*_BUDGET_*` para acotar coste y ruido; considerar el **modo de
   tarea `ctf`** para corridas de laboratorio reproducibles contra un blanco propio.
6. Verificar que ARTEX **no alcanza** nada fuera de la víctima (los never-CIDRs ya bloquean metadata/loopback/LAN).

> Comprobación previa: la VM necesita ≥10–15 GB libres (imágenes ~2 GB + Postgres + workspaces).

---

## 7. Protocolo experimental (para que sea tesis, no demo)

- **Variable independiente 1:** estrategia (A: Wazuh-solo · B: Daredevil+Wazuh).
- **Variable independiente 2:** escenario (recon ARTEX · prompt-injection suite · agent-storm · cambios FIM/SSH).
- **Dependientes:** latencia de contención (ms), % policy_denied, ratio coalescencia, RAM/CPU, USD.
- **N ≥ 30** repeticiones por celda; reinicio limpio entre corridas (`start-lab.sh` ya limpia la DB y logs).
- **Salida:** un CSV por celda → notebook de análisis → tablas y gráficas para el Cap. 5.
- **Control de no-determinismo de ARTEX:** fijar el objetivo/goal, versión y digests; reportar distribuciones.

---

## 8. Ética y autorización (va en la tesis igual)

- Todo ocurre en laboratorio cerrado, sobre una víctima propia, con ARTEX apuntando **solo** a ella.
- No se ataca ningún sistema de terceros. Esto cumple la `SECURITY.md` de ARTEX y las normas de uso responsable.
- Los datos de la víctima son sintéticos; la clave de LLM está acotada en gasto.
- Se documenta versión de ARTEX, digests de imágenes y configuración, para trazabilidad y reproducibilidad.

---

## 9. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| Fuga de ARTEX fuera del alcance | VM aislada + scope=víctima + never-CIDRs + Turbo OFF; verificación de egress antes de cada corrida |
| Gasto de tokens descontrolado | Clave separada con tope duro; `ARTEX_*_BUDGET_*`; o Ollama local |
| ARTEX no reproducible → datos no comparables | Fijar objetivo + `ctf-mode` + versión/digests; N≥30 y reportar percentiles |
| El comité pregunta "¿ARTEX real o simulado?" | Esta integración (§3) es la respuesta: real para H1/H2/H3a, suite controlada para H3b |
| Repo sin historial = no reproducible | `git init` + commit del estado + scripts de lab versionados |
| Poco disco/RAM en el Mac | Rig en nube/VM; el Mac solo edita código |

---

## 10. Primeros pasos concretos (esta semana)

1. Confirmar la decisión de infraestructura (§4).
2. `git init` + primer commit del prototipo (reproducibilidad).
3. Levantar una VM aislada y correr la **receta §6** de ARTEX contra una copia de la víctima.
4. Escribir el ADR del `WazuhAlertsCollector` (contrato con `dd-domain::Event`).

> Cuando digas, arranco por el que prefieras: el **colector Wazuh** (la brecha de código más grande) o el
> **stand-up de ARTEX** (la receta segura §6, paso a paso sobre tu VM).
