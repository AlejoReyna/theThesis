# Capítulo 2 (segunda parte). Privilegio mínimo, capacidades y separación de privilegios sobre MCP

> Entregable 2. Las referencias `archivo:línea` corresponden al repositorio al 25 de diciembre de 2026. Los resultados marcados **P1…P14** provienen de sondas ejecutadas contra los *crates* reales (véase [evidencia/](evidencia/README.md)).

## 2.8 Del monitor de referencia al *Action Broker*

Un monitor de referencia es el componente que valida todo acceso de un sujeto a un objeto. Debe cumplir tres condiciones: ser invocado siempre, ser inalterable por el sujeto y ser lo bastante pequeño para verificarse [And72]. En Daredevil:

- El **sujeto** es el agente LLM, que se supone completamente falible.
- Los **objetos** son los actuadores: Cloudflare, nftables, Docker y *tarpit*.
- El **monitor** es la composición `TokenStore` + `PolicyEngine`, ejecutada dentro de `BrokerEngine::call_tool` (`crates/dd-broker/src/engine.rs:246`).

Schneider [Sch00] demostró que un mecanismo que observa la ejecución y la detiene solo puede imponer propiedades de *safety* ("nada malo ocurre"). El *broker* puede garantizar que una acción prohibida no se ejecute, pero **no puede garantizar que la contención correcta ocurra**. Esta asimetría reaparece en toda la tesis: H3 trata una propiedad de *safety* y H2 una de *liveness*.

## 2.9 Mapeo de los principios de Saltzer y Schroeder

El artículo original enumera **ocho** principios de diseño, además de dos adicionales (*work factor* y *compromise recording*) que los autores consideran de aplicación imperfecta a los sistemas de cómputo [SS75]. La lista de trabajo de esta tesis omitía *Least Common Mechanism*, que se incorpora aquí.

| Principio | Realización en el código | Cumplimiento y límite |
| :--- | :--- | :--- |
| **Economía de mecanismo** | `PolicyEngine::evaluate` (`policy.rs:141`): función pura, tres reglas, unas 40 líneas. `CapabilityToken::authorize` (`actions.rs:123`): seis comprobaciones. | **Alto** en el núcleo de decisión. **Parcial** en `daredevil-actuatord`, que enlaza `dd-broker` completo y con él `axum` y `reqwest`. |
| **Valores seguros por omisión** | `PolicyConfig::default()` usa `AutonomyMode::Observe` (`policy.rs:33`). Una herramienta ausente de `allowed_tools` se rechaza. Un token desconocido se rechaza. | **Alto** en autorización. **Parcial** en los destinos: la *allowlist* es una lista de exclusión, así que `evaluate` permite lo que no figura en ella. Lo compensa `allowed_targets`. La versión auditada también permitía `::ffff:192.168.1.10`, `fe80::1` y `169.254.169.254`; ahora se rechazan (P2, véase [04, I1](04_cap3_invariantes_prompt_injection.md)). |
| **Mediación completa** | Toda herramienta pasa por `call_tool` → `authorize_and_consume` → `evaluate`. | **Parcial**. Véase 2.11. |
| **Diseño abierto** | La seguridad depende de secretos (`dd_cap_` + 2×UUIDv4, secreto IPC), no de ocultar el algoritmo. | **Alto**. El valor de ejemplo `DAREDEVIL_IPC_SECRET=change-me-32-chars-random` debería rechazarse al arrancar. |
| **Separación de privilegio** | Dos condiciones para actuar: token válido y política favorable. En modo `guarded`, el riesgo alto exige además aprobación humana. | **Parcial**. "Aprobar" en Telegram cierra el incidente, pero **no ejecuta la acción pendiente** (`main.rs:316`). |
| **Privilegio mínimo** | `allowed_tools`, `allowed_targets`, `max_actions`, `max_ttl_secs` y `expires_at` por incidente. | **Alto** para acciones sobre IP: el token fija *qué* herramienta y *contra quién* (P1). **Parcial** en `isolate_container`, cuyo contenedor no está ligado al incidente. |
| **Mínimo mecanismo común** | Un token por ejecución; canal IPC con una conexión por petición. | **Parcial**. Todos los agentes comparten un `BrokerEngine`, un SQLite y un presupuesto. Agotar el presupuesto afecta a todos. |
| **Aceptabilidad psicológica** | Modos `observe`, `guarded` y `autonomous`; configuración YAML; botones en Telegram. | **Parcial**. Un botón "Aprobar" que no aprueba contradice el modelo mental del operador, que es justo lo que el principio busca evitar. |

Sobre los dos principios adicionales: *compromise recording* corresponde a `audit_log`, que hoy es una tabla mutable sin encadenamiento criptográfico, y *work factor* se relaciona con el *tarpit*.

## 2.10 Modelo formal de capacidades

Dennis y Van Horn [DVH66] definieron una capacidad como una referencia que designa un objeto y porta los derechos para operarlo. `CapabilityToken` (`actions.rs:90`) puede formalizarse así:

$$
c = \langle id,\ \iota,\ T,\ O,\ q,\ u,\ \theta,\ e \rangle
$$

donde $\iota$ es `incident_id`, $T$ es `allowed_tools`, $O$ es `allowed_targets`, $q$ es `max_actions`, $u$ es `actions_used`, $\theta$ es `max_ttl_secs` y $e$ es `expires_at`. El almacén es una función parcial $\Sigma : \text{Secreto} \rightharpoonup \text{Capacidad}$.

Para una petición $(s, t, o, \tau)$ con secreto $s$, herramienta $t$, IP de destino opcional $o$ y TTL opcional $\tau$ en el instante $n$:

$$
\text{auth}(s,t,o,\tau,n) \iff s \in \text{dom}(\Sigma)\ \wedge\ n < e\ \wedge\ t \in T\ \wedge\ (o = \bot \vee o \in O)\ \wedge\ u < q\ \wedge\ (\tau = \bot \vee \tau \le \theta)
$$

**Transiciones del almacén**

| Operación | Efecto | Código |
| :--- | :--- | :--- |
| Emitir | $\Sigma' = \Sigma[s \mapsto c]$, con $s$ aleatorio y $u=0$ | `TokenStore::issue`, `engine.rs:25` |
| Consumir | Si $\text{auth}$, entonces $u' = u+1$, bajo el mismo *write lock* | `authorize_and_consume`, `engine.rs:97` |
| Leer | Comprueba sin modificar $u$ | `authorize_read`, `engine.rs:73` |
| Revocar | $\Sigma' = \Sigma \setminus \{s\}$ | `revoke`, `engine.rs:118` |

**Proposición 1 (cuota).** *Una capacidad autoriza a lo sumo $q$ acciones defensivas, aun con peticiones concurrentes.*
La comprobación $u<q$ y el incremento ocurren dentro de la misma sección crítica del `RwLock` en modo escritura. No hay intercalado posible entre ambas. ∎

**Proposición 2 (vida acotada).** *Ninguna capacidad es utilizable después de $\min(\text{fin de la ejecución},\ e)$.*
`invoke_single` revoca tras la ejecución con éxito o error (`dispatcher.rs:284`), y si la tarea se cancelara, la comparación con $e$ = `timeout_secs + 15 s` la invalida. ∎
La entrada caducada permanecería en memoria, porque `prune_expired` no se invoca en ningún punto.

### 2.10.1 Diferencias con una capacidad en sentido estricto

1. **El agente todavía nombra el objeto.** La capacidad clásica une designación y autoridad, y por eso evita el *confused deputy* [Har88]. Aquí el agente aporta la IP como argumento, pero el token solo la acepta si pertenece a $O$. El efecto es equivalente para las IP. No lo es para los contenedores: `isolate_container` acepta cualquier nombre si la herramienta está permitida.
2. **Es un secreto portador.** Quien conoce la cadena posee el derecho. Es adecuado en `127.0.0.1` y con vida de un minuto; no lo sería en red abierta.
3. **La cuota no cubre las lecturas.** Con `max_actions = 3` se aceptaron 50 de 50 llamadas a `submit_verdict` (P3).

**Corrección aplicada.** La versión auditada carecía de $O$. El *broker* invocaba `cap.authorize(cap.incident_id, …)`, que compara el identificador consigo mismo, de modo que nada ligaba la acción al incidente y la sonda P1 logró bloquear a un tercero. Ahora `invoke_single` emite el token con $O = \{\text{client\_ip}\}$, o con $O = \varnothing$ si el incidente no tiene IP, como en integridad de archivos o Docker. La comprobación está en `actions.rs:143` y el rechazo se registra como `capability_denied`.

## 2.11 Separación en dos procesos y mediación completa

Provos, Friedl y Honeyman [PFH03] dividieron OpenSSH en un monitor privilegiado pequeño y un proceso sin privilegios que procesa la entrada hostil. Daredevil adopta la misma estructura: `daredevil` procesa *logs* y dialoga con el LLM; `daredevil-actuatord` ejecuta `nftables` y Docker, y vuelve a evaluar la política al recibir cada orden (`ipc.rs:203`).

La segunda evaluación tiene valor porque **no confía en que el cliente haya comprobado algo**. Si el proceso expuesto omitiera su propio `evaluate`, `actuatord` seguiría rechazando una IP de la *allowlist* o un TTL fuera de rango.

```mermaid
sequenceDiagram
    autonumber
    participant L as Agente LLM (no confiable)
    participant B as BrokerEngine (daredevil)
    participant T as TokenStore
    participant P1 as PolicyEngine 1
    participant S as audit_log
    participant D as actuatord (proceso 2)
    participant P2 as PolicyEngine 2
    participant A as nftables / Docker

    L->>B: tools/call temp_ban_ip {ip, ttl} + Bearer
    B->>B: parse_action_command (tipos cerrados)
    B->>T: authorize_and_consume(token, tool, ip, ttl)
    alt IP distinta de la del incidente
        T-->>B: Err
        B->>S: capability_denied
        B-->>L: rechazo
    else token inválido, vencido, sin cuota o herramienta ajena
        T-->>B: Err
        B-->>L: rechazo (sin fila en audit_log)
    else autorizado
        T-->>B: capacidad, u := u + 1
        B->>P1: evaluate(cmd)
        alt Deny
            P1-->>B: allowlist o TTL fuera de rango
            B->>S: policy_denied
            B-->>L: rechazo
        else ObserveOnly / RequireApproval
            B->>S: action_observed / action_pending_approval
            B-->>L: no ejecutado
        else Allow
            B->>D: Execute {secreto, actuador, cmd} por UDS 0600
            D->>D: constant_time_eq(secreto)
            D->>P2: evaluate(cmd)
            alt Deny
                P2-->>D: allowlist o TTL
                D-->>B: error (sin fila en audit_log)
            else cualquier otra decisión
                D->>A: execute(cmd)
                A-->>D: referencia externa
                D-->>B: ok
                B->>S: action_executed
                B-->>L: mitigation_id, expires_at
            end
        end
    end
```

### 2.11.1 Alcance real de la garantía

| Propiedad | ¿Se cumple? | Fundamento |
| :--- | :--- | :--- |
| Toda llamada por MCP pasa por token y política | **Sí** | Única ruta en `call_tool` |
| El agente solo actúa sobre la IP del incidente | **Sí** | `allowed_targets`, `actions.rs:143` (P1) |
| `actuatord` rechaza *allowlist* y TTL aunque el cliente esté comprometido | **Sí**. Las direcciones de propósito especial se rechazan con cualquier configuración (P2) | `ipc.rs:203` |
| `actuatord` respeta el modo de autonomía | **No** | Solo rechaza `Deny`. En `Observe` y en `Guarded` ejecutó `IsolateContainer` enviado directamente por IPC (P5) |
| La reversión se somete a política | **No** | `Revert` no invoca `evaluate` (`ipc.rs:231`) |
| La segunda barrera cubre Cloudflare | **No** | El actuador corre dentro de `daredevil`, que posee la credencial |
| El proceso expuesto carece de privilegios de red | **No** | Posee llaves de Cloudflare y del proveedor LLM y requiere salida a Internet |
| Un agente de línea de comandos queda confinado | **No** | `CliAgentRunner` hereda el entorno del proceso, incluidos los secretos |

**Formulación defendible.** *La mediación es completa para las acciones que el agente LLM solicita por MCP. La segunda barrera es completa respecto de la* allowlist *y del TTL para los actuadores locales, y no lo es respecto del modo de autonomía, las reversiones ni el actuador de Cloudflare.*

### 2.11.2 Permisos `0600` y separación de UID

Con permisos `0600` solo el propietario del *socket* o `root` pueden conectarse. Si `actuatord` corre como `root` y `daredevil` con otro UID, el segundo **no puede abrir el *socket***; si ambos comparten UID, la separación pierde fuerza. La configuración consistente es `0660` con un grupo dedicado y verificación del UID del par con `SO_PEERCRED`. También hay una ventana breve entre `bind` y `chmod` (`ipc.rs:144-147`), evitable creando el directorio contenedor con `0700`.

## 2.12 MCP como superficie de mediación

El Model Context Protocol estandariza el descubrimiento e invocación de herramientas; **no aporta autorización por sí mismo**. Hou et al. [Hou25] sistematizan 16 escenarios de amenaza en su ciclo de vida. Daredevil toma de MCP el formato de llamada y agrega la mediación. El servidor escucha en `127.0.0.1:8788` y declara la revisión `2024-11-05`; la revisión vigente es `2026-07-28` [MCP26]. Conviene declarar la versión implementada como decisión de alcance.
