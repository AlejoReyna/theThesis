# Capítulo 4. Arquitectura hexagonal y registros de decisión

> Entregable 5. Estructura verificada en los `Cargo.toml` del *workspace*.

## 4.1 Vista de módulos

El *workspace* contiene seis *crates* de biblioteca y dos binarios. Sigue el patrón de puertos y adaptadores de Cockburn [Coc05]: el dominio define interfaces y los adaptadores dependen de él, nunca al revés.

| Unidad | Responsabilidad | Dependencias internas |
| :--- | :--- | :--- |
| `dd-domain` | Entidades, FSM, capacidades, política y puertos | Ninguna |
| `dd-storage` | Adaptador SQLite de `StateStore` | `dd-domain` |
| `dd-collectors` | Wazuh, HTTP, SSH, FIM, Docker y señuelos | `dd-domain` |
| `dd-notifiers` | Consola, Telegram y compuesto | `dd-domain` |
| `dd-broker` | MCP, `TokenStore`, actuadores, IPC y reconciliador | `dd-domain` |
| `dd-dispatcher` | Ejecutores LLM, presupuesto y circuito | `dd-domain`, `dd-broker` |
| `daredevil` (binario) | Composición, correlador y CLI | Los seis |
| `daredevil-actuatord` (binario) | Ejecución privilegiada | `dd-domain`, `dd-broker` |

```mermaid
graph TD
    subgraph Binarios
        DD[daredevil]
        AD[daredevil-actuatord]
    end
    DD --> DISP[dd-dispatcher]
    DD --> BRK[dd-broker]
    DD --> COL[dd-collectors]
    DD --> STO[dd-storage]
    DD --> NOT[dd-notifiers]
    DD --> DOM[dd-domain]
    DISP --> BRK
    DISP --> DOM
    AD --> BRK
    AD --> DOM
    BRK --> DOM
    COL --> DOM
    STO --> DOM
    NOT --> DOM
```

**Aciclicidad.** Existe un orden topológico: `dd-domain` < {`dd-storage`, `dd-collectors`, `dd-notifiers`, `dd-broker`} < `dd-dispatcher` < binarios. Cargo rechaza además los ciclos entre dependencias normales. Las dependencias de desarrollo (`dd-broker` y `dd-dispatcher` usan `dd-storage` en pruebas) no afectan al binario.

## 4.2 Por qué `dd-domain` no realiza E/S

`dd-domain` no abre archivos, *sockets* ni bases de datos. Esto tiene tres consecuencias verificables:

1. **La política es una función pura.** `PolicyEngine::evaluate(&self, &ActionCommand) -> PolicyDecision` no depende del reloj, la red ni el estado global. Puede probarse de forma exhaustiva por clases de equivalencia y, si se quisiera, verificarse formalmente.
2. **La misma política se ejecuta en dos procesos.** `daredevil` y `actuatord` comparten código sin compartir estado. Sin un dominio aislado, la doble barrera exigiría duplicar reglas.
3. **Los adaptadores son sustituibles.** Las pruebas usan `MockActuator` y SQLite en memoria a través de los mismos puertos.

**Matiz necesario.** El dominio **no está libre del *runtime***: el puerto `Collector` recibe un `tokio::sync::mpsc::Sender`, por lo que `dd-domain` depende de tokio. La afirmación correcta es "sin E/S", no "sin dependencias de infraestructura". Podría sustituirse por un `Stream` del *crate* `futures-core`.

| Puerto | Adaptadores |
| :--- | :--- |
| `Collector` | `WazuhAlertsCollector`, HTTP, SSH, FIM, Docker, señuelo |
| `StateStore` | `SqliteStore` |
| `Notifier` | Consola, Telegram, `CompositeNotifier` |
| `Actuator` | Cloudflare, nftables, Docker, *tarpit*, `UnixSocketActuator`, `MockActuator` |
| `AgentRunner` | **Ninguno**: el puerto está declarado pero sin uso |

`AgentRunner` debería implementarse o eliminarse. Un puerto sin adaptadores es una inconsistencia que el sínodo puede señalar.

## 4.3 Registros de decisión arquitectónica

Formato de Nygard [Nyg11]. Las consecuencias negativas se incluyen porque un ADR sin ellas documenta una preferencia y no una decisión.

### ADR-01. Rust sin `unsafe`, canales acotados y semáforo

| Campo | Contenido |
| :--- | :--- |
| **Estado** | Aceptada |
| **Contexto** | El proceso analiza entrada hostil de forma continua en un nodo con poca memoria. Una corrupción de memoria comprometería al defensor, y una cola sin límite trasladaría la tormenta a la RAM. |
| **Decisión** | Rust con `#![forbid(unsafe_code)]`; `mpsc` acotado (1,024 eventos y 128 despachos); `Semaphore` con `max_concurrent_agents = 2`. |
| **Alternativas descartadas** | **Go:** seguro en memoria y productivo, con recolector y mayor base de RSS. **Python:** mejor ecosistema de LLM, con mayor consumo base. **C/C++:** menor huella, sin seguridad de memoria. **Canales no acotados:** simples, sin contrapresión. |
| **Consecuencias positivas** | Se elimina una clase de vulnerabilidades en el código propio. La contrapresión alcanza a los colectores. A lo sumo dos agentes simultáneos. |
| **Consecuencias negativas** | `forbid` cubre los *crates* propios, no las dependencias: SQLite es C. Falta la directiva en `apps/daredevil/src/main.rs`. La cola de despacho usa `try_send`: al llenarse **pierde** el despacho. `run_loop` crea tareas sin límite que esperan el semáforo, de modo que la cola real no está acotada en 128. |

### ADR-02. SQLite en modo WAL

| Campo | Contenido |
| :--- | :--- |
| **Estado** | Aceptada, con ajustes pendientes; **revisada el 25 de diciembre de 2026** para corregir la pérdida de actualizaciones (P8) |
| **Contexto** | Se requiere persistir incidentes, mitigaciones, presupuesto y bitácora en un solo nodo, sin administrar un servidor y con tolerancia a reinicios. |
| **Decisión** | SQLite embebido (`rusqlite` con `bundled`), `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`. Un incidente guardado solo cambia dentro de una transacción `BEGIN IMMEDIATE` que lee, aplica la FSM y escribe (véase [03, 3.1.2](03_cap3_fsm_coalescencia_memoria.md)). |
| **Alternativas descartadas** | **PostgreSQL:** concurrencia superior, con un proceso adicional que compite por la RAM. **Redis:** rápido, con el conjunto de datos en memoria. **Archivos JSONL:** triviales, sin transacciones ni consultas. **sled/RocksDB:** clave-valor, sin SQL para el análisis de la tesis. **Sobrescribir la fila completa:** fue la decisión original y permitía que el estado retrocediera. |
| **Consecuencias positivas** | Un archivo, sin servicio. Los lectores no bloquean al escritor. La bitácora se consulta con SQL. |
| **Consecuencias negativas** | WAL admite **un solo escritor**. Todo pasa por un `Mutex<Connection>` y la E/S síncrona ocupa hilos de tokio. Cada evento coalescido reescribe el expediente completo. No hay retención: la base crece sin límite. WAL no funciona sobre sistemas de archivos de red. |
| **Ajustes pendientes** | Fijar `synchronous` y `cache_size` de forma explícita; mover la escritura a `spawn_blocking`; definir retención; registrar la mitigación y el cambio de estado en una sola transacción. |

### ADR-03. Extracción de IP real y deduplicación en dos niveles

| Campo | Contenido |
| :--- | :--- |
| **Estado** | Aceptada; **revisada el 25 de diciembre de 2026** para corregir la vulnerabilidad P6 |
| **Contexto** | Detrás de Cloudflare o Docker, `srcip` suele ser la IP del proxy. Bloquearla cortaría el servicio. Wazuh puede emitir varias alertas por una misma acción. |
| **Decisión** | `resolve_client_ip` (`client_ip.rs:104`) parte de la IP del par directo. Si no es un proxy de confianza, esa es la IP del cliente y se ignoran sus cabeceras. Si lo es, usa las cabeceras de campos estructurados y recorre `X-Forwarded-For` de derecha a izquierda. Nunca lee cabeceras del texto libre ni usa `agent.ip`. La misma función sirve a Wazuh, al colector HTTP y al señuelo. La deduplicación combina `id` exacto y huella semántica con ventana de 2 s y 4,096 entradas. |
| **Alternativas descartadas** | **Usar solo `srcip`:** bloquearía al proxy. **Confiar en el primer elemento de `X-Forwarded-For`:** lo controla el cliente. **Buscar la cabecera en el texto de `full_log`:** fue la decisión original y permitía suplantar la IP desde el `User-Agent` (P6). **Deduplicar en Wazuh con `ignore`:** acopla la solución a la configuración del SIEM. |
| **Consecuencias positivas** | Identifica al cliente real detrás del proxy. Una tormenta de alertas idénticas no llega al correlador. |
| **Consecuencias negativas** | Los rangos de Cloudflare están fijos en el código y deben actualizarse. Un proxy de confianza que no sobrescriba la cabecera aún permite falsificarla. La huella semántica **retrasa umbrales por conteo**: 10.5 s en lugar de 0.5 s (D1). |
| **Pendiente** | Restringir el origen a Cloudflare Tunnel o Authenticated Origin Pulls y contar los duplicados. |

### ADR-04. Degradación determinista ante presupuesto agotado o proveedor caído

| Campo | Contenido |
| :--- | :--- |
| **Estado** | Aceptada; **completada el 25 de diciembre de 2026** con la contención de respaldo |
| **Contexto** | El LLM es una dependencia externa, de pago y falible. La vigilancia no debe detenerse si falla o si el atacante provoca gasto. |
| **Decisión** | `BudgetGuard` limita a 0.25 USD por hora y 2 USD por día. `CircuitBreaker` abre tras 3 fallos durante 120 s. En ambos casos, y también si el agente falla, `degrade_gracefully` aplica una contención determinista, registra `dispatcher_degraded` y notifica. La contención exige severidad alta e IP de origen, dura 900 s por omisión y pasa por el mismo token y la misma política que un agente. |
| **Alternativas descartadas** | **Reintentos indefinidos:** amplifican el costo. **Detener el sistema:** convierte el fallo del LLM en ceguera. **Degradar sin contener:** fue la decisión original y convertía el gasto en una vía para desactivar la defensa. **Modelo local permanente de respaldo:** excede la memoria objetivo. `fallback_model` existe en el manifiesto, pero **ningún código lo usa**. |
| **Consecuencias positivas** | La detección y la contención de severidad alta continúan. El gasto estimado tiene tope. El operador recibe aviso. |
| **Consecuencias negativas** | Degradado, el sistema **solo notifica** los incidentes de severidad media o sin IP. Una regla de severidad alta con falsos positivos contiene sin que nadie la revise, aunque de forma reversible. El tope se calcula con una tarifa fija (0.5/1.5 USD por millón de tokens) independiente del modelo: con Claude Sonnet 5.6 el gasto real sería unas 4.3 veces el estimado. Las ejecuciones fallidas no registran gasto. |
| **Pendiente** | Tarifas por modelo en el manifiesto y registro del gasto también en fallos. |

## 4.4 Hallazgos de implementación por resolver antes de redactar el capítulo

Todos afectan afirmaciones que el capítulo 4 haría de manera natural.

| Hallazgo | Evidencia | Efecto en la tesis |
| :--- | :--- | :--- |
| **Corregido.** La regla `ssh_brute_force` despachaba a `host-responder`, manifiesto que no existía | P13. Ahora el manifiesto se distribuye y `load_bundle` rechaza toda regla que apunte a un agente inexistente | La fuerza bruta SSH ya puede contenerse; lo comprueba `e2e_fallback`. El bloqueo solo alcanza a SSH si `default_edge` es `nftables` |
| `enable_tarpit` no tiene efecto observable | `TarpitRegistry::is_tarpitted` no se consulta | No puede afirmarse que el agente activa el *tarpit*; el señuelo aplica un retraso fijo de 1,500 ms |
| `nftables` escribe en la tabla `sentinel_defense`, que el código no crea | Lectura de `nftables.rs` | Requiere un paso de instalación documentado |
| Detrás de un túnel, `nftables` no ve la IP del atacante | Diseño | En ese despliegue solo contiene el actuador de Cloudflare |
| **Corregido.** Los manifiestos usaban `gemini-2.5-flash`, obsoleto, y `claude-sonnet-4-5`, retirado el 30 de noviembre de 2026 | Documentación de los proveedores. Ahora usan `gemini-3.5-flash-lite` y `claude-sonnet-5-6`; una prueba rechaza los anteriores | El escalamiento a `deep-investigator` fallaba desde esa fecha. Las solicitudes se probaron contra servidores simulados, no contra los proveedores |
| "Bitácora SHA-256/Ed25519" en el plan de experimentación | Sin código correspondiente | Retirar la afirmación o implementarla |

## 4.5 Atributos de calidad

ISO/IEC/IEEE 42010 ofrece el vocabulario de vistas e interesados, e ISO/IEC 25010 el de atributos de calidad (ambas *por verificar* en su edición vigente antes de citarlas).

| Atributo | Táctica | Evidencia necesaria |
| :--- | :--- | :--- |
| Seguridad | Capacidades, doble barrera, `forbid(unsafe_code)` | Pruebas adversariales y sondas |
| Eficiencia | Canales acotados, proceso único | PSS y RSS en ARM64 |
| Fiabilidad | WAL, reconciliador, circuito | Inyección de fallos: matar el proceso durante una mitigación |
| Mantenibilidad | Puertos y adaptadores | Grafo de dependencias, 68 pruebas automatizadas |
| Portabilidad | Compilación cruzada | Binarios `linux/amd64` y `linux/arm64` |
