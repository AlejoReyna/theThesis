# Capítulo 3 (primera parte). Máquina de estados, coalescencia y cotas de memoria

> Entregable 3. Constantes tomadas del código; mediciones **P8…P14** en [evidencia/](evidencia/README.md).

## 3.1 Ciclo de vida del incidente como autómata

Un autómata finito requiere un alfabeto, por lo que la tupla se completa a cinco elementos:

$$
M = (S, \Sigma, \delta, s_0, F)
$$

- $S$ = {Detected, Coalescing, AgentRunning, AwaitingApproval, Mitigated, Expired, RolledBack, Closed}, $|S| = 8$
- $\Sigma = S$: el símbolo de entrada es el estado solicitado en `transition(next)`
- $s_0$ = Detected (`Incident::from_event`, `incident.rs:165`)
- $F$ = {Expired, RolledBack, Closed} (`is_terminal`, `incident.rs:45`)
- $\delta : S \times \Sigma \rightharpoonup S$, con $\delta(s, s') = s'$ si $(s,s') \in R$ o $s = s'$; en otro caso está indefinida y `transition` devuelve `DomainError::InvalidTransition` sin modificar el estado

$R$ contiene 15 pares no reflexivos (`incident.rs:49-70`):

| Desde | Hacia | Quién la dispara hoy |
| :--- | :--- | :--- |
| Detected | Coalescing, AgentRunning, Mitigated, Closed | Correlador; despachador; *broker*; Telegram |
| Coalescing | AgentRunning, Mitigated, Closed | Despachador; *broker*; Telegram |
| AgentRunning | AwaitingApproval, Mitigated, Closed | *Broker*; *broker*; Telegram |
| AwaitingApproval | Mitigated, Closed | *Broker*; Telegram |
| Mitigated | Expired, RolledBack, Closed | Reconciliador; `revert_mitigation`; Telegram |

```mermaid
stateDiagram-v2
    [*] --> Detected
    Detected --> Coalescing: evento con la misma clave
    Detected --> AgentRunning: despacho
    Detected --> Mitigated
    Detected --> Closed
    Coalescing --> Coalescing: evento adicional
    Coalescing --> AgentRunning: despacho
    Coalescing --> Mitigated
    Coalescing --> Closed
    AgentRunning --> AwaitingApproval: RequireApproval
    AgentRunning --> Mitigated: acción ejecutada
    AgentRunning --> Closed
    AwaitingApproval --> Mitigated
    AwaitingApproval --> Closed
    Mitigated --> Expired: vence el TTL
    Mitigated --> RolledBack: reversión del operador
    Mitigated --> Closed
    Expired --> [*]
    RolledBack --> [*]
    Closed --> [*]
```

### 3.1.1 Invariantes

**Teorema 1 (terminación).** *Todo incidente realiza a lo sumo cinco cambios efectivos de estado.*

*Demostración.* Sea $\rho$ el rango Detected = 0, Coalescing = 1, AgentRunning = 2, AwaitingApproval = 3, Mitigated = 4 y 5 para los tres estados de $F$. Cada uno de los 15 pares de $R$ cumple $\rho(s') > \rho(s)$, como se comprueba en la tabla. Las transiciones reflexivas no cambian el estado. Como $\rho$ es entera, estrictamente creciente y está acotada por 5, hay a lo sumo cinco cambios. ∎

**Corolario 1 (terminales absorbentes).** Si $s \in F$, el único $s'$ admitido es $s$.

**Corolario 2 (sin reapertura).** Un incidente mitigado no vuelve a AgentRunning. Actividad posterior de la misma clave debe producir otro incidente.

### 3.1.2 Extensión al estado persistido

El teorema se refiere a llamadas a `transition` sobre **un mismo objeto**. En la versión auditada no valía en la base de datos, por dos vías:

1. `upsert_incident` sobrescribía la fila completa sin validar la transición.
2. El correlador, el despachador y el *broker* leían, modificaban y escribían por separado. La sonda P8 intercaló dos de ellos y el estado persistido **retrocedió de `mitigated` a `coalescing`** (actualización perdida). Un incidente ya mitigado podía figurar como activo.

**Corrección aplicada.** `upsert_incident` ya no existe. El puerto `StateStore` solo ofrece tres escrituras de incidentes:

| Operación | Efecto sobre la fila |
| :--- | :--- |
| `insert_incident` | La crea; falla si ya existe |
| `transition_incident` | Lee el estado guardado y aplica `transition`; si $\delta$ no está definida, no escribe |
| `coalesce_event` | Lee el incidente guardado y aplica `coalesce`; no actúa si su estado es terminal |

Las dos últimas comparten `modify_incident` (`crates/dd-storage/src/lib.rs:116`), que abre la transacción con `BEGIN IMMEDIATE`: toma el bloqueo de escritura **antes** de leer. Como SQLite admite un solo escritor, las modificaciones quedan en serie, incluso entre procesos distintos.

**Corolario 3 (persistencia).** *Un incidente creado por el correlador y modificado solo por estas operaciones cumple el Teorema 1 en la base.*

*Demostración.* `from_event` crea el incidente en $s_0$. Por la serialización, cada escritura parte del último estado confirmado. `transition_incident` aplica $\delta$, y `coalesce_event` solo puede cambiar Detected por Coalescing, que es un par de $R$. La secuencia de estados confirmados es entonces una ejecución de $M$. ∎

**Comprobación.** Cuatro conexiones al mismo archivo agregan 50 eventos cada una mientras el incidente pasa a `mitigated`. Se conservan los 201 eventos y el estado final. Al retirar la transacción en una copia del código, la misma prueba conservó 51 de 201 en la corrida realizada.

**Alternativa descartada.** Una columna de versión con escritura condicional y reintento da la misma garantía, pero exige migrar las bases existentes y repetir el trabajo en cada conflicto.

**Límites.** La garantía no cubre cambios hechos con SQL fuera del puerto. Registrar la mitigación y cambiar el estado siguen siendo dos operaciones: si el proceso cae entre ambas, el incidente queda en `agent_running` con una mitigación activa, que el reconciliador revierte a su vencimiento.

## 3.2 Coalescencia de tormentas (H3a)

### 3.2.1 Modelo

- Clave $\kappa = (ip, r)$: **dirección y regla**.
- $c_r$ = `cooldown_secs` de la regla $r$.
- Eventos $e_1, \dots, e_N$ de clave $\kappa$ con marcas de tiempo $\tau_i$, procesados en serie por el único `CorrelatorActor`.
- $e_m$ es el primer evento que satisface el predicado de $r$ (`min_hits`, `min_failures`, etc.) y $t_0 = \tau_m$.

**Teorema 2 (un incidente, un despacho).** *Supóngase que:*

- **(A1)** *existe un solo actor correlador y no se reinicia durante la tormenta;*
- **(A2)** *$\tau_i < t_0 + c_r$ para todo $i > m$;*
- **(A3)** *no había un* cooldown *vigente ni un incidente activo para $\kappa$ antes de $e_m$;*
- **(A4)** *el almacén y el notificador no devuelven error al procesar $e_m$;*
- **(A5)** *la cola de despacho tiene lugar libre al procesar $e_m$;*
- **(A6)** *el incidente no pasa a un estado de $F$ antes de $e_N$.*

*Entonces, al terminar, existe exactamente un incidente activo con clave $\kappa$ y se encoló exactamente un despacho.*

*Demostración.* Por A1 los eventos se procesan en serie. Los eventos $e_1,\dots,e_{m-1}$ no satisfacen el predicado y no invocan `handle_match`. Con $e_m$, por A3 no se encuentra incidente ni *cooldown*: se crea un incidente, se fija `cooldowns[κ] = t0 + c_r` (`correlator.rs:320`) y, por A4 y A5, `try_send` encola un despacho.
Inducción sobre $i > m$. Hipótesis: hay un incidente activo y un despacho. Si $e_i$ no satisface el predicado, nada cambia. Si lo satisface, por A6 `find_active_incident_by_key` devuelve el incidente; por A2 `within_cooldown` es verdadero; se incrementa `event_count` y la función retorna en `correlator.rs:266`, antes de crear incidente o despacho. ∎

**Observación.** Sin A6 el resultado se debilita: el *cooldown* sigue impidiendo un segundo despacho, pero puede haber cero incidentes activos.

**Teorema 3 (tormentas largas).** *Con eventos equiespaciados cada $g > 0$ segundos que satisfacen siempre el predicado, y A1, A4 y A5 en cada renovación, el número de despachos es*

$$
D(N) = 1 + \left\lfloor \frac{N-1}{\lceil c_r / g \rceil} \right\rfloor
$$

*Demostración.* Tras un despacho en $\tau$, el siguiente ocurre con el primer evento cuya marca es $\ge \tau + c_r$, es decir, $\lceil c_r/g \rceil$ eventos después. ∎

*Comprobación.* Con $N=100$, $g=10$ y $c_r=300$: $1+\lfloor 99/30 \rfloor = 4$. La sonda P9 observó 4 incidentes y 4 despachos.

### 3.2.2 Qué ocurre cuando falla cada hipótesis

| Hipótesis violada | Resultado observado o leído en el código |
| :--- | :--- |
| A1. Reinicio del proceso | 2 incidentes y 2 despachos (P9). Los *cooldowns* viven solo en memoria. |
| A2. Tormenta más larga que $c_r$ | $D(N) > 1$ y **los incidentes anteriores quedan activos**: 4 simultáneos (P9). |
| A4. Error del notificador | 1 incidente, **0 despachos** (D2). El *cooldown* ya está puesto y nadie reintenta. En producción `CompositeNotifier` absorbe los errores, así que el riesgo real es bajo. |
| A5. Cola llena (128) | 10 incidentes, 4 despachos con capacidad 4 (P9). El incidente queda sin agente hasta que expire $c_r$. |

Mientras el proceso no se reinicie, la garantía es *a lo sumo un despacho por clave y periodo de* cooldown, no *exactamente uno*. Persistir los *cooldowns* en SQLite la extendería a los reinicios.

### 3.2.3 La clave incluye la regla, no solo la IP

H3 se enuncia como "$N$ eventos → 1 incidente, 1 invocación". Eso vale **por regla**. Con las reglas de `presets/detectors`, una sola IP que hizo 40 peticiones en 12 s generó **5 incidentes y 5 despachos**, uno por cada regla activada (P14). El banco de pruebas no lo muestra porque usa un conjunto propio de cuatro reglas (`bench.rs:742`) y no las distribuidas.

Con $K$ direcciones y $|R_a|$ reglas activables, la cota por periodo es $K \cdot |R_a|$. Contra un atacante distribuido, el límite efectivo es el presupuesto, no la coalescencia.

**Corrección propuesta.** Un segundo nivel de coalescencia por `client_ip` antes del despacho, que adjunte las reglas activadas al mismo expediente. Julisch [Jul03] y Valdes y Skinner [VS01] ofrecen el sustento teórico para agrupar alertas por causa común.

### 3.2.4 Efecto de la deduplicación sobre la detección

La huella semántica de `WazuhDedupCache` descarta eventos equivalentes durante 2 s. Protege contra tormentas, pero también **retrasa los umbrales por conteo**. Con 10 intentos SSH por segundo contra `root`, el sexto evento que cuenta para el umbral llegó a los **10.5 s**; sin deduplicación llegaría a los 0.5 s (D1). Conviene que el evento descartado incremente un contador en el evento representante.

## 3.3 Cotas de memoria (H1)

### 3.3.1 Qué está acotado por constantes

| Estructura | Constante | ¿Cota dura en bytes? |
| :--- | :--- | :--- |
| Canal de eventos | 1,024 elementos | En número, sí: 1,024 × 248 B = 248 KiB, más cadenas |
| Canal de despacho | 128 | Sí |
| Muestras por ventana | `MAX_WINDOW_EVENTS_PER_KEY` = 256 | En número, sí. En bytes, **no**: la ruta no se trunca |
| Claves de ventana | `MAX_TRACKED_KEYS` = 4,096 | **No**: es un umbral de limpieza, no un tope |
| Caché de deduplicación | `max_dedup_entries` = 4,096 | En número, sí. En bytes, no |
| Muestras del expediente | `MAX_EVIDENCE_SAMPLES` = 20, con 512 caracteres por campo | Sí. Vive en SQLite, no en RAM permanente |
| *Cooldowns* | Ninguna | **No** |
| Veredictos en `BrokerEngine` | Ninguna | **No** |
| Caché de páginas SQLite | `cache_size` por omisión = −2000 | Sí: 2,048,000 B |

`prune_windows` se ejecuta solo si hay más de 4,096 claves y elimina únicamente las inactivas por más de 30 minutos (`correlator.rs:74`).

**Proposición 3.** *Si en cada segundo muestran actividad a lo sumo $\lambda_K$ claves distintas, el número de claves de ventana cumple $|W| \le \max(4096,\ 1800\,\lambda_K) + 1$.*

*Demostración.* Con $|W| > 4096$ cada evento dispara la limpieza, que conserva solo claves con actividad en los últimos 1,800 s; de ellas hay a lo sumo $1800\,\lambda_K$. El propio evento puede agregar una clave más. ∎

La cota depende de $\lambda_K$, que el atacante controla. Por tanto el consumo es $O(\lambda_K)$ y **no $O(1)$**. P10 lo confirma: 50,000 direcciones con un evento cada una ocuparon 13.55 MiB.

### 3.3.2 Peor caso con 4,096 claves

Cada muestra ocupa 40 B más la longitud de la ruta $\ell$:

$$
M_W(\ell) = 4096 \cdot 256 \cdot (40 + \ell)\ \text{bytes}
$$

| Ruta $\ell$ | Modelo | Medido (P10, extrapolado por clave) |
| :--- | ---: | ---: |
| 0 B (SSH) | 40.0 MiB | — |
| 32 B | 72.0 MiB | 73 MiB |
| 2,048 B | 2,088 MiB | 2,089 MiB |
| 8,000 B | 8,040 MiB | 8,043 MiB |

**Resultado negativo.** Aun con rutas vacías, el peor caso es de 40 MiB y supera el presupuesto de 30 MB de H1. *La cota de 30 MB no se deriva de las constantes actuales.*

La caché de deduplicación saturada agrega 2.34 MiB con URI de 32 B y 64.59 MiB con URI de 8,000 B (P12).

### 3.3.3 Alcance correcto de H1

H1 se refiere al **reposo**, sin anomalías. En ese régimen las estructuras están casi vacías y el consumo lo dominan el binario, las pilas de tokio y SQLite. El peor caso adversarial no refuta H1, pero obliga a separar dos afirmaciones:

- **H1 (reposo):** RSS ≤ 30 MB sin anomalías. Es una hipótesis empírica.
- **Cota adversarial:** hoy no se cumple. Es una propiedad de diseño por corregir.

Para dimensionar el riesgo: con 11.78 MB en reposo quedan unos 18 MB, que equivalen a unas 1,000 claves con ventana llena y rutas de 32 B. Alcanzarlas exige cerca de 260,000 peticiones desde 1,000 direcciones en menos de 30 minutos. Es viable para una *botnet* y poco probable para una sola instancia de ARTEX.

### 3.3.4 Rediseño con cota demostrable

1. Tope duro de $K = 1024$ claves con expulsión LRU.
2. Sustituir la ruta por un *hash* de 64 bits, suficiente para contar rutas distintas. La muestra queda en 24 B.
3. Podar *cooldowns* vencidos y veredictos entregados.
4. Truncar la ruta de la huella de deduplicación.

$$
M_W' = 1024 \cdot 256 \cdot 24\ \text{B} = 6{,}291{,}456\ \text{B} = 6.0\ \text{MiB}
$$

| Componente | Peor caso tras el rediseño |
| :--- | ---: |
| Ventanas | 6.0 MiB |
| Deduplicación con URI de 32 B | 2.3 MiB |
| SQLite, caché de páginas | 2.0 MiB |
| Canales, sin cadenas | 0.3 MiB |
| **Subtotal de estado** | **10.6 MiB** |

Sumado a la base medida en macOS (11.78 MB ≈ 11.2 MiB) da cerca de 22 MiB, dentro del presupuesto. La suma es conservadora porque la base ya contiene parte de SQLite; falta confirmarla en Linux ARM64.

La expulsión LRU introduce su propio riesgo: un atacante con muchas direcciones puede desalojar claves legítimas. Es un intercambio explícito entre disponibilidad de memoria y sensibilidad, y debe declararse.
