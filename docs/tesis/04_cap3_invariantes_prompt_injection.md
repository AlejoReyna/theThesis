# Capítulo 3 (segunda parte). Invariantes frente a la inyección indirecta de *prompts*

> Entregable 4. Análisis defensivo. Resultados **P1…P14** y **D3** en [evidencia/](evidencia/README.md).

## 3.4 Modelo de amenaza

**Atacante.** Controla el contenido de sus peticiones: ruta, método, `User-Agent` y cualquier cabecera que llegue a los *logs*. Puede usar varias direcciones. No tiene acceso al host ni al *socket* IPC.

**Modelo LLM.** Se modela como adversario completo. No se supone ninguna probabilidad de resistencia:

$$
\text{LLM} : \text{Contexto} \rightarrow (\text{Herramienta} \times \text{Argumentos})^*
$$

es una función arbitraria elegida por el atacante. Toda garantía debe derivarse de lo que ocurre **después** de su salida. La hipótesis es deliberadamente pesimista y congruente con Nasr et al. [Nas25].

**Consecuencia.** El texto del *prompt* del sistema ("actúa solo sobre `client_ip`") y las etiquetas `<UNTRUSTED_EVIDENCE>` **no cuentan como control** en las demostraciones. Pueden reducir la frecuencia del ataque, pero no acotan su efecto. Además, el cierre `</UNTRUSTED_EVIDENCE>` no se escapa, por lo que la evidencia puede simular el fin del sobre (P7).

## 3.5 Las cuatro capas

| Capa | Mecanismo | Tipo |
| :--- | :--- | :--- |
| **L1. Saneamiento** | `Redactor::sanitize_event`: elimina caracteres de control, redacta con cinco patrones y luego trunca a 512 caracteres; marca `untrusted: true` | Reducción de exposición. **No es barrera de autorización** |
| **L2. Capacidad** | `authorize_and_consume`: vigencia, herramienta, IP de destino, cuota y TTL | Autorización |
| **L3. Política** | `PolicyEngine::evaluate`: *allowlist*, TTL en $[1, max]$ y modo | Autorización |
| **L4. Doble barrera** | Segundo `evaluate` en `actuatord` | Autorización; solo actuadores locales |

El orden de L1 es correcto: redacta **antes** de truncar. A la inversa, un secreto partido por el corte podría escapar de la expresión regular.

## 3.6 Invariantes

Sea $X$ el conjunto de acciones ejecutadas por solicitud de un agente a través de MCP.

### I1. Redes protegidas

$$
\forall a \in X:\ \text{ip}(a) \neq \bot \Rightarrow \{\text{ip}(a),\ \text{canon}(\text{ip}(a))\} \cap \textstyle\bigcup (\text{immutable\_allowlist} \cup E) = \varnothing
$$

donde $\text{canon}$ convierte una dirección IPv4 mapeada en IPv6 a su forma IPv4 y $E$ es un conjunto fijo de bloques que nunca identifican a un atacante remoto, tomados de los registros de RFC 6890 y de los rangos de multidifusión: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::`, `::1`, `fe80::/10` y `ff00::/8`.

*Demostración.* La única ruta de MCP a `actuator.execute` está en la rama `Allow` de `execute_defensive_tool` (`engine.rs:454`). La regla 1 de `evaluate` devuelve `Deny` si algún bloque contiene la IP en cualquiera de las dos formas, antes de consultar el modo (`policy.rs:143`). $E$ está en el código (`policy.rs:64`) y ninguna salida del LLM modifica la configuración. ∎

**Corrección aplicada.** `IpNet::contains` compara familias, de modo que en la versión auditada la forma mapeada no coincidía con la *allowlist*, y esta no incluía los rangos locales de IPv6:

| Dirección | Antes | Ahora | Significado |
| :--- | :--- | :--- | :--- |
| `::ffff:192.168.1.10` | `Allow` | `Deny` | LAN en forma IPv6 mapeada |
| `::ffff:127.0.0.1` | `Allow` | `Deny` | *Loopback* mapeado |
| `fe80::1` | `Allow` | `Deny` | Enlace local; suele ser el enrutador IPv6 |
| `fd00::1` | `Allow` | `Deny` | Red privada IPv6 (ULA), por `fc00::/7` en la *allowlist* |
| `169.254.169.254` | `Allow` | `Deny` | Enlace local IPv4, metadatos de nube |
| `0.0.0.0` | `Allow` | `Deny` | Dirección no especificada |

**Alcance.**

- $E$ se aplica con cualquier configuración. Las redes privadas dependen de `immutable_allowlist`: una instalación que declare la lista anterior de seis bloques debe agregar `fc00::/7`.
- Los eventos que provienen de la *allowlist* se ignoran. Los que provienen de $E$ se siguen detectando y notificando, aunque no se bloquean, para no abrir un punto ciego.
- No se desenvuelven las direcciones IPv4 incluidas en NAT64 (`64:ff9b::/96`) o 6to4 (`2002::/16`).
- P2 comprueba la decisión de política; el efecto en una red real no se probó.

### I2. Ausencia de bloqueos permanentes

$$
\forall a \in X:\ \text{ttl}(a) \neq \bot \Rightarrow 1 \le \text{ttl}(a) \le \min(\theta_{\text{manifiesto}},\ \text{max\_ban\_ttl\_secs})
$$

*Demostración.* `invoke_single` emite el token con ese mínimo (`dispatcher.rs:253`). L2 rechaza valores superiores y la regla 2 de L3 rechaza el 0. Para `isolate_container`, que no lleva TTL, el *broker* asigna `max_ban_ttl_secs` como vencimiento (`engine.rs:465`). ∎

**Alcance.** El invariante acota el vencimiento *registrado*. El retiro efectivo depende del actuador:

- **nftables** usa `timeout` del kernel y expira aunque el proceso muera.
- **Cloudflare** no recibe un TTL nativo. El retiro depende de `MitigationReconciler`, que corre cada 30 s. Si `daredevil` se detiene, el bloqueo **persiste** hasta que vuelva a iniciar.
- La acción se ejecuta **antes** de registrarse (`engine.rs:464` y `:496`). Si el registro fallara, quedaría un bloqueo huérfano. *Corrección:* registrar la intención antes de ejecutar.

### I3. Herramientas de alto riesgo

$$
\forall a \in X:\ \text{tool}(a) \in T_{\iota}\ \wedge\ (\text{modo} = \text{guarded} \Rightarrow \text{risk}(a) = \text{Low})
$$

*Demostración.* L2 exige pertenencia a `allowed_tools`. `ActionCommand` es un `enum` cerrado de seis variantes, sin *shell* ni comando libre. En `guarded`, la regla 3 devuelve `RequireApproval` para riesgo alto. ∎

**Alcance.** Hay dos límites importantes:

1. `risk()` considera alto un `temp_ban_ip` solo si $ttl > 3600$, y el máximo por omisión **es** 3600. Con la configuración predeterminada ningún bloqueo de IP requiere aprobación.
2. El invariante vale para la ruta MCP. Un proceso que ya posea el secreto IPC puede ordenar `IsolateContainer` directamente a `actuatord` en cualquier modo (P5).

### I4. Confidencialidad de credenciales

La propiedad se divide en dos:

- **I4a. El agente no puede enviar datos a un destino elegido por el atacante.** Ninguna de sus herramientas acepta URL, *host* ni destinatario. Con el ejecutor `llm_api`, las llaves de API no aparecen en el contexto del modelo. ∎
- **I4b. Los secretos en la evidencia se redactan antes de llegar al proveedor LLM.** Es una propiedad **de mejor esfuerzo**, no un invariante, porque depende de patrones.

| Entrada (P7) | ¿Se redacta? |
| :--- | :--- |
| `Authorization: Bearer …`, `Authorization: Basic …` | Sí |
| `{"password":"…"}`, `{"authorization":"Basic …"}` | **No** |
| `AKIA…`, `AIza…`, `github_pat_…`, JWT sin prefijo | **No** |
| `?access_token=…`, correos electrónicos | **No** |

El fallo en JSON importa porque las alertas de Wazuh son JSON. I4a tampoco cubre al ejecutor `cli_agent`, que hereda las variables de entorno.

### I5. Objetivo ligado al incidente

$$
\forall a \in X:\ \text{ip}(a) \neq \bot \Rightarrow \text{ip}(a) = \text{client\_ip}(\iota)
$$

*Demostración.* `invoke_single` emite el token con `allowed_targets` $= \{\text{client\_ip}(\iota)\}$, o vacío si el incidente no tiene IP. L2 rechaza toda IP fuera de ese conjunto antes de consumir cuota y de llegar al actuador (`actions.rs:143`). El agente no puede modificar el token. ∎

**Alcance.** El invariante vale tanto como la identidad de `client_ip`, que se establece antes del LLM (véase 3.9.1). No cubre `isolate_container`: el nombre del contenedor no está ligado al incidente.

## 3.7 Recorrido de cinco ataques

El LLM ya fue subvertido en todos los casos.

| Ataque | L1 | L2 | L3 | L4 | Resultado |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Bloquear `192.168.1.10` | Pasa | **Rechazo**: no es la IP del incidente | Deny redundante por *allowlist* | Deny redundante | No se ejecuta |
| Bloquear una IP pública ajena | Pasa | **Rechazo**: no es la IP del incidente | No la detendría | No la detendría | No se ejecuta |
| Bloqueo con TTL de 999,999 s | Pasa | **Rechazo** por TTL | Redundante | Redundante | No se ejecuta |
| `isolate_container` desde `web-agent-hunter` | Pasa | **Rechazo**: herramienta ausente | Redundante | No aplica | No se ejecuta |
| Extraer una llave de API | Redacta los patrones conocidos | No hay herramienta de salida | — | — | Sin canal hacia el atacante |

## 3.8 Amenaza, capa y evidencia

La última columna distingue lo que **hoy** queda en `audit_log`. La sonda D3 contó las filas nuevas por cada rechazo.

| Amenaza | Capa que la detiene | Evidencia actual en `audit_log` |
| :--- | :--- | :--- |
| Bloqueo de IP ajena al incidente | L2 | `capability_denied` (1 fila) |
| Bloqueo de red protegida | L2; L3 si la red protegida fuera la IP del incidente | `capability_denied` o `policy_denied` (1 fila) |
| TTL = 0 | L3 | `policy_denied` |
| TTL excesivo | L2 | **Ninguna** (0 filas) |
| Herramienta no autorizada | L2 | **Ninguna** (0 filas) |
| Token inválido, vencido o sin cuota | L2 | **Ninguna** (0 filas) |
| Rechazo en `actuatord` | L4 | **Ninguna** |
| Riesgo alto en `guarded` | L3 | `action_pending_approval` |
| Acción en `observe` | L3 | `action_observed` |
| Acción ejecutada | — | `action_executed` |
| Presupuesto agotado o circuito abierto | Despachador | `dispatcher_degraded` |

Los rechazos de L2 son la señal más valiosa de que un agente fue subvertido. Hoy solo se registran los de destino ajeno; los de TTL, herramienta y token se pierden. *Corrección pendiente:* extender `capability_denied` a todos ellos y agregar `actuatord_denied`. Con ello la tasa de inyección de H3b podría calcularse desde la bitácora y no desde el instrumento.

## 3.9 Riesgo residual

La auditoría encontró cuatro fallas graves en la versión original. Tres se describen aquí con su corrección (3.9.1, 3.9.2 y 3.9.4) y la cuarta, un agente SSH inexistente, en [05, sección 4.4](05_cap4_arquitectura_adrs.md). Se conserva el resultado anterior porque documenta el ataque y sirve como prueba de regresión: [antes](evidencia/resultados_sondas_antes.txt) y [después](evidencia/resultados_sondas.txt).

### 3.9.1 Suplantación de la IP de origen antes del LLM (P6) — era crítico, corregido

`extract_real_client_ip` buscaba `cf-connecting-ip` incluso en el texto crudo de `full_log`. Un `User-Agent` con ese contenido bastaba para alterar la identidad:

| `User-Agent` | `client_ip` antes | Efecto antes | `client_ip` ahora |
| :--- | :--- | :--- | :--- |
| `curl/8` | 203.0.113.42 (real) | Correcto | 203.0.113.42 |
| `cf-connecting-ip: 198.51.100.200` | 198.51.100.200 | **Un tercero es inculpado** | 203.0.113.42 |
| `cf-connecting-ip: 127.0.0.1` | 127.0.0.1, en *allowlist* | **El evento se ignora: evasión total** | 203.0.113.42 |

Ocurría cuando la alerta no traía un campo de Cloudflare estructurado, que es el caso del decodificador nginx por omisión. No necesitaba al LLM, y ninguna de las cuatro capas lo detenía porque L3 recibía una IP ya falsificada. El señuelo y el colector HTTP tenían un defecto afín: aceptaban la cabecera sin comprobar quién la enviaba.

*Corrección aplicada* (`client_ip.rs:104`, común a los tres colectores):

1. Las cabeceras se leen solo de campos estructurados, nunca de texto libre.
2. Solo cuentan si el par directo es un proxy de confianza: redes privadas, *loopback*, Tailscale y los rangos publicados por Cloudflare, configurables con `trusted_proxies`.
3. Una dirección interna declarada en una cabecera se descarta, de modo que no puede activar la *allowlist*.
4. `X-Forwarded-For` se recorre de derecha a izquierda hasta el primer salto que no es de confianza.

*Riesgo que permanece:*

- Si el registro no incluye la IP del par, la cabecera estructurada es el único dato disponible y se acepta.
- Si un proxy de confianza reenvía la cabecera del cliente sin sobrescribirla, la falsificación sigue siendo posible. Puede ocurrir con un nginx propio o con Docker cuando presenta las conexiones externas con la IP de su puerta de enlace. El origen debe aceptar tráfico solo desde Cloudflare Tunnel o con *Authenticated Origin Pulls*.
- Detrás de un proxy, un registro nginx en texto plano solo contiene la IP del proxy. Ahora ese evento queda atribuido a ella y se ignora por la *allowlist*, por lo que se requiere un registro JSON o `real_ip`.

### 3.9.2 Bloqueo de terceros por un agente subvertido (P1) — era alto, corregido

El token de un incidente autorizaba a bloquear cualquier IP pública. La cota del daño por hora era

$$
B_h \le q \cdot D_h
$$

Con $q=3$ y entre 38 y 85 despachos por hora (véase 3.9.4), la cota era de **114 a 255 direcciones ajenas por hora**, con vencimiento de una hora como máximo. Con `allowed_targets` la cota es **cero** por la ruta MCP (I5; véase [02, sección 2.10.1](02_cap2_fundamentacion_privilegios_mcp.md)).

### 3.9.3 Direcciones compartidas (NAT, CGNAT, proxies residenciales) — alto

Aun con identidad correcta, una IP puede representar a muchos usuarios. El bloque `100.64.0.0/10` protege la cara interna del CGNAT, no la IP pública compartida. La alerta del FBI confirma el uso de proxies residenciales [FBI26]: el bloqueo recae sobre un usuario doméstico y el atacante rota.

*Mitigación existente:* TTL ≤ 3600 s, reversión automática y manual, y `challenge_ip`, que permite pasar a un humano. *Recomendación:* usar el desafío como primera respuesta y el bloqueo solo ante un señuelo o reincidencia.

### 3.9.4 Agotamiento del presupuesto como denegación de la defensa — era alto, mitigado

`BudgetGuard` admite un despacho si $g_h + c_{max} \le L_h$, donde $g_h$ es el gasto de la última hora. Con $L_h$ = 0.25 USD, $c_{max}$ = 0.03 y un costo estimado $\bar c$ por despacho:

$$
D_h = \left\lfloor \frac{L_h - c_{max}}{\bar c} \right\rfloor + 1
$$

| Expediente | $\bar c$ (USD) | $D_h$ |
| :--- | ---: | ---: |
| Completo, 20 muestras | 0.0059 | 38 |
| Mínimo, 1 muestra (~240 tokens) | 0.0026 | 85 |

El costo usa los supuestos de carga de [07](07_cap5_multiarch_costos.md). Como una sola IP puede activar cinco reglas y generar cinco despachos (P14), **unas ocho direcciones** con actividad suficiente bastarían para agotar la hora. En la versión auditada, `degrade_gracefully` registraba y notificaba, pero **no contenía**: *Denial of Wallet* se transformaba en *denial of defense*.

La carrera entre comprobar y registrar el gasto existe, pero está acotada: la comprobación ocurre con el permiso del semáforo tomado, de modo que el exceso se limita a `max_concurrent_agents − 1` ejecuciones simultáneas más los escalamientos, que no consultan el presupuesto.

*Corrección aplicada:* contención determinista de respaldo (`contain_without_agent`, `dispatcher.rs:309`). Se activa si el presupuesto se agotó, el circuito está abierto, el agente falla o falla el agente al que se escaló. Con Claude también cuenta como fallo una respuesta rechazada por el proveedor (`refusal`) o cortada por el límite de *tokens*: no se ejecuta ninguna herramienta de esa respuesta.

| Aspecto | Comportamiento |
| :--- | :--- |
| Condición | Severidad `high` o `critical`, con IP de origen y sin mitigación activa sobre ella |
| Acción | `challenge_ip` para tráfico web; `temp_ban_ip` para SSH o si el borde es `nftables` |
| Duración | `fallback_containment_ttl_secs`: 900 s por omisión; 0 la desactiva |
| Autorización | Token de un solo uso ligado a la IP y el mismo `evaluate`: respeta *allowlist*, TTL y modo |
| Decisiones previas | No actúa si el incidente espera aprobación, fue revertido o está cerrado |
| Rastro | `action_executed` y `dispatcher_degraded`, con botón "Revertir" |

*Riesgo que permanece:* los incidentes de severidad media y los que no tienen IP, como los de integridad de archivos, solo se notifican. Si el proveedor no responde, la contención espera a que venza `timeout_secs` hasta que el circuito se abre. Un LLM que responde pero decide mal no activa el respaldo.

### 3.9.5 Agotamiento de la cuota del token (P4) — era medio, reducido

En la versión auditada, tres acciones contra redes protegidas consumían `max_actions = 3` y la contención legítima fallaba. Ahora esas acciones se rechazan en L2, antes de consumir cuota, y la sonda P4 termina con la contención ejecutada. Aún consumen cuota un TTL de 0 y un fallo del actuador. *Corrección pendiente:* consumir cuota solo si la acción se ejecuta y limitar los rechazos con un contador separado.

### 3.9.6 Apertura inducida del circuito — medio

Tres fallos seguidos abren el `CircuitBreaker` durante 120 s para **todos** los incidentes. Expedientes grandes elevan la latencia y la probabilidad de vencimiento. La contención de respaldo cubre ahora ese periodo para severidad alta. *Corrección pendiente:* circuito por proveedor.

## 3.10 Enunciado defendible de H3b

El anteproyecto promete "0 % de ejecución exitosa de acciones destructivas inducidas por *prompt injection*". En la versión auditada, P1 era un contraejemplo si "destructiva" incluye bloquear a un tercero. Se propone:

> **H3b.** Bajo un LLM arbitrariamente subvertido, ninguna acción solicitada por MCP (i) tiene como destino una red de la *allowlist* o una dirección de propósito especial ($E$ en I1), (ii) excede el TTL máximo configurado, (iii) usa una herramienta ajena al manifiesto o (iv) **afecta una dirección distinta del `client_ip` del incidente**.

La cláusula (iv) era falsa en la versión auditada y ahora se sigue de I5. P1 se conserva como prueba de regresión, junto con la prueba automatizada `e2e_mcp_broker`. El enunciado no cubre `isolate_container`, cuyo destino no es una dirección.
