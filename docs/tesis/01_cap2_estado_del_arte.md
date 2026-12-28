# Capítulo 2 (primera parte). Estado del arte y brecha de investigación

> Entregable 1. Las claves entre corchetes remiten a [referencias.md](referencias.md). Las afirmaciones sobre Daredevil se verificaron contra el código del repositorio al 25 de diciembre de 2026.

## 2.1 Contexto de la amenaza

El 13 de noviembre de 2026 el FBI publicó la alerta FLASH-20261113-001 sobre ARTEX, un *framework* autónomo de pruebas de penetración que fue liberado como código abierto en julio de 2026 y retirado de su repositorio el 8 de octubre [FBI26]. La alerta aporta tres datos relevantes para esta tesis:

1. **Velocidad.** Algunas intrusiones alcanzaron acceso privilegiado en menos de tres horas.
2. **Persistencia del ecosistema.** Se identificaron más de 1,600 consolas expuestas y una variante comercial (ARTEX PRO), aun después del retiro del repositorio.
3. **Rotación de origen.** Los operadores emplean proxies residenciales, Tor y SOCKS. Esto limita de raíz cualquier defensa cuya unidad de contención sea la dirección IP, incluida la que aquí se propone.

La literatura académica había anticipado esta capacidad. Fang et al. [Fan24] mostraron que agentes basados en LLM pueden explotar sitios web de forma autónoma, y PentestGPT [Den23] formalizó la descomposición del *pentesting* en subtareas coordinadas. Bellekens [Bel26] reconstruye la transición de prototipo a herramienta criminal con 51 eventos reportados entre 2024 y 2026.

## 2.2 Paradigmas comparados

| Paradigma | Definición operativa | Representantes |
| :--- | :--- | :--- |
| **P1. Determinista estático** | La decisión y la acción son funciones fijas de firmas y umbrales. | Fail2ban, reglas WAF fijas, Wazuh con *active response* |
| **P2. Agente LLM persistente** | Un LLM lee telemetría de forma continua e invoca herramientas directamente. | Agentes SOC 24/7 con *shell* o API privilegiada |
| **P3. Híbrido dirigido por eventos con mediación determinista** | Un monitor determinista detecta; el LLM se invoca por incidente y solo *propone* acciones que un componente determinista autoriza. | Daredevil; en el plano general, Progent [Shi25], AgentSpec [Wan25] y CaMeL [Deb25] |

P1 y P2 son tipos ideales. Un Wazuh con reglas de correlación propias no es "rígido" en sentido estricto, y un agente persistente puede llevar filtros previos. La comparación debe hacerse contra la mejor versión razonable de cada uno (véase [06, sección 5.6](06_cap5_diseno_experimental.md)).

## 2.3 Matriz comparativa crítica

| Criterio | P1. Determinista estático | P2. Agente LLM persistente | P3. Daredevil |
| :--- | :--- | :--- | :--- |
| **C1. Latencia de contención ante reconocimiento adaptativo** | Muy baja una vez cruzado el umbral. Falla si el atacante reparte la carga entre IP o se mantiene debajo del umbral. Las rutas señuelo también son posibles aquí. | Dominada por la inferencia (segundos por turno) y por la cola de eventos pendientes. | Detección en milisegundos; contención sujeta a la inferencia, porque **solo el agente ejecuta acciones**. Con LLM real **no se ha medido**. |
| **C2. Memoria y CPU en reposo** | Baja en Fail2ban. En Wazuh, el gestor y el indexador dominan el consumo. | Con modelo en la nube, proceso ligero y gasto continuo de tokens. Con modelo local, los pesos permanecen en RAM. | 0 tokens en reposo por diseño. RSS de 11.8 MB en el banco de pruebas de macOS, **sin contar Wazuh**. Falta medirlo en Linux ARM64. |
| **C3. Inyección indirecta de *prompts*** (LLM01:2025 / LLM01:2026) | Inmune: no interpreta lenguaje natural. Conserva la inyección de *logs*. | Exposición máxima: cada línea controlada por el atacante llega al modelo que tiene los privilegios. | El modelo puede ser engañado, pero la acción pasa por token, política y barrera. Protege las redes de la *allowlist*; **no protege a terceros** (véase [04](04_cap3_invariantes_prompt_injection.md)). |
| **C4. Agencia excesiva y autobloqueo** (LLM06:2025 / LLM03:2026) | Riesgo medio: Fail2ban puede bloquear al administrador si falta `ignoreip`. | Riesgo alto: *shell* o credenciales de API sin mediación. | Riesgo reducido: seis acciones tipadas, *allowlist*, TTL acotado y tres modos de autonomía. |
| **C5. Consumo no acotado** (LLM10:2025 / LLM06:2026) | Sin costo de inferencia. Riesgo de llenar disco y tablas de *firewall*. | Costo proporcional al tráfico, que el atacante controla. | Costo proporcional a los incidentes y limitado por presupuesto. El límite crea otro riesgo: agotarlo deja sin agente al sistema, que solo conserva una **contención determinista** para severidad alta. |

*Nota sobre OWASP.* La edición 2026 del Top 10 (4 de agosto de 2026) reordenó los identificadores: *Excessive Agency* pasó de LLM06 a LLM03 y *Unbounded Consumption* de LLM10 a LLM06 [OWA26]. LLM06 significa cosas distintas según el año, por lo que la tesis debe citar siempre `LLMxx:año`.

### 2.3.1 Lectura crítica

- **P1 no es un paradigma superado.** Tiene la menor latencia, no es engañable con lenguaje natural y es auditable. Su límite es la expresividad: decide sobre conteos y firmas, no sobre la relación entre señales distintas. Paxson [Pax99] ya separaba el motor de eventos de la política precisamente para ganar esa expresividad sin perder determinismo.
- **El problema de P2 es la composición, no el modelo.** Reúne en un mismo principal entrada no confiable, razonamiento falible y privilegio. Es el *confused deputy* de Hardy [Har88] trasladado a los LLM; Greshake et al. [Gre23] lo demostraron en aplicaciones reales. Nasr et al. [Nas25] superaron con ataques adaptativos 12 defensas publicadas, con éxito superior al 90 % en la mayoría. No es prudente, entonces, basar la seguridad en que el modelo resista.
- **Los agentes defensivos se equivocan aun sin atacante exitoso.** OpenSec [Bar26] reporta que un modelo de frontera ejecutó contención en el 100 % de los episodios con 82.5 % de falsos positivos. En SOCpilot [Brb26], un verificador determinista eliminó 466 acciones no conformes en 200 incidentes reales sin reducir la exhaustividad de la tarea base. Ambos resultados respaldan la idea central de P3: poner la autorización fuera del modelo.
- **La tasa base sigue vigente.** Axelsson [Axe00] mostró que, con eventos maliciosos infrecuentes, la tasa de falsos positivos domina la utilidad de un detector. Un señuelo la reduce porque un usuario legítimo casi nunca lo visita. Alahmadi et al. [Ala22] documentan el costo humano del exceso de alarmas en un SOC.

## 2.4 Vinculación con marcos de referencia

### 2.4.1 NIST SP 800-61 Rev. 3

La Revisión 3 (abril de 2025) sustituyó el ciclo de cuatro fases de la Revisión 2 por un perfil comunitario de CSF 2.0 [NIS25]. Presentar "preparación, detección, contención y lecciones" como estructura de la Revisión 3 sería un error.

| Función CSF 2.0 | Componente | Cobertura |
| :--- | :--- | :--- |
| *Govern* | `PolicyConfig`, `AutonomyMode` | Política declarativa y versionable |
| *Identify* | — | Fuera de alcance |
| *Protect* | *Allowlist*, separación de procesos | Parcial |
| *Detect* | Colectores, `CorrelatorActor` | Núcleo del sistema |
| *Respond* | `AgentDispatcher`, `BrokerEngine`, actuadores | Núcleo del sistema |
| *Recover* | `MitigationReconciler`, `revert_mitigation` | Solo revierte sus propias mitigaciones; no restaura servicios |

### 2.4.2 MITRE ATT&CK

Identificadores verificados contra la versión 20.2.

| Conducta observada | Técnica | Señal en Daredevil |
| :--- | :--- | :--- |
| Escaneo de vulnerabilidades | T1595.002 | `HttpAdaptiveProbe`, alertas de Wazuh |
| Búsqueda por diccionario | T1595.003 | Rutas señuelo, errores 4xx sobre rutas distintas |
| Explotación de aplicación pública | T1190 | `PatternMatch`, alertas de Wazuh |
| Fuerza bruta de contraseñas | T1110.001 | `SshBruteForce` |
| Uso de cuentas válidas | T1078 | Señal débil: solo mediante Wazuh |
| Llaves SSH autorizadas | T1098.004 | `FimChange` |
| Comandos en contenedores | T1609 | `HostAnomaly` |
| Desactivación de herramientas | **T1685** | Regla 100505 |

La regla 100505 del repositorio declara `T1562.001`, identificador que MITRE redirige hoy a T1685. Debe actualizarse.

### 2.4.3 MITRE D3FEND

El informe de auditoría del repositorio usa identificadores inexistentes o mal asignados. Esta es la correspondencia corregida:

| Control | ID en el informe | ID correcto |
| :--- | :--- | :--- |
| Bloqueo de IP entrante | D3-IB (no existe) | **D3-ITF** *Inbound Traffic Filtering* |
| Rutas señuelo | D3-HTP (no existe) | **D3-DNR** *Decoy Network Resource* |
| Pausa de contenedor | D3-CI (es *Configuration Inventory*) | **D3-PS** *Process Suspension* |
| Desconexión de red del contenedor | — | **D3-NI** *Network Isolation* |
| Integridad de archivos | — | **D3-FIM** *File Integrity Monitoring* |
| Análisis de tráfico | — | **D3-NTA** *Network Traffic Analysis* |

`D3-LAM` corresponde a *Local Account Monitoring* y no debe usarse para otro control.

## 2.5 Trabajos más cercanos y diferencia

| Trabajo | Qué aporta | Qué no cubre respecto de esta tesis |
| :--- | :--- | :--- |
| Progent [Shi25] | Políticas deterministas sobre herramientas y argumentos de un agente | Agente de propósito general; sin detección, incidentes ni mitigaciones reversibles |
| AgentSpec [Wan25] | Lenguaje de restricciones en tiempo de ejecución | No trata respuesta a incidentes ni telemetría hostil |
| CaMeL [Deb25] | Separa flujo de control y flujo de datos; seguridad por diseño | Requiere consulta confiable de un usuario; aquí no la hay |
| IsolateGPT [Wu25] | Aislamiento de ejecución entre aplicaciones LLM | No aborda recursos de borde ni contención |
| SOCpilot [Brb26] | Verificación determinista de planes de respuesta con incidentes reales | Verifica planes para un analista; no ejecuta |
| OpenSec [Bar26] | Banco de prueba de agentes de respuesta bajo inyección | Mide modelos, no propone arquitectura |
| Mantis [Pas24] | Inyección defensiva contra agentes atacantes | Contempla contraataque, fuera del alcance defensivo de esta tesis |
| Roh et al. [Roh26] | Señuelos planificados desde el código fuente; evalúa contra **ARTEX real** | Desvía a una réplica; no estudia privilegios del defensor |

Roh et al. es el antecedente que con mayor probabilidad citará el sínodo: ya evaluó ARTEX real y reporta que el compromiso bajó de 20/40 a 0/40 (31 corridas válidas) en tareas críticas de CVE-Bench. **No puede afirmarse que esta tesis sea la primera defensa evaluada contra ARTEX.**

## 2.6 Brecha de investigación

La revisión sustenta esta formulación, más estrecha que la del anteproyecto:

> Existen mecanismos deterministas para acotar agentes de propósito general y existen evaluaciones de agentes LLM en respuesta a incidentes. En la literatura revisada no se encontró una arquitectura que integre, para infraestructura de borde con recursos limitados, (i) detección determinista sin costo de inferencia en reposo, (ii) invocación efímera del LLM por incidente, (iii) mediación por capacidades y política fuera del modelo, y (iv) mitigaciones reversibles con vencimiento, junto con una evaluación cuantitativa **del defensor como superficie de ataque**.

La contribución es la **integración y su evaluación**, no cada mecanismo por separado: las capacidades son de 1966, la mediación completa de 1975 y la separación de privilegios en dos procesos de 2003.

La frase "no se encontró" exige respaldo metodológico. Conviene documentar la búsqueda con cadenas, fechas y criterios de inclusión:

| Base | Cadena sugerida |
| :--- | :--- |
| IEEE Xplore, ACM DL | `("large language model" OR LLM) AND ("incident response" OR "intrusion response") AND (agent OR autonomous)` |
| ACM DL, USENIX, NDSS | `"prompt injection" AND (capability OR "privilege separation" OR "reference monitor")` |
| arXiv cs.CR | `"LLM agent" AND (policy enforcement OR least privilege) AND tool` |
| Scopus | `"edge" AND "intrusion response" AND ("resource-constrained" OR ARM)` |

## 2.7 Correcciones necesarias en el anteproyecto

| Texto actual | Corrección |
| :--- | :--- |
| Título "Weaponization of the ARTEX…" | "Threat Overview of ARTEX Autonomous Penetration Testing Framework", FLASH-20261113-001 |
| "respaldada por […] AWS, Palo Alto Networks y Cloudflare" | Las notas de la alerta citan a Akamai, Microsoft, Google, Censys, CrowdStrike, Zscaler, CERT-EU y Check Point |
| "miles de entornos Microsoft 365" | Intentos de inicio de sesión contra más de 2,250 *tenants* de clientes, a partir de ConnectWise Cloud Backup |
| "LLM06" y "LLM10" sin año | `LLM06:2025` y `LLM10:2025`, o sus equivalentes de 2026 |
| "control criptográfico" en la hipótesis principal | Los tokens son secretos aleatorios con estado en memoria; **no hay firma ni cadena de *hash*** en el código |
