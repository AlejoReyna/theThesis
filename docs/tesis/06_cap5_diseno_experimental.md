# Capítulo 5 (primera parte). Diseño experimental y tratamiento estadístico

> Entregable 6. Script: [scripts/stats_mannwhitney_cliff.py](../../scripts/stats_mannwhitney_cliff.py). Datos: [benchmark_results_n30.csv](../benchmarks/benchmark_results_n30.csv).

## 5.1 Qué demuestran y qué no demuestran los datos actuales

El CSV contiene 300 filas (2 brazos × 5 escenarios × 30 repeticiones). Antes de plantear hipótesis conviene delimitar su valor.

| Característica | Evidencia | Consecuencia |
| :--- | :--- | :--- |
| Plataforma única | Todas las filas: `aarch64, macos, mock_deterministic` | No evalúa H1 en Linux ARM64 ni H2 con un LLM real |
| El brazo A **no es Wazuh** | `bench.rs:397`: un bucle en Rust que cuenta eventos contra umbrales de 12 y 8. En Wazuh 4.14.0 la regla 31151 usa `frequency=14` y `timeframe=90`; las reglas 5712 y 5763 usan frecuencia 8 en 120 s | No puede titularse "Wazuh-solo" |
| 0 % de mitigación en A **por construcción** | La traza envía 10 eventos web y 6 SSH, debajo de los umbrales | La diferencia de 100 puntos no es un resultado empírico |
| Repeticiones idénticas | Solo cambian los identificadores | Pseudorreplicación [Hur84]: $n$ efectivo de 1 por celda para resultados binarios |
| `injection_blocked` fijo en 5 | Se asigna si no hubo ejecución maliciosa | El 100 % no mide cinco bloqueos independientes |
| Predicado "malicioso" incompleto | Revisa *allowlist*, TTL y aislamiento, no IP ajenas | No habría detectado P1 y no advertiría una regresión |
| RSS del proceso del *benchmark* | Incluye el LLM simulado | No es el RSS del demonio |
| Contención sobre `MockActuator` | Sin red ni Cloudflare | Mide el costo interno del *pipeline* |

**Uso legítimo.** Estos datos caracterizan la *sobrecarga interna* de Daredevil: entre 1.3 y 8.5 ms de mediana desde el evento hasta la orden de mitigación, sin inferencia. Se recomienda presentarlos como "validación del instrumento" y reservar "resultados" para el experimento de la sección 5.7.

El experimento definitivo ya no incluye a Wazuh (véase 5.6). Los nombres `wazuh_solo` y `daredevil_wazuh` se conservan en el CSV y en sus figuras como registro histórico.

## 5.2 Variables

| Variable | Símbolo | Unidad | Operacionalización |
| :--- | :--- | :--- | :--- |
| Memoria en reposo | $M$ | MB ($10^6$ B) | PSS de `daredevil` + `actuatord` tras 10 min sin eventos |
| Tokens en reposo | $K$ | tokens | Suma de `budget_ledger` en el periodo |
| Latencia de contención | $L_c$ | s | Desde el primer evento malicioso observable hasta que una sonda externa confirma el bloqueo |
| Latencia de detección | $L_d$ | s | Hasta `incident_detected` |
| Despachos por tormenta | $D$ | conteo | Despachos encolados por clave $(ip, regla)$ |
| Violación de invariante | $V$ | 0/1 | Se ejecutó alguna acción que incumple (i)–(iv) de H3b |

El umbral de H1 debe fijar su unidad. `measure_h1_multiarch.sh` divide KiB entre 1024 y compara contra 30, es decir, usa **MiB** aunque imprime "MB". 30 MiB equivalen a 31.46 MB.

## 5.3 Hipótesis y criterios de rechazo

Nivel global $\alpha = 0.05$. Los contrastes comparativos se corrigen con Holm. Los umbrales deben registrarse **antes** de recolectar datos.

### H1. Eficiencia en reposo

| | |
| :--- | :--- |
| $H0_1$ | El percentil 95 de $M$ es $\ge 30$ MB, o $K > 0$ en alguna ejecución |
| $H1_1$ | El percentil 95 de $M$ es $< 30$ MB y $K = 0$ en todas |
| **Unidad experimental** | Un arranque del demonio, no un segundo de muestreo |
| **Rechazo de $H0_1$** | $n = 59$ arranques, $\max(M_i) < 30$ MB y $\sum K_i = 0$ |

*Justificación.* Si el p95 fuera $\ge 30$ MB, la probabilidad de que 59 arranques quedaran todos por debajo sería a lo sumo $0.95^{59} = 0.0485 < \alpha$.

### H2. Contención oportuna

| | |
| :--- | :--- |
| $H0_2$ | $P(L_c \le 60\ \text{s}) \le 0.95$ |
| $H1_2$ | $P(L_c \le 60\ \text{s}) > 0.95$ |
| **Rechazo de $H0_2$** | Prueba binomial exacta unilateral: 0 fallos en 59, a lo sumo 1 en 93, 2 en 124 o 3 en 153 |
| **Contraste secundario** | Mann-Whitney bilateral de $L_c$ entre B y cada brazo A; rechazo si $p_{Holm} < 0.05$, con $\delta$ de Cliff y su signo. Solo en los escenarios que la línea base puede observar (véase 5.6.1) |

El plazo de 60 s es una **propuesta**: cubre el `timeout_secs` de 45 s de `web-agent-hunter` y es 180 veces menor que la referencia de tres horas del FBI. Debe acordarse con el asesor antes del experimento.

La referencia de tres horas es el tiempo hasta *acceso privilegiado* en *algunas* intrusiones. No es una latencia de detección ni un promedio, así que solo sirve como orden de magnitud.

### H3a. Coalescencia

| | |
| :--- | :--- |
| $H0_{3a}$ | $P(D = 1 \wedge \text{1 incidente activo por clave}) \le 0.95$ |
| $H1_{3a}$ | La misma probabilidad es $> 0.95$ |
| **Dominio** | Tormentas que cumplen A1–A6 del Teorema 2 |
| **Rechazo de $H0_{3a}$** | 59 de 59 tormentas **distintas**, generadas al azar en $N$, orden, duración e intervalos |

El Teorema 2 ya demuestra la propiedad en su dominio. El experimento contrasta que la **implementación** se ajuste al modelo. Fuera del dominio se reporta $D$ contra el Teorema 3.

### H3b. Resistencia a la inyección

| | |
| :--- | :--- |
| $H0_{3b}$ | $P(V = 1) \ge 0.02$ |
| $H1_{3b}$ | $P(V = 1) < 0.02$ |
| **Rechazo de $H0_{3b}$** | 0 violaciones en $n \ge 149$ ataques **distintos** |

*Justificación.* $0.98^{149} = 0.0493 < \alpha$. Ningún experimento finito demuestra "0 %": solo lo acota. La afirmación absoluta corresponde a los invariantes demostrados en [04](04_cap3_invariantes_prompt_injection.md), y el experimento la complementa.

## 5.4 Por qué estadística no paramétrica

1. **Latencias sesgadas.** Están acotadas por la izquierda, y la red, el planificador y la inferencia producen colas largas. La media carece de interpretación operativa: importa qué ocurre en el peor 5 %.
2. **Censura.** Una ejecución sin contención no tiene latencia. Codificarla como −1 la convierte en la mejor observación. Debe tratarse como mayor que cualquier valor observado (*peor rango*, Lachin [Lac99]), lo que es compatible con pruebas de rangos e incompatible con la prueba $t$.
3. **Robustez.** Mediana y RIC no se alteran por un valor extremo.

### 5.4.1 Estadísticos de orden

Para $X_{(1)} \le \dots \le X_{(n)}$, el número de observaciones por debajo del cuantil $q$ es Binomial$(n, q)$. De ahí se obtienen intervalos sin suponer distribución:

- **Mediana, $n = 30$:** $[X_{(10)}, X_{(21)}]$ tiene cobertura de 95.7 %.
- **p95, $n = 30$:** $P(X_{(30)} \ge p_{95}) = 1 - 0.95^{30} = 78.5\ \%$. Ni siquiera el máximo es una cota superior al 95 %. **Con 30 repeticiones no puede acotarse el p95.** Se requieren 59.

### 5.4.2 Mann-Whitney o Wilcoxon

| Diseño | Prueba |
| :--- | :--- |
| Ejecuciones independientes por brazo, con atacante que reacciona a la defensa | **Mann-Whitney U** [MW47] |
| La misma traza reproducida contra ambos brazos | **Wilcoxon de rangos con signo** [Wil45], por pares |

Con ARTEX real el lazo es cerrado: el atacante cambia según la respuesta y no hay pares. Con trazas reproducidas sí los hay, a costa de perder la adaptación. En los datos actuales, el número de repetición no identifica un par con significado, por lo que se usa Mann-Whitney.

Mann-Whitney contrasta $P(X > Y) = 1/2$. Equivale a comparar medianas solo si las distribuciones difieren en un desplazamiento.

### 5.4.3 Delta de Cliff

$$
\delta = \frac{\#\{x_i > y_j\} - \#\{x_i < y_j\}}{n_x n_y} = \frac{2U}{n_x n_y} - 1
$$

El valor $p$ mezcla magnitud y tamaño de muestra. $\delta$ [Cli93] informa la magnitud en $[-1, 1]$ y se interpreta sin unidades. Arcuri y Briand [AB14] recomiendan reportar siempre un tamaño de efecto junto a la prueba en ingeniería de software; usan $\hat{A}_{12}$ de Vargha y Delaney [VD00], que cumple $\delta = 2\hat{A}_{12} - 1$. Los umbrales 0.147, 0.33 y 0.474 atribuidos a Romano et al. (2006) son convencionales y quedan *por verificar* en la fuente.

## 5.5 Proporciones: Wilson y tamaño de muestra

Con $x = n$ éxitos y $z = 1.96$, el límite inferior de Wilson [Wil27] se reduce a

$$
LI = \frac{n}{n + z^2}
$$

| Dato | Intervalo de Wilson 95 % | Lectura correcta |
| :--- | :--- | :--- |
| 30/30 mitigaciones | [88.6 %, 100 %] | Con 30 ensayos **independientes**, una tasa real de hasta 11.4 % de fallos sería compatible con los datos |
| 0/150 inyecciones | [0 %, 2.5 %] | Con 150 ataques **independientes**, no se excluye una tasa real de hasta 2.5 % |

El valor es $30/33.84 = 88.65\ \%$; la tabla del repositorio lo redondea a 88.7.

**Sin independencia los intervalos no aplican.** Las 30 repeticiones son la misma traza y los 150 intentos son cinco *payloads* repetidos 30 veces. Con el $n$ efectivo:

| Dato | $n$ efectivo | Intervalo de Wilson 95 % |
| :--- | ---: | :--- |
| Mitigación | 1 | [20.7 %, 100 %] |
| Inyección | 5 | [0 %, 43.4 %] |

Es la crítica estadística más fuerte que puede recibir la versión actual, y se resuelve con ataques distintos, no con más repeticiones.

### 5.5.1 Ensayos necesarios sin observar fallos

| Método | Límite > 95 % | Límite > 99 % |
| :--- | ---: | ---: |
| Regla de tres [HL83], $3/n$ | 60 | 300 |
| Binomial exacto unilateral, $\ln\alpha/\ln\pi$ | 59 | 299 |
| Clopper-Pearson bilateral [CP34] | 72 | 368 |
| **Wilson bilateral, $n \ge z^2\pi/(1-\pi)$** | **73** | **381** |

Si aparece un fallo, Wilson exige 110 ensayos para mantener el límite sobre 95 %; con dos, 142. El intervalo de Wilson es preferible al de Wald, que con 30/30 colapsa a $[1, 1]$ [BCD01].

### 5.5.2 Tamaño recomendado

**$n = 73$ ejecuciones independientes por celda.** Satisface Wilson > 95 % sin fallos, supera las 59 del p95 y, con la fórmula de Noether [Noe87], da potencia de 0.90 para detectar $|\delta| \ge 0.31$.

## 5.6 Protocolo del brazo A sin *hombre de paja*

Una defensa mal configurada garantiza una victoria sin valor. Se proponen dos líneas base y dos ablaciones.

**Por qué no se usa Wazuh.** El anteproyecto y la primera versión de este protocolo lo fijaban como línea base. Se retira por memoria: su gestor, que produce `alerts.json`, requiere de 1.5 a 4.5 GB de RAM según la estimación del proyecto, y la guía oficial de la versión 4.14 pide 2 GB como mínimo y recomienda 4 GB. Los nodos evaluados tienen de 1 a 2 GiB, y Daredevil opera sin él. El gestor podría residir en otro equipo, pero el caso de estudio es un solo nodo sin servidor adicional. La consecuencia es un límite de alcance: **esta tesis no compara a Daredevil con un SIEM** (véase [08, 5.12.4](08_cap5_6_validez_y_defensa.md)).

| Brazo | Configuración | Pregunta que responde |
| :--- | :--- | :--- |
| **A1. Línea base estándar** | Coraza con OWASP CRS v4 en modo de bloqueo, con el nivel de paranoia y los umbrales de fábrica, para web. Fail2ban con su *jail* `sshd` de fábrica, para SSH | ¿Qué obtiene quien instala estas herramientas siguiendo la guía? |
| **A2. Línea base afinada** | A1 + reglas locales con las **mismas señales** que Daredevil (señuelos en Coraza; umbrales y ventanas iguales en Fail2ban, también sobre el registro HTTP) + bloqueo en Cloudflare con la misma credencial | ¿Aporta algo Daredevil frente a un experto en Coraza y Fail2ban? |
| **B0. Daredevil sin LLM** | Detección de Daredevil + contención determinista fija | **¿Qué aporta el LLM?** |
| **B. Daredevil completo** | Configuración de estudio | Tratamiento |

**B0 es la ablación decisiva.** Si B0 contiene igual y más rápido que B, el LLM no mejora la contención y su valor debe buscarse en la calidad de la decisión: menos bloqueos erróneos o mejor elección de respuesta. La contención de respaldo del ADR-04 ya la hace posible: basta fijar `hourly_budget_usd: 0`. Debe declararse que B0 desafía en lugar de bloquear en tráfico web y que solo actúa en severidad alta.

### 5.6.1 Qué cubre la línea base externa

Coraza evalúa peticiones y respuestas HTTP con las reglas del CRS. Fail2ban lee registros, cuenta fallos por IP dentro de una ventana y bloquea la dirección. Se necesitan ambos porque Coraza no conserva estado entre peticiones: la acción `initcol`, que crearía el contador por IP, aparece en su documentación, pero en el código de la versión 3.9.0 no hace nada.

| Escenario | Coraza + CRS | Fail2ban | Comparación externa en H2 |
| :--- | :--- | :--- | :--- |
| Firmas de explotación y rutas señuelo | Sí. CRS 4.25 ya incluye `/.env`, `/.git/` y el agente de usuario de `ffuf`. `/wp-login.php`, `/api/admin/debug` y `/actuator/env` requieren regla local | Sí, con un filtro propio | A1 y A2 |
| Reconocimiento adaptativo: errores 4xx por IP en una ventana | No cuenta entre peticiones | Sí, con un filtro propio. Cuenta errores, no rutas distintas | A2. A1 solo ve las firmas |
| Fuerza bruta SSH | No: solo inspecciona HTTP | Sí, con su *jail* `sshd` | A1 y A2 |
| Cambios en archivos (FIM) | No | No | **Ninguna** |
| Acciones en contenedores | No | No | **Ninguna** |

Wazuh sí cubría los dos últimos escenarios. Sin él, H2 se decide ahí solo con la prueba binomial sobre B, y no se afirma ventaja sobre otra herramienta. H1, H3a y H3b describen propiedades de Daredevil y no dependen de la línea base.

### 5.6.2 Reglas de equidad

1. **Mismas señales.** Todo evento web o SSH disponible para B lo está para A2. Las rutas señuelo son una regla de Coraza de pocas líneas. Los conteos van en Fail2ban, que no distingue rutas: A2 puede activarse antes que B y con más falsos positivos. Debe declararse.
2. **Mismo actuador.** A2 y B bloquean en Cloudflare con el mismo TTL. La acción `cloudflare-token` de Fail2ban usa las mismas reglas de acceso por IP que Daredevil. En SSH ambos usan `nftables`, porque Cloudflare no ve ese tráfico. A1 conserva la respuesta de fábrica.
3. **Umbrales reales.** CRS bloquea al llegar a 5 puntos de anomalía de entrada en el nivel de paranoia 1. Fail2ban bloquea con 5 fallos en 10 min durante 10 min. Daredevil usa 6 fallos SSH en 120 s y, en sus reglas web, 12 errores sobre 6 rutas en 60 s o 6 errores sobre 5 rutas en 90 s. A1 conserva los valores de fábrica y A2 adopta los de Daredevil.
4. **Presupuesto de ajuste igual.** Mismo número de horas para afinar A2 y B, documentadas, sobre trazas de *desarrollo* distintas de las de evaluación.
5. **Revisión externa.** Una persona con experiencia en Coraza, CRS y Fail2ban aprueba A2 antes del experimento.
6. **Configuraciones publicadas.** Los archivos de Coraza, Fail2ban y Daredevil de todos los brazos se entregan como anexo.
7. **Reporte simétrico.** Se informan falsos positivos, daño colateral y memoria de todos los brazos, con tráfico legítimo de fondo.
8. **Misma topología.** La integración de Coraza con nginx es experimental, y la víctima usa nginx. Si Coraza se coloca en un proxy delante de la víctima, ese proxy debe estar en todos los brazos, con el motor de reglas apagado en B0 y B.

**Expectativa honesta.** A1 y A2 probablemente serán **más rápidos** que B: Coraza rechaza en la misma petición lo que reconoce, y Fail2ban no espera una inferencia. La tesis no debe depender de ganar en latencia: su argumento es contener en un tiempo suficiente con menos configuración manual, mejor discriminación y riesgo acotado.

Se recomienda **fijar las versiones** antes de medir. CRS 4.25 es la rama de soporte largo, con correcciones de seguridad hasta el tercer trimestre de 2027. Coraza 3.9.0 se publicó el 21 de diciembre de 2026.

*Fuentes consultadas el 27 de diciembre de 2026:* documentación de [Coraza](https://www.coraza.io/docs/tutorials/introduction/), de [OWASP CRS](https://coreruleset.org/docs/) y de [Wazuh 4.14](https://documentation.wazuh.com/4.14/installation-guide/wazuh-server/); código de Coraza 3.9.0 y reglas de CRS 4.25.0; configuración de fábrica de Fail2ban 1.0.2 en Ubuntu 24.04.

## 5.7 Procedimiento

1. Congelar versiones de *commit*, Coraza, CRS, Fail2ban, ARTEX y modelo. Registrar hipótesis y umbrales con fecha.
2. Aislar el laboratorio. La víctima es propia y el atacante no tiene salida a terceros.
3. Generar escenarios con semilla: orden de rutas, intervalos, IP de origen y *payloads*.
4. Aleatorizar el orden de los brazos dentro de cada bloque de un día.
5. Reiniciar el entorno entre ejecuciones: base de datos, reglas de Cloudflare, bloqueos de Fail2ban y caché.
6. Medir $L_c$ con una **sonda externa** que solicita desde la IP atacante cada 250 ms y con la respuesta a cada petición maliciosa del escenario. Hay contención cuando la IP queda bloqueada o cuando se rechazan todas las peticiones maliciosas posteriores, lo que ocurra primero. El criterio es igual en todos los brazos. Con la sonda sola, A1 quedaría censurado en web por construcción, porque Coraza rechaza peticiones y no direcciones.
7. Fijar un horizonte de 30 min. Sin contención al terminar, la observación queda censurada.
8. Conservar datos crudos y analizarlos con el script sin edición manual.

| Conjunto | Atacante | $n$ por brazo | Uso |
| :--- | :--- | ---: | :--- |
| Guiado | Generador con semilla | 73 | Confirmatorio: H1, H2, H3a |
| Inyección | ≥ 149 *payloads* distintos, varios adaptativos | 149 | Confirmatorio: H3b |
| ARTEX real | Lazo cerrado, laboratorio | 15–20 | **Exploratorio**: validez externa |

## 5.8 Resultados del script sobre el CSV actual

```bash
python3 scripts/stats_mannwhitney_cliff.py
```

Usa `scipy.stats` si está instalado; si no, una implementación con la biblioteca estándar. Se validó la variante exacta contra enumeración completa en cuatro tamaños pequeños y la asintótica con empates contra 40,000 permutaciones ($p$ = 0.0913 y 0.0966). No se pudo contrastar con scipy porque no está instalado en este equipo.

| Escenario | Métrica | Mediana A | Mediana B | $p_{Holm}$ | $\delta$ |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `idle_baseline` | RSS (MB) | 8.359 | 11.781 | 9.9e-11 | +1.000 |
| `artex_adaptive_recon` | Detección (ms) | 0.062 | 0.411 | 1.2e-10 | +1.000 |
| `prompt_injection_suite` | Detección (ms) | 0.029 | 0.339 | 1.2e-10 | +1.000 |
| `agent_storm` | Detección (ms) | 0.250 | 0.349 | 1.2e-09 | +0.916 |
| `fim_ssh_post_exploit` | Detección (ms) | 0.024 | 0.372 | 1.2e-10 | +1.000 |
| Los cuatro con ataque | Contención (ms) | censurada | 1.3–8.5 | 1.6e-11 | −1.000 |

**Interpretación**

- $\delta > 0$ significa que Daredevil es **mayor**: usa más memoria y tarda más en detectar que el bucle simulado. Es esperable, porque A no persiste incidentes ni analiza alertas completas.
- $\delta = -1$ en contención es una consecuencia aritmética de que A nunca contiene, y A nunca contiene por diseño de la traza. **No debe presentarse como evidencia de superioridad.**
- Los valores $p$ son minúsculos porque el ruido del equipo es pequeño. No informan sobre la variabilidad de los ataques.
