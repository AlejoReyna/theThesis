# Capítulo 5 (segunda parte). Medición multi-arquitectura y costo operativo

> Entregable 7. Precios de proveedores consultados el 25 de diciembre de 2026. Los parámetros de carga son supuestos explícitos y deben sustituirse por los del despliegue.

## 5.9 Qué métrica de memoria usar

| Métrica | Fuente en Linux | Qué mide | Limitación |
| :--- | :--- | :--- | :--- |
| `VmRSS` | `/proc/PID/status` | Páginas residentes: `RssAnon + RssFile + RssShmem` | Cuenta completas las páginas compartidas. El kernel advierte que el valor puede ser impreciso [LNX] |
| `VmHWM` | `/proc/PID/status` | Máximo histórico de RSS | No indica cuándo ocurrió |
| `RssAnon` | `/proc/PID/status` | *Heap*, pilas y datos modificados | Excluye código |
| `RssFile` | `/proc/PID/status` | Código y archivos mapeados | El kernel puede desalojarlo bajo presión |
| **PSS** | `/proc/PID/smaps_rollup` | Páginas privadas + parte proporcional de las compartidas | Más costosa de leer |

### 5.9.1 Recomendación

**Métrica primaria de H1: PSS**, sumada sobre `daredevil` y `daredevil-actuatord`. Es la única **aditiva**: sumar RSS de dos procesos cuenta dos veces lo compartido.

**Métricas secundarias:** `RssAnon`, que representa la memoria no recuperable, y `VmHWM`, para el pico bajo carga. Para el límite operativo conviene registrar además `memory.peak` del *cgroup*.

En un binario de Rust casi todo se enlaza estáticamente (tokio, rustls, SQLite con `bundled`) y solo se comparte la biblioteca C. Por eso **PSS y RSS deben resultar cercanas**. Reportar ambas lo demuestra y desactiva la objeción.

### 5.9.2 Medición preliminar del demonio real

El valor de 11.78 MB del informe corresponde al proceso del *benchmark*. Se midió el binario `daredevil run` en reposo, en modo `observe`, con cinco instancias simultáneas durante 25 s en un Apple M2 con macOS 26.6 y páginas de 16 KiB:

| Compilación | Tamaño de `daredevil` | Tamaño de `actuatord` | RSS (mín–máx) | *Physical footprint* |
| :--- | ---: | ---: | ---: | ---: |
| `--release` actual | 14.31 MB | 3.80 MB | 9.66–9.66 MiB | 4.2–4.5 MB |
| Con LTO, `codegen-units=1`, `strip` | 8.61 MB (−40 %) | 2.18 MB (−43 %) | 8.45–9.61 MiB | 4.5–4.6 MB |

- El RSS fluctúa hasta 1.2 MiB entre arranques idénticos mientras el *footprint* casi no cambia. Ilustra por qué el RSS solo no basta.
- LTO reduce el **disco** de forma clara. En **memoria** no se observa una mejora concluyente.
- Es una medición orientativa: no sustituye a Linux ARM64, no incluye a `actuatord`, y 25 s no es un periodo de reposo suficiente.

**Alcance de H1.** Los 30 MB se refieren a `daredevil` y `daredevil-actuatord`, que operan sin Wazuh: leen directamente los registros HTTP y SSH, la integridad de archivos, los eventos de Docker y las rutas señuelo. Conviene medir H1 con esos colectores activos: la configuración de ejemplo solo activa el señuelo, y así el nodo no vigilaría los registros. La memoria de Coraza y Fail2ban en los brazos A1 y A2 se informa por separado, con la misma métrica y en el mismo nodo.

## 5.10 Factores que diferencian x86_64 y aarch64

| Factor | x86_64 | aarch64 | Efecto en RSS | Control |
| :--- | :--- | :--- | :--- | :--- |
| Tamaño de página | 4 KiB | 4, 16 o 64 KiB según el kernel | A mayor página, mayor redondeo por región tocada | Registrar `getconf PAGESIZE` |
| Densidad de código | Instrucciones de 1 a 15 B | Fijas de 4 B | Solo `RssFile` | Comparar con `size` |
| Hilos de tokio | Uno por CPU lógica | Uno por CPU lógica | Más núcleos implican más pilas y *arenas* | **Fijar `worker_threads` en ambos nodos** |
| Pilas | 2 MiB virtuales por hilo de tokio | Igual | Solo cuentan las páginas tocadas | Informar `Threads` |
| *Arenas* de glibc | Proporcionales a los núcleos | Igual | `RssAnon` crece con la contención | `MALLOC_ARENA_MAX` igual en ambos |
| Caché de SQLite | 2,048,000 B máx. por conexión | Igual | Igual en ambas | Fijar `cache_size` |

La mayor amenaza a la comparación no es la arquitectura, sino que **los nodos difieran en núcleos, kernel o libc**. La comparación entre t3.small (AWS, x86_64) y Standard_B2pts_v2 (Azure, ARM64) confunde arquitectura con proveedor. Debe describirse como "comparación de dos despliegues" o hacerse dentro de un mismo proveedor con la misma imagen y el mismo número de vCPU.

Además, H1 habla de borde. Una máquina virtual ARM64 no es una Raspberry Pi; al menos una serie debe medirse en ella.

### 5.10.1 Perfil de compilación

El `Cargo.toml` del *workspace* **no define `[profile.release]`**, aunque `measure_h1_multiarch.sh` imprime "LTO / stripped footprint". Se propone:

```toml
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
strip = "symbols"
# Se conserva panic = "unwind"
```

- `strip` reduce el disco, no el RSS: los símbolos no se cargan en memoria.
- `lto` y `codegen-units = 1` eliminan código duplicado a costa de compilar más lento.
- **No conviene `panic = "abort"`.** tokio aísla el pánico de una tarea; con `abort`, un error al analizar una línea hostil terminaría todo el demonio.

### 5.10.2 Protocolo de medición

1. Misma revisión, mismo `Cargo.lock`, compilación nativa en cada nodo.
2. 59 arranques independientes por nodo (véase [06, H1](06_cap5_diseno_experimental.md)).
3. En cada arranque, 10 min de estabilización y 5 min de muestreo cada 5 s. El dato es la **mediana del arranque**; las muestras internas no son réplicas.
4. Registrar `Pss` y `Pss_Anon` de `smaps_rollup`, y `VmHWM`, `Threads`, `PAGESIZE`, kernel y libc.
5. Corregir la columna de tokens del script, hoy fija en 0: debe leerse de `budget_ledger`.
6. Medir CPU con la diferencia de `utime + stime`. El `%cpu` de `ps` es un promedio desde el arranque.

A 15 min por arranque, 59 arranques toman 14.75 h por nodo; pueden dividirse entre varias instancias iguales.

## 5.11 Modelo de costo mensual

### 5.11.1 Parámetros

| Símbolo | Significado | Valor de referencia | Origen |
| :--- | :--- | ---: | :--- |
| $E$ | Líneas de *log* por día | 100,000 | Supuesto |
| $t_e$ | Tokens por línea | 150 | Supuesto |
| $B$ | Líneas por llamada en (a) | 50 | Supuesto |
| $S$ | Tokens de instrucciones y esquemas | 900–1,000 | Supuesto |
| $D$ | Tokens del expediente | 2,446 típico; 13,626 máximo | Tamaño medido, a 4 caracteres por token |
| $K$ | Turnos por incidente | 3 | Supuesto; máximo 4 en `web-agent-hunter` |
| $o$ | Tokens de salida por turno | 150 | Supuesto |
| $I$ | Incidentes despachados por día | 10 | Supuesto |
| $P_i, P_o$ | Precio por millón de tokens | Tabla siguiente | Proveedores |
| $C_n$ | Nodo mensual, 730 h | 6.13–15.18 USD | 0.0084 y 0.0208 USD/h |

El precio de Azure se verificó; el de AWS proviene del informe del proyecto y falta confirmarlo.

Retirar a Wazuh del diseño no cambia estas ecuaciones: $C_n$ es el nodo que ejecuta Daredevil y nunca incluyó al gestor. Coraza y Fail2ban solo se instalan en los brazos A1 y A2, por lo que tampoco forman parte de $C_n$.

### 5.11.2 Ecuaciones

**(a) LLM continuo**

$$
C_a = C_n + \frac{30}{10^6}\left[E\,t_e\,P_i + \frac{E}{B}\left(S\,P_i + o\,P_o\right)\right]
$$

**(b) Daredevil con API en la nube.** Cada turno reenvía el historial:

$$
T_i = K(S + D) + o\,\frac{K(K-1)}{2}, \qquad T_o = K\,o
$$

$$
C_b = C_n + \frac{30\,I}{10^6}\left(T_i P_i + T_o P_o\right)
$$

Con los valores de referencia, $T_i = 10{,}488$ y $T_o = 450$ tokens por incidente.

**(c) Daredevil con Ollama local**

$$
C_c = \frac{H}{m} + 0.72\,W\,c_{kWh}
$$

donde $H$ es el costo del equipo, $m$ los meses de amortización, $W$ la potencia media en watts y 0.72 convierte watts en kWh por mes de 720 h.

### 5.11.3 Resultados: solo inferencia, USD por mes

| Modelo ($P_i/P_o$) | (a) $E$=10⁴ | (a) $E$=10⁵ | (a) $E$=10⁶ | (a′) $E$=10⁵ filtrado al 1 % | (b) $I$=1 | (b) $I$=10 | (b) $I$=50 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Claude Haiku 5.5 (0.10/0.50) | 5.55 | 55.50 | 555 | 0.56 | 0.04 | 0.38 | 1.91 |
| Gemini 3.5 Flash-Lite (0.30/2.50) | 17.55 | 175.50 | 1,755 | 1.76 | 0.13 | 1.28 | 6.41 |
| Claude Sonnet 5.6 (2/10) | 111.00 | 1,110 | 11,100 | 11.10 | 0.76 | 7.64 | 38.21 |

**(c)** Con $H$ = 600 USD, $m$ = 36, $W$ = 60 W y 0.10 USD/kWh: 16.67 + 4.32 = **20.99 USD por mes**, sin importar el número de incidentes. Son valores ilustrativos.

### 5.11.4 Lectura crítica

1. **El ahorro proviene de filtrar, no de la arquitectura completa.** Un agente continuo que solo reciba alertas prefiltradas (a′) cuesta un orden de magnitud similar a (b). Comparar únicamente contra (a) sería un *hombre de paja*. La ventaja defendible de (b) es que el costo depende de los **incidentes coalescidos**, no del volumen de alertas.
2. **El atacante controla $E$ e $I$.** En (a) el gasto crece con cada petición. En (b) crece con cada clave nueva (IP × regla) hasta el tope de `BudgetGuard`.
3. **El tope no está en dólares reales.** `estimate_cost_usd` aplica 0.5/1.5 USD por millón a cualquier modelo (`llm_api.rs:597`). El límite de 2 USD por día equivale a 60 USD nominales por mes, y al incidente típico le corresponde:

| Modelo | Gasto real / estimado | Tope mensual real aproximado |
| :--- | ---: | ---: |
| Claude Haiku 5.5 | 0.22 | 13 USD |
| Gemini 3.5 Flash-Lite | 0.72 | 43 USD |
| Claude Sonnet 5.6 | 4.30 | **258 USD** |

4. **`max_cost_usd` no detiene una ejecución en curso.** Solo se usa como reserva antes de despachar.
5. **(c) tiene una restricción de tiempo.** Cada llamada HTTP vence a los 30 s, por lo que debe cumplirse

$$
\frac{S+D}{r_p} + \frac{o}{r_d} \le 30\ \text{s}
$$

con $r_p$ y $r_d$ las velocidades de lectura y generación en tokens por segundo. Con $r_d = 10$, se requiere $r_p \ge 223$ para el expediente típico y $r_p \ge 968$ para el máximo. Si el equipo no lo alcanza, la llamada falla, el circuito se abre y solo queda la contención de respaldo, limitada a severidad alta (véase [04, 3.9.4](04_cap3_invariantes_prompt_injection.md)). Debe medirse antes de proponer (c) como alternativa.

6. **(c) no cabe en el nodo de borde evaluado.** Un modelo de 3 mil millones de parámetros a 4 bits ocupa al menos 1.5 GB en pesos y el B2pts_v2 tiene 1 GiB de RAM. Ollama tendría que residir en otro equipo.

### 5.11.5 Modelos vigentes

| Manifiesto | Modelo anterior | Modelo actual |
| :--- | :--- | :--- |
| `web-agent-hunter` | `gemini-2.5-flash`: obsoleto; desde el 1 de diciembre de 2026 sus solicitudes se dirigen a `gemini-3.5-flash-lite` | `gemini-3.5-flash-lite` |
| `deep-investigator` | `claude-sonnet-4-5`: retirado el 30 de noviembre de 2026 | `claude-sonnet-5-6` |
| `host-responder` | No existía | `gemini-3.5-flash-lite` |

El cambio de Claude tiene tres consecuencias:

1. **El razonamiento no puede desactivarse y se cobra como salida.** El límite por respuesta subió de 1,024 a 4,096 *tokens* para que no corte la decisión. El supuesto $T_o = 450$ puede quedar corto con este modelo y debe medirse.
2. **El peor caso supera la reserva.** Seis turnos con 4,096 *tokens* de salida cuestan 0.246 USD, sin contar la entrada, frente a `max_cost_usd` = 0.08.
3. **El modelo puede negarse a responder** (`stop_reason: "refusal"`), algo posible al analizar evidencia ofensiva. Esa respuesta se trata como fallo y activa la contención de respaldo. Conviene registrar la tasa de rechazos en el experimento.

La tesis debe citar el identificador exacto y la fecha de cada corrida, porque un alias puede cambiar de modelo durante el experimento.
