# Adenda Metodológica y Precisión de Protocolo Experimental (1 Cuartilla)

**Programa:** Estancia de Investigación Individual orientada a Tesis (`ITS`, FIME-UANL · Periodo Enero – Junio 2027)  
**Título Registrado (sin modificación):** *Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva con Separación de Privilegios para Contener Ataques Autónomos Multi-Agente Tipo ARTEX en Servidores VPS e Infraestructura en la Nube*  
**Estudiante:** Alexis Alberto Reyna Sánchez · **Matrícula:** `1851265`  
**Profesor Asesor:** Dr. José Luis Cantú Mata  
**Fecha de Registro Pre-Experimental:** Diciembre de 2026 *(previa a la recolección de datos confirmatorios)*

---

## 1. Propósito de esta Adenda
Con el objetivo de garantizar la validez interna, de constructo y de conclusión estadística antes de iniciar las mediciones del semestre Enero–Junio 2027 —y manteniendo **íntegramente sin cambios el título oficial, el objetivo general y el cronograma de 16 semanas** registrados en el formato institucional de FIME—, se dejan asentadas tres precisiones metodológicas derivadas de la auditoría de código e instrumentación del prototipo *Daredevil*.

## 2. Alcance Real de los Datos Preliminares (Nota de Precisión sobre la Tabla 3 del Anteproyecto)
Las mediciones reportadas en la **Tabla 3** del documento de anteproyecto (marcadas preliminarmente como *«Validado»*) se obtuvieron en un entorno local de integración utilizando un **servidor LLM determinista simulado (*mock*) y actuadores en memoria**, con el único fin de verificar que el prototipo compilaba y ejecutaba sus transiciones de estado extremo a extremo. En estricto apego al método científico, dichos valores se reclasifican formalmente como **verificación funcional del instrumento** (*sobrecarga algorítmica interna del pipeline Rust*), por lo que **las hipótesis `H1`, `H2` y `H3` permanecen abiertas** y sujetas a contrastación empírica en las Semanas 11–13.

## 3. Desacoplamiento de Wazuh del Núcleo en Reposo y Control de Variables de Confusión (`H4`)
1. **Separación entre Modo Primario Ligero y Adaptador SIEM (`H1`):** Dado que el archivo `/var/ossec/logs/alerts/alerts.json` requiere ejecutar `wazuh-manager` (`1.5–4.5 GB` de RAM), acoplar el núcleo de *Daredevil* a dicho servicio introduciría un factor de confusión en instancias VPS de `1–2 GiB` de RAM. Gracias a la arquitectura hexagonal del sistema, el módulo `WazuhAlertsCollector` ya implementado se conserva como **adaptador opcional de interoperabilidad empresarial** y como **línea base externa afinada**, mientras que el artefacto principal bajo evaluación opera de manera autónoma en línea en Rust (`< 30 MiB` de `PSS` en Linux `smaps_rollup`, con tope de `32 × 64 KiB` para cuerpos HTTP en vuelo).
2. **Arquitectura *Contener-Primero* y Aislamiento del Aporte Marginal del LLM (`B1`, `Placebo` y `H4`):** Para evitar confundir el beneficio de una regla quirúrgica L7 (*Micro-Shield* por parámetro bajo CGNAT o rotación de IPs) con el beneficio específico del modelo de lenguaje, el sistema aplica primero contención inmediata (`B0`) y enseguida ejecuta un **Enumerador Determinista (`B1`, `0 tokens`)** sobre una gramática finita de predicados lineales verificados contra la evidencia del incidente y una ventana de referencia `2xx` congelada `24 h` antes ($n = 512$ muestras por ruta, máximo $c = 2$ por principal, evaluada con cotas de confianza de Wilson al 95 %). **Un único LLM en cuarentena (`B`) se invoca exclusivamente en el *residuo ambiguo*** (cuando sobreviven $\ge 2$ escudos candidatos verificados o la ruta carece de historial suficiente), eligiendo únicamente el índice de un candidato pre-verificado (`propose_shield`).

## 4. Diseño Experimental Pareado Pre-Registrado ($\alpha = 0.05$, Secuencia Jerárquica Fija `H1 → H2 → H4`)

| Brazo / Hipótesis | Definición Operacional y Tamaño Muestral | Prueba Estadística y Regla de Decisión |
| :--- | :--- | :--- |
| **Brazos Evaluados** | **(1)** `Coraza + OWASP CRS v4`; **(2)** `Wazuh 4.14.x afinado` (mismas señales); **(3)** `B0` (bloqueo/desafío IP sin LLM); **(4)** `B1` (Enumerador Determinista + Verificador, `0` LLM); **(5)** `Placebo` (elección aleatoria uniforme en candidatos verificados); **(6)** `B` (`B1` + Selector LLM en el residuo). | Todos los brazos reciben exactamente los mismos escenarios pareados con reinicio limpio de estado. |
| **`H1` (Eficiencia)** | $n = 59$ arranques independientes por nodo Linux (`x86_64` y `ARM64`); `PSS` conjunta en reposo y bajo carga acotada; `0 tokens` en reposo. | Estadístico de orden ($0.95^{59} < 0.05$): $\max(\text{PSS}_i) < 30\text{ MiB}$ y $K_{\text{reposo}} = 0$. |
| **`H2` (Contención)** | $n = 110$ escenarios independientes ($\ge 24$ familias) con tráfico mixto CGNAT y rotación de IP: peticiones maliciosas filtradas post-señal y rechazo legítimo. | IC95 % de Wilson $> 95\%$ (tolera $\le 1$ fallo de red) y **Wilcoxon / McNemar pareado** (`B1, B` vs. `B0, Wazuh, CRS`). |
| **`H3` (Seguridad)** | `H3a`: coalescencia de tormentas. `H3b`: *safety* demostrada por enumeración finita de salidas + $n = 149$ inyecciones midiendo pérdida de utilidad en el residuo. | Verificación exhaustiva de invariantes (`0` violaciones posibles fuera de candidatos válidos) + cota de pérdida de utilidad. |
| **`H4` (Valor del LLM)** | $n \ge 58$ escenarios dentro del **residuo ambiguo**: tasa de rechazo de tráfico legítimo no visto (*holdout*) manteniendo cobertura del ataque. | **Wilcoxon / McNemar pareado (`B` vs. `B1` y `Placebo`).** *Regla honesta:* si el IC95 % incluye cero, la tesis recomienda desplegar `B1` (`0 tokens`). |
| **Bloque Exploratorio** | $n = 15\text{–}20$ corridas en lazo cerrado contra **`ARTEX v0.7.2` real** en laboratorio aislado (subred RFC 2544 `198.18.0.0/15`, sin salida a Internet). | Análisis descriptivo robusto (medianas, RIC y curvas ECDF de peticiones post-señal) para validez externa. |
