# Investigación para la tesis Daredevil

Borradores en español académico para integrar a los capítulos 1 a 6. Cada afirmación sobre el sistema se contrastó con el código; cuando un supuesto de los *prompts* no se cumple, el texto lo dice y propone una formulación defendible.

| Entregable | Archivo | Capítulo |
| :---: | :--- | :--- |
| 1 | [Estado del arte y brecha](01_cap2_estado_del_arte.md) | 1–2 |
| 2 | [Privilegio mínimo, capacidades y MCP](02_cap2_fundamentacion_privilegios_mcp.md) | 2 |
| 3 | [FSM, coalescencia y memoria](03_cap3_fsm_coalescencia_memoria.md) | 3 |
| 4 | [Invariantes ante inyección de *prompts*](04_cap3_invariantes_prompt_injection.md) | 3 |
| 5 | [Arquitectura hexagonal y ADR](05_cap4_arquitectura_adrs.md) | 4 |
| 6 | [Diseño experimental](06_cap5_diseno_experimental.md) y [script](../../scripts/stats_mannwhitney_cliff.py) | 5 |
| 7 | [Multi-arquitectura y costos](07_cap5_multiarch_costos.md) | 5 |
| 8 | [Validez y preguntas del sínodo](08_cap5_6_validez_y_defensa.md) | 5–6 |
| — | [Referencias con estado de verificación](referencias.md) | — |
| — | [Evidencia reproducible](evidencia/README.md) | Anexo |

## Lo que cambia la tesis

Hallazgos ordenados por impacto. Todos se comprobaron ejecutando o leyendo el código. Los marcados como **corregidos** se resolvieron el 25 de diciembre de 2026 y tienen pruebas de regresión; los capítulos conservan el resultado anterior como evidencia.

1. **El brazo "Wazuh-solo" no es Wazuh.** Es una simulación cuyos umbrales la traza no alcanza. El 100 % contra 0 % está determinado de antemano. ([06, 5.1](06_cap5_diseno_experimental.md))
2. **Corregido: un `User-Agent` podía falsificar la IP del atacante.** Permitía evadir la detección o inculpar a un tercero, antes de llegar al LLM. Queda una condición de despliegue sobre el proxy. ([04, 3.9.1](04_cap3_invariantes_prompt_injection.md))
3. **Corregido: el token no estaba ligado a la IP del incidente.** Un agente subvertido podía bloquear a terceros, lo que contradecía el "0 %" de H3. ([04, 3.9.2](04_cap3_invariantes_prompt_injection.md))
4. **Corregido: sin LLM no había contención.** Agotar el presupuesto desactivaba la defensa. Ahora hay un respaldo determinista para severidad alta. ([04, 3.9.4](04_cap3_invariantes_prompt_injection.md))
5. **La cota de 30 MB no se deduce de las constantes.** El peor caso es de al menos 40 MiB. En reposo sí hay margen: 9.66 MiB medidos en macOS. ([03, 3.3](03_cap3_fsm_coalescencia_memoria.md))
6. **"N eventos, 1 invocación" vale por regla, no por atacante.** Una IP generó 5 despachos. ([03, 3.2.3](03_cap3_fsm_coalescencia_memoria.md))
7. **Corregido: la fuerza bruta SSH nunca se contenía** con la configuración distribuida, porque su regla apuntaba a un agente que no existía. ([05, 4.4](05_cap4_arquitectura_adrs.md))
8. **La segunda barrera es parcial.** No revisa el modo de autonomía ni cubre Cloudflare. ([02, 2.11.1](02_cap2_fundamentacion_privilegios_mcp.md))
9. **No existe medición con un LLM real.** Los milisegundos son sobrecarga interna. ([06, 5.1](06_cap5_diseno_experimental.md))
10. **Hay identificadores desactualizados**: OWASP 2026, D3FEND y ATT&CK T1562.001. ([01, 2.4](01_cap2_estado_del_arte.md))
11. **Corregido: dos agentes usaban modelos retirados u obsoletos.** El escalamiento a Claude fallaba desde el 30 de noviembre de 2026. ([07, 5.11.5](07_cap5_multiarch_costos.md))
12. **Corregido: el estado de un incidente podía retroceder** de `mitigated` a `coalescing` por escrituras intercaladas. ([03, 3.1.2](03_cap3_fsm_coalescencia_memoria.md))
13. **Corregido: la política permitía bloquear direcciones locales de IPv6 y de enlace local**, como el enrutador. ([04, I1](04_cap3_invariantes_prompt_injection.md))

## Pendiente de validar

- Todas las mediciones son de macOS ARM64. Faltan Linux ARM64, Raspberry Pi y x86_64.
- Los parámetros de carga del modelo de costos son supuestos.
- El plazo de 60 s para H2 y el umbral de 2 % para H3b son propuestas; deben acordarse con el asesor antes de experimentar.
- Las referencias marcadas con **P** requieren cotejo.
