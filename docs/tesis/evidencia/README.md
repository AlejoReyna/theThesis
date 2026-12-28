# Evidencia de las afirmaciones sobre el código

Las sondas ejecutan los *crates* reales del repositorio y no modifican su código. Son un paquete independiente del *workspace* principal.

## Reproducir

Desde la raíz del repositorio:

```bash
CARGO_TARGET_DIR=target/sondas cargo build --release --manifest-path docs/tesis/evidencia/sondas/Cargo.toml
```

```bash
./target/sondas/release/p01_p12
```

```bash
./target/sondas/release/d1_d3
```

```bash
./target/sondas/release/p13_p14 presets/detectors
```

Salidas obtenidas el 25 de diciembre de 2026:

- [resultados_sondas_antes.txt](resultados_sondas_antes.txt): versión auditada.
- [resultados_sondas.txt](resultados_sondas.txt): después de las correcciones.

El repositorio aún no tiene historial de git, así que [correcciones.diff](correcciones.diff) conserva el cambio. Para repetir la salida anterior, en una **copia** del repositorio:

```bash
patch -R -E -p1 < docs/tesis/evidencia/correcciones.diff
```

## Pruebas automatizadas de las correcciones

| Corrección | Pruebas |
| :--- | :--- |
| Falsificación de IP (P6) | `client_ip::tests`, y casos nuevos en `wazuh`, `http_log` y `honeypot` |
| IP ajena al incidente (P1, P4) | `capability_token_only_reaches_the_incident_source`, `e2e_mcp_broker` |
| Contención sin LLM | `dispatcher::tests`, `e2e_fallback` |
| Direcciones protegidas (P2) | `protected_addresses_are_denied_in_every_notation`, `special_purpose_addresses_stay_protected_with_an_empty_allowlist` |
| Estado persistido (P8) | `stale_reader_cannot_move_a_mitigated_incident_back`, `forbidden_moves_and_terminal_incidents_stay_unchanged`, `concurrent_writers_on_one_file_lose_no_update` |
| Modelos vigentes | `shipped_agents_use_no_retired_model`, y tres casos en `llm_api::tests` contra servidores simulados |
| Agente inexistente (P13) | `rejects_rules_that_dispatch_to_a_missing_agent`, `e2e_fallback` |

El *workspace* pasó de 40 a 68 pruebas, todas correctas. El *benchmark* de 300 filas se repitió después de las correcciones: todas sus columnas deterministas coinciden con el CSV original. Solo cambian latencias y memoria, que dependen de la corrida, y no se sustituyó el archivo publicado.

## Índice

| Sonda | Pregunta | Resultado |
| :--- | :--- | :--- |
| P1 | ¿El token impide bloquear una IP ajena al incidente? | Antes no; **ahora sí** |
| P2 | ¿La *allowlist* cubre formas IPv6 mapeadas y de enlace local? | Antes no; **ahora sí** |
| P3 | ¿La cuota limita `submit_verdict`? | No |
| P4 | ¿Los intentos rechazados consumen la cuota? | Antes sí, y la contención legítima fallaba con `max_actions = 3`. **Ahora los de IP ajena no la consumen** y la contención se ejecuta |
| P5 | ¿`actuatord` respeta el modo de autonomía? | No |
| P6 | ¿El `User-Agent` puede alterar `client_ip`? | Antes sí; **ahora no** |
| P7 | ¿Qué secretos no se redactan? | JSON, AWS, Google, JWT, `github_pat_`, `access_token` |
| P8 | ¿Puede retroceder el estado persistido? | Antes sí: `mitigated` → `coalescing`. **Ahora no** |
| P9 | ¿Cuándo se cumple "1 incidente, 1 despacho"? | Dentro del *cooldown*, sin reinicio y con lugar en la cola |
| P10 | ¿Las ventanas tienen cota dura de memoria? | No |
| P11 | ¿Se eliminan los *cooldowns* vencidos? | No mientras haya ≤ 4,096 ventanas |
| P12 | ¿Cuánto ocupa la caché de deduplicación llena? | 2.3 a 64.6 MiB según la URI |
| P13 | ¿Todos los agentes referidos por las reglas existen? | Antes faltaba `host-responder`; **ahora sí**, y la configuración se rechaza si falta uno |
| P14 | ¿Una IP genera un solo incidente? | No: 5, uno por regla activada |
| D1 | ¿La deduplicación retrasa umbrales por conteo? | Sí: 10.5 s en lugar de 0.5 s |
| D2 | ¿Un error del notificador impide el despacho? | Sí |
| D3 | ¿Qué rechazos quedan en `audit_log`? | Los de `PolicyEngine` y, **ahora**, los de IP ajena; no los de TTL, herramienta o token inválido |

[medir_reposo_macos.sh](medir_reposo_macos.sh) produjo las cifras de memoria en reposo del capítulo 5. Uso: `medir_reposo_macos.sh <binario> <instancias> <segundos> <puerto_base>`, con ruta absoluta al binario.

## Límites

- P2 comprueba la decisión de política, no el efecto en una red real.
- P8 usa ahora las operaciones que reemplazaron a `upsert_incident`, y comprueba además que la copia obsoleta no puede reescribirse. La versión anterior de la sonda está en `correcciones.diff`.
- P5 supone que quien envía la orden ya posee el secreto IPC.
- P10 mide 1 clave llena y extrapola a 4,096.
- Todo se ejecutó en macOS ARM64.
