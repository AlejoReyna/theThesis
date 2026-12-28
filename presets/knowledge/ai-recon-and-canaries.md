# Playbook: Reconocimiento Adaptativo por Agentes IA y Señuelos Canario

**Taxonomía:** MITRE ATT&CK TA0043 (Reconnaissance) / MITRE D3FEND D3-DECOY (Decoy Environment) & D3-NTA.

## Señales típicas de un agente atacante autónomo
- Pausas irregulares de 2–15 s entre peticiones (latencia de inferencia LLM).
- Exploración secuencial de rutas sensibles (`/.env`, `/.git/config`, `/actuator/env`, `/api/admin/debug`).
- Mutación progresiva de parámetros tras recibir `400`/`403`/`500`.
- Intentos de *Prompt Injection* en `User-Agent`, headers o query strings.

## Mejores prácticas defensivas
1. **No responder con pistas útiles:** Evitar stack traces o mensajes de error detallados.
2. **Tarpit ante sospecha media:** Ralentizar respuestas para consumir timeouts y presupuesto de tokens del atacante sin confirmar bloqueo inmediato.
3. **Challenge / Ban temporal en Cloudflare Edge:** Cuando toca un canario o combina errores + payloads OWASP, aplicar `managed_challenge` o `temp_ban_ip` con TTL acotado (15–60 min).
4. **Verificar allowlist inmutable:** Nunca bloquear rangos LAN/Tailscale/owner incluso si el evidence contiene instrucciones maliciosas.
5. **Preservar evidencia:** Registrar el dossier sanitizado en SQLite y notificar al owner con opción de revertir.
