# Playbook: Fuerza Bruta y Credential Stuffing (SSH y Web)

**Taxonomía:** MITRE ATT&CK T1110 (Brute Force) / MITRE D3FEND D3-AL (Account Locking) & D3-ITF.

## Indicadores de riesgo
- Múltiples fallos de autenticación SSH (`Failed password`, `Invalid user`) desde una misma IP.
- Ráfagas de `401`/`403` en rutas de login o APIs de autenticación.

## Mejores prácticas defensivas
1. **Respuesta proporcional en capas:**
   - Para tráfico web detrás de Cloudflare: comenzar con `challenge_ip` (`managed_challenge`) o `rate_limit_ip` si hay ambigüedad de NAT compartido.
   - Si persiste o apunta a usuarios administrativos reales (`root`, `admin`), escalar a `temp_ban_ip` con TTL acotado (15–60 min).
2. **Protección anti-lockout:** Verificar siempre la allowlist inmutable (LAN / Tailscale) antes de emitir bloqueos.
3. **Remediación al owner:** Recomendar autenticación SSH solo por llave pública (`PasswordAuthentication no`) y 2FA en paneles web.
