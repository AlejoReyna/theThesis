# Despliegue de Daredevil en Raspberry Pi + Cloudflare Tunnel

## 1. Generar configuración inicial
Desde tu Mac o en la Raspberry Pi:
```bash
daredevil init --output-dir ./config --mode guarded --cloudflare-zone TU_ZONE_ID
cp ./config/.env.example ./.env
```
Edita `.env` con tus tokens reales (`CLOUDFLARE_API_TOKEN`, `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) y revisa `config/policies.yaml` para confirmar que tu IP/LAN/Tailscale estén dentro de `immutable_allowlist`.

### Permisos mínimos recomendados del API Token de Cloudflare
- **Zone → Firewall Services → Edit** (solo para la zona que quieres proteger).

## 2. Conectar rutas canario desde Cloudflare Tunnel (`cloudflared`)
En la configuración de ingress de tu túnel en la Raspberry Pi, enruta las rutas trampa hacia el honeypot local de Daredevil (`http://127.0.0.1:8787`) antes del catch-all de tus apps:

```yaml
ingress:
  - hostname: tudominio.com
    path: ^/(\.env|\.git/config|wp-login\.php|api/admin/debug|actuator/env)$
    service: http://127.0.0.1:8787
  - hostname: tudominio.com
    service: http://127.0.0.1:3000
  - service: http_status:404
```

De esta forma cualquier agente IA que busque `/.env` o rutas de depuración cae directamente en Daredevil recibiendo `CF-Connecting-IP` real y *tarpit*.

## 3. Compilar imagen multi-arquitectura desde Mac Apple Silicon
```bash
docker buildx build --platform linux/arm64 -t daredevil:arm64 --target daredevil --load .
```

## 4. Ejecutar en Raspberry Pi (modo endurecido)
```bash
docker compose up -d
```

## 5. (Opcional) Activar plano de ejecución separado (`daredevil-actuatord`)
Para acciones de host (`nftables` sobre SSH/egress o aislamiento Docker) sin dar permisos de `root` al monitor ni a los LLMs:
1. Genera un secreto aleatorio largo para `DAREDEVIL_IPC_SECRET`.
2. Arranca `daredevil-actuatord --socket /run/daredevil-actuatord.sock --policies /etc/daredevil/policies.yaml` con `CAP_NET_ADMIN` únicamente sobre ese binario mínimo.
3. Habilita `actuators.actuatord.enabled: true` en `config/daredevil.yaml`.
