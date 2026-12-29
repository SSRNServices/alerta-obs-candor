# Standalone Observium Alerta Stack (`alerta-obs`)

A **completely standalone, isolated Alerta + Postgres + Web UI + Observium CE bridge stack** dedicated exclusively to Observium (`https://obs.ssrnservices.in`).

It runs with **zero overlap** against the existing Cacti Alerta stack (`alerta-candor` on port `8085` / `https://alerta.ssrnservices.in`):

| Isolation Layer | `alerta-obs` (This Stack) | Existing Cacti Stack (`alerta-candor`) |
|---|---|---|
| Compose Project | `alerta-obs` | separate project |
| Docker Network | `alerta-obs-net` | separate network |
| Postgres Volume | `alerta_obs_pgdata` (DB: `alerta_obs`) | separate database |
| State Volume | `candor-obs-alerta-state` (`/data/state.json`) | N/A |
| Web UI Host Port | `127.0.0.1:8089` | `8085` |
| Prod Subdomain | `alerta-obs.ssrnservices.in` | `alerta.ssrnservices.in` |
| Notification Plugins | `reject,blackout` (Slack/WhatsApp/Telegram disabled) | production alerts enabled |

## Stack Architecture (4 Containers)

1. **`alerta-obs-postgres`** (`postgres:16-alpine`) — internal-only PostgreSQL database (`alerta_obs`), persisted in `alerta_obs_pgdata`, healthcheck via `pg_isready`.
2. **`alerta-obs-api`** (`alerta/alerta-web:latest`) — internal port `8080`, `AUTH_REQUIRED=True`, auto-seeds `ADMIN_USERS`, `ADMIN_PASSWORD`, and `ADMIN_KEY` (`ALERTA_API_KEY`) on first boot. Plugins restricted to `reject,blackout` (`SLACK_WEBHOOK_URL=""`).
3. **`alerta-obs-ui`** (`nginx:alpine`) — bound to `${ALERTA_BIND_ADDR:-127.0.0.1}:${ALERTA_UI_PORT:-8089}:80` using [nginx/default.conf](nginx/default.conf). Serves `/config.json` as `{"endpoint":"/api"}` so the SPA works with zero CORS or hardcoded `localhost:8080` errors on both `http://localhost:8089` and `https://alerta-obs.ssrnservices.in`.
4. **`candor-obs-alerta-bridge`** (built from `Dockerfile`) — polls Observium CE (`/api/v0/devices`, automatically falling back to authenticated `/devices/format=detail/` when Observium CE returns HTML instead of JSON) over HTTPS and pushes outages, recoveries, and heartbeats directly over `alerta-obs-net` to `http://alerta-obs-api:8080/api`. Also exposes `GET /healthz`, `GET /status`, `POST /sync`, and `POST /webhook/observium` on `127.0.0.1:8095`.

## Local Access & Login Credentials

Start the full isolated stack locally:

```bash
docker compose up -d --build
docker compose ps
```

- **Web UI:** <http://localhost:8089/alerts>
- **API Config Check:** <http://localhost:8089/api/config>
- **Bridge Health:** <http://localhost:8095/healthz>
- **Admin Login Email:** `admin@ssrnservices.in` (from `ALERTA_ADMIN_USER` in `.env`)
- **Admin Password:** read `ALERTA_ADMIN_PASSWORD` from your local `.env` file (never committed to git)
- **Pre-seeded API Key:** read `ALERTA_API_KEY` from `.env` (automatically shared between `alerta-obs-api` `ADMIN_KEY` and `candor-obs-alerta-bridge`)

To inspect your generated login password or API key locally:

```powershell
Select-String -Path .env -Pattern '^ALERTA_ADMIN_(USER|PASSWORD)=|^ALERTA_API_KEY='
```

```bash
grep -E '^(ALERTA_ADMIN_USER|ALERTA_ADMIN_PASSWORD|ALERTA_API_KEY)=' .env
```

## Monitored Observium Inventory

Designed for the 10 switches onboarded in Observium CE (`26.1.14545` at `https://obs.ssrnservices.in`):

| Switch Hostname | Platform |
|---|---|
| `10g-devla` | Huawei CloudEngine S5735-L-V2 |
| `balaji-internet` | Cisco WS-C2960G-24TC-L |
| `bersrai-cisco` | Cisco WS-C2960G-24TC-L |
| `candor-uttam-nagar-local` | Cisco WS-C2960S-24TS-L |
| `chaudhary-broadband-2` | Huawei S5735-L8T4X-A1 |
| `ghitorni-dlf` | Cisco WS-C2960G-24TC-L |
| `okhala-office` | Cisco WS-C3560X-24T-S |
| `okhala-office-l2` | Cisco WS-C2960G-24TC-L |
| `shree-balaji` | Cisco WS-C2960S-24TS-L |
| `vipin-garden` | Cisco WS-C2960S-24TS-L |

## Alert Schema & Deduplication Behavior

- **Initial Bootstrap (first run, no `/data/state.json`):** sends open `critical` `DeviceStatus` alerts for devices currently `status == 0` (e.g., `ghitorni-dlf`) and records healthy (`status == 1`) devices as baseline without spamming recoveries.
- **Deduplication & Retries:** persists state atomically to `/data/state.json` (named volume `candor-obs-alerta-state`). Restarts never re-fire duplicates. If Alerta fails transiently, state is not overwritten so the next poll retries automatically.
- **Transitions (`1 -> 0` / `0 -> 1`):** posts `origin` = real switch hostname, `resource` = `<hostname>:device-status`, `event` = `DeviceStatus`, `severity` = `critical`/`normal`, `value` = `DOWN (SNMP)` / `UP`, `tags` = Observium `location` (excluding `Unknown`/`N/A`/empty), and `attributes` (`sourcePoller`, `deviceId`, `hardware`, `os`, `observiumUrl`).
- **Heartbeat:** posts `origin: obs-alerta-bridge` (`timeout: 180`) to `/api/heartbeat` on every clean poll cycle; skipped on fetch/delivery failure so Alerta detects bridge outages.

## Production Deployment on `oracle-vm` (`/opt/alerta-obs`)

Completely isolated from `/opt/alerta-stack` (`alerta.ssrnservices.in` on `8085`).

### 1. Copy Project & Configure `.env`

```bash
scp -r alerta-obs <user>@<oracle-vm>:/opt/alerta-obs
ssh <user>@<oracle-vm>
cd /opt/alerta-obs
cp .env.example .env
chmod 600 .env
```

Generate strong secrets on the VM and set `OBSERVIUM_USER` / `OBSERVIUM_PASS` (recommended: read-only level-5 Observium user):

```bash
# Example secret generator
python3 -c 'import secrets; print("ALERTA_ADMIN_PASSWORD=ObsAlerta-" + secrets.token_hex(8)); print("ALERTA_DB_PASSWORD=" + secrets.token_hex(20)); print("ALERTA_SECRET_KEY=" + secrets.token_hex(32)); print("ALERTA_API_KEY=" + secrets.token_hex(20))'
nano .env
```

Confirm `.env` keeps:

```env
ALERTA_BIND_ADDR=127.0.0.1
ALERTA_UI_PORT=8089
ALERTA_DOMAIN=alerta-obs.ssrnservices.in
ALERTA_API_URL=http://alerta-obs-api:8080/api
ALERTA_PLUGINS=reject,blackout
OBSERVIUM_URL=https://obs.ssrnservices.in
```

### 2. Start the Stack

```bash
docker compose up -d --build
docker compose ps
docker logs -f candor-obs-alerta-bridge
```

### 3. Nginx Reverse Proxy + Certbot for `alerta-obs.ssrnservices.in`

Create a DNS `A` record pointing `alerta-obs.ssrnservices.in` → your `oracle-vm` public IP, then create `/etc/nginx/sites-available/alerta-obs.ssrnservices.in`:

```nginx
server {
    listen 80;
    server_name alerta-obs.ssrnservices.in;

    client_max_body_size 10m;

    location / {
        proxy_pass http://127.0.0.1:8089;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
```

Enable the site and issue TLS via Certbot:

```bash
sudo ln -s /etc/nginx/sites-available/alerta-obs.ssrnservices.in /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d alerta-obs.ssrnservices.in
```

> Do **not** modify `/etc/nginx/sites-available/alerta.ssrnservices.in` or `/opt/alerta-stack`.

### 4. Verify Production Stack

```bash
curl -fsS http://127.0.0.1:8089/api/config | head -c 300
curl -fsS https://alerta-obs.ssrnservices.in/api/config | head -c 300
curl -fsS http://127.0.0.1:8095/healthz
curl -fsS http://127.0.0.1:8095/status
```

## Optional Features

- **Uplink / Trunk Port Monitoring:** set `MONITOR_PORTS=true` with `PORT_INCLUDE_REGEX` / `PORT_IGNORE_REGEX` in `.env` (administratively down ports are ignored).
- **Read-Only MariaDB `alert_table` Sync:** set `MONITOR_ALERTS=true` and `OBSERVIUM_DB_ENABLED=true` with a `SELECT`-only DB user, and uncomment `observium_net` in `docker-compose.yml`.
- **Inbound Webhook (`POST /webhook/observium`):** send Observium JSON payloads to `http://127.0.0.1:8095/webhook/observium` (set `WEBHOOK_SECRET` in `.env` to enforce `X-Webhook-Secret` / `Authorization: Bearer`).
- **Enabling Notifications Later:** once validated, add your notification plugin(s) to `ALERTA_PLUGINS` and set their webhook env vars on `alerta-obs-api`, then `docker compose up -d alerta-obs-api`.

## Running Unit Tests Locally

```bash
pip install -r requirements-dev.txt
pytest -v
```
