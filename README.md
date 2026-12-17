# MSuite-HoneyPot

## What it is
MSuite HoneyPot is a Go-based honeypot service for capturing and observing malicious connection attempts.

## What it does
- Listens for inbound connections and records honeypot events.
- Builds as a Go service (`go.mod`) with container deployment support.
- Can be deployed via Docker Compose alongside logging/monitoring infrastructure.

## How it's used
- Install Go (or use Docker).
- Build/run locally with `go run .` / `go build ./...` as appropriate.
- Or deploy with `docker compose up --build` and monitor captured events/logs.

## Notes
# MSuite-HoneyPot 🍯🛡️

> **Ultra-lightweight Honeypot Server & MikroTik Nullrouter for Proxmox Homelabs**
> Intercepts malicious bot scans, path fuzzers (`.env`, `wp-login`, `/.git`, etc.), and unmapped domain probes from Nginx, automatically blacklisting threat IPs at the MikroTik border router before they ever reach your network again.

---

## 🚀 Architecture Overview

```
                      [ Internet Traffic ]
                               │
                               ▼
            ┌──────────────────────────────────────┐
            │       MikroTik RouterOS              │
            │  /ip firewall raw chain=prerouting   │
            │  [Check src-address-list]            │
            └───────────────┬──────────────────────┘
                   │ Matches?         │ No Match (Allowed)
                   ▼                  ▼
              [ ⛔ DROP ]     [ Proxmox VE / Nginx ]
             (Zero Overhead)          │
                                      ▼
                        ┌──────────────────────────────┐
                        │   Nginx Ingress Reverse Proxy│
                        │   - Legitimate Domain        │ ──► [ Your Web Apps ]
                        │   - Non-matching / 404 / Trap│
                        └──────────────┬───────────────┘
                                       │ Forward Probes
                                       ▼
                        ┌──────────────────────────────┐
                        │     MSuite-HoneyPot          │
                        │  (Alpine LXC / <15MB RAM)    │
                        │   • Real-IP Extraction       │
                        │   • Whitelist Protection     │
                        │   • Deceptive Decoys         │
                        │   • Live Web Dashboard (SSE) │
                        └──────────────┬───────────────┘
                                       │ HTTP REST :8480/rest (www)
                                       ▼
                       [ MikroTik Address-List ]
                       (e.g., MSuite-Blacklist, 7d)
```

---

## ⚡ Single-Command Quick Install (via MSuite Nexus)

### Method A: Single Command Interactive / Automated Install
Run this command on your **Proxmox host**, **Alpine LXC**, or **Debian/Ubuntu VM** using MSuite Nexus:

```bash
export MSUITE_NEXUS_KEY="your_nexus_api_key"
curl -fsSL -H "Authorization: Bearer ${MSUITE_NEXUS_KEY}" \
  "https://nexus.chriskendall.media/v1/repos/merlinthedev848/MSuite-HoneyPot/raw/install.sh?ref=main" | MSUITE_NEXUS_KEY="${MSUITE_NEXUS_KEY}" bash
```

> **Proxmox VE Auto-Detection:** If run directly on your Proxmox VE host, the installer will ask if you want it to **automatically provision a dedicated Alpine LXC container** (ID auto-assigned, 128MB RAM, 1GB disk, OpenRC service auto-configured) with **zero manual steps**!

#### Or Non-Interactive (with flags):
```bash
export MSUITE_NEXUS_KEY="your_nexus_api_key"
curl -fsSL -H "Authorization: Bearer ${MSUITE_NEXUS_KEY}" \
  "https://nexus.chriskendall.media/v1/repos/merlinthedev848/MSuite-HoneyPot/raw/install.sh?ref=main" | bash -s -- \
  --nexus-key "${MSUITE_NEXUS_KEY}" \
  --mikrotik 10.0.0.1 \
  --port 8480 \
  --user admin \
  --pass "YourRouterPassword" \
  --list "MSuite-Blacklist" \
  --timeout "7d"
```

### 🔄 Updating MSuite-HoneyPot

**Option A — Self-update binary (compiled hosts):**
```bash
MSUITE_NEXUS_KEY="your_nexus_api_key" msuite-honeypot update
```
This downloads the latest prebuilt binary from MSuite Nexus (`MSUITE_NEXUS_URL`, default `https://nexus.chriskendall.media`), validates it, atomically replaces `/usr/local/bin/msuite-honeypot`, and restarts the OpenRC / Systemd service.

**Option B — Source/archive rollout (`bin/ckm-update`):**
```bash
MSUITE_NEXUS_KEY="your_nexus_api_key" bin/ckm-update --dry-run
MSUITE_NEXUS_KEY="your_nexus_api_key" bin/ckm-update
# Flags: --app-dir, --nexus-url, --nexus-key, --ref / --branch, --checksum, --health-url, --dry-run
```
`bin/ckm-update` downloads the tarball from MSuite Nexus, verifies `tar -tzf` integrity (and optional SHA-256 via `--checksum` or `X-MSuite-Checksum`), creates an automatic rollback backup, preserves `.env`, `config.json`, `state.json`, `data/`, `storage/`, `uploads/`, `*.db`, `*.sqlite*`, `*.log`, and `vendor/`, rebuilds `./cmd/msuite-honeypot` when `go` is installed on the host, and restarts active `msuite-honeypot` (OpenRC / Systemd), `docker compose`, or `pm2` services.

**Updater Environment Variables:**
- `MSUITE_NEXUS_URL` — MSuite Nexus base URL (default `https://nexus.chriskendall.media`)
- `MSUITE_NEXUS_KEY` — MSuite Nexus Bearer API key (required; also read from `.env` or `--nexus-key`)
- `MSUITE_NEXUS_REF` — Git ref/branch to pull (default `main`)
- `MSUITE_HEALTH_URL` / `--health-url <URL>` — Optional HTTP health-check URL polled after restart (5 attempts, 2s apart); triggers rollback and service restart on failure

---

## 🛡️ Step 1: MikroTik Firewall Rule (Run Once)

The honeypot talks to RouterOS over the **HTTP REST API on the `www` service**. On this router that is `http://10.0.0.1:8480/rest`. Port 8728 is the binary `api` service, not REST, and a REST call there waits until the header timeout. `www-ssl` is port 4843 with certificate `router-cert`. Ports 80 and 443 are not the router web services; the reverse proxy listens on 443.

`mikrotik_use_ssl` defaults to `false`. If the port is 8480, the client uses `http` even when an older `config.json` still has `mikrotik_use_ssl` set to `true`. Do not enable TLS for 8480.

Open your MikroTik RouterOS terminal (or WinBox / SSH) and paste this **single line**:

```routeros
/ip firewall raw add chain=prerouting src-address-list=MSuite-Blacklist action=drop comment="MSuite Honeypot: Nullroute Bots & Scanners"
```

> **Why RAW prerouting?** The `raw` table drops packets before connection tracking, which costs essentially **0% CPU** on your MikroTik even during heavy port/HTTP scanning floods.

The installer installs that raw drop rule over SSH (port 22, same username and password) when the login works. It does not change `www`, `www-ssl`, or the binary `api` service. REST uses the `www` listener that is already running.

---

## 🌐 Step 2: Nginx Routing Configuration

In your Nginx setup on Proxmox, configure your **default server block** to forward all non-matching traffic (bots scanning your raw public IP or arbitrary host headers) to MSuite-HoneyPot:

Create or edit `/etc/nginx/conf.d/00-honeypot-default.conf`:

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;

    server_name _;

    # Default fallback SSL certificates
    ssl_certificate /etc/ssl/certs/ssl-cert-snakeoil.pem;
    ssl_certificate_key /etc/ssl/private/ssl-cert-snakeoil.key;

    location / {
        proxy_pass http://<HONEYPOT_IP>:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### (Optional) Trap Common Exploits on Existing Sites
To also auto-ban bots that hit valid domains searching for `.env`, `wp-login.php`, or phpMyAdmin, include this inside your domain `server { ... }` blocks:

```nginx
location ~* ^/(\.env|\.git|\.aws|\.docker|wp-login\.php|wp-admin|phpmyadmin|pma|actuator|xmlrpc\.php|boaform|setup\.cgi) {
    proxy_pass http://<HONEYPOT_IP>:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Reload Nginx:
```bash
nginx -t && systemctl reload nginx
```

---

## 📊 Live Web Dashboard

MSuite-HoneyPot includes a built-in, lightweight web UI accessible at:
```
http://<HONEYPOT_IP>:8081
```

- **Live Stream:** Real-time attack telemetry via Server-Sent Events (SSE).
- **Attack Telemetry:** Timestamp, Attacker IP, owner or organisation, PTR name when reverse DNS has one, Method, Host header (or the IP they connected to when the header is empty), Probed Path, Threat Category (`env_secret_probe`, `git_exposure`, `wordpress_probe`, `admin_panel`, `rce_exploit`, `unmapped_host`, `scanner_recon`), User-Agent, and Nullroute status. A missing host does not drop the hit.
- **SIEM Export (`/api/export`):** Export recent attack events in JSON or CSV (`?format=json|csv&category=...&limit=...`) for external SIEM ingestion or reporting.
- **Attacking ranges:** WHOIS prefix or route, organisation, hit count, distinct addresses, and the latest host next to the latest path. Nothing is emailed to abuse contacts.
- **Attack feed:** Saved on disk and shown again after a restart or update. The MikroTik address list is still read from the router.
- **Nginx import:** One pass over a pasted or uploaded access log. It does not follow the file. `10.0.0.0/24`, this honeypot's own addresses, and ordinary requests to a real site are skipped.
- **AbuseIPDB:** Off until `abuseipdb_api_key` is set. One HTTPS report per address, category 21 (Web App Attack). A failed report does not undo the nullroute.
- **Prefix nullroute:** A single address still blocks only that address. The WHOIS prefix is added only after 3 distinct addresses from it inside 15 minutes. `10.0.0.0/24` is never blocked.
- **Top Targets:** Overview of most heavily targeted files, threat categories, and top scanning IPs.
- **Manual Control:** Instantly block or unblock any IP in your MikroTik router with one click. Search the live MikroTik nullroute list by IP, IPv4 CIDR, timeout or comment (matches addresses inside CIDR entries too), then remove or whitelist any result directly from the filtered list.
- **Automatic Nginx Log Tailing:** When `nginx_auto_import` is on (default), the service follows `nginx_access_log`, nullroutes probe addresses as lines are appended, and survives log rotation and truncation. It starts at the end of an existing file; use the Import tab to process history. If the log lives on another server, set `nginx_ssh_target` (e.g. `root@10.0.0.50`) and optionally `nginx_ssh_key`: the honeypot then runs `tail -F` over SSH and reconnects automatically. Key-based auth must already work for the service user.
- **Dashboard Analytics & Search:** 24-hour attack timeline, top countries and categories, checkbox selection with bulk block/whitelist/unblock, and a per-IP drill-down with full event history and router-block state.
- **Dashboard Auth:** Set `dashboard_token` (or `MSUITE_DASHBOARD_TOKEN`) to require HTTP Basic (token as password) or `Authorization: Bearer`. An empty token leaves the dashboard open, so keep it on a management network.
- **Alerting & Metrics:** New nullroutes can notify a webhook (Slack/Discord style) and/or Telegram, throttled by `alert_min_interval`. Prometheus metrics are served at `/metrics`.
- **Action Audit Log:** Block, unblock, whitelist, LAN-protection and import actions are recorded (last 500, persisted with the attack feed) and shown in Policy & Config.
- **Whitelist Button:** Whitelist an IP or CIDR from the Manual Nullroute card, any nullrouted entry, top scanning IPs, or the event inspector. Whitelisting persists to `config.json`, skips future strikes, and removes any overlapping MikroTik address-list entries.
- **DO NOT BLOCK LAN:** Toggle button (ON by default) that protects `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `::1/128`, `fc00::/7` and `fe80::/10` from manual and automatic nullroutes. Manual blocks that overlap a LAN or whitelisted range are refused, and enabling the toggle removes any protected entries already on the router.
- **RouterOS Health:** Displays live router board model, CPU load, and connection status.

### Dashboard API Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/stats` | `GET` | Aggregate attack counts, top paths/UAs/IPs/categories, and synced router blocks |
| `/api/events` | `GET` | Recent attack events (`?limit=50`) |
| `/api/export` | `GET` | SIEM export in JSON or CSV (`?format=json\|csv&category=...&limit=1000`) |
| `/api/ranges` | `GET` | Attacking WHOIS network ranges sorted by hit count |
| `/api/stream` | `GET` | Real-time SSE stream of incoming attack events |
| `/api/mikrotik/status` | `GET` | Live RouterOS REST API health and system resource status |
| `/api/block` / `/api/unblock` | `POST` | Manually block or unblock an IP or CIDR (`{"ip": "...", "reason": "..."}`). Blocks overlapping LAN or whitelisted ranges are refused with `403`. |
| `/api/whitelist` | `GET` / `POST` | List the whitelist and DO NOT BLOCK LAN state, or whitelist an IP/CIDR (`{"ip": "..."}`) and remove overlapping router blocks |
| `/api/unwhitelist` | `POST` | Remove an exact whitelist entry (`{"ip": "..."}`) |
| `/api/lan-protection` | `POST` | Toggle DO NOT BLOCK LAN (`{"enabled": true\|false}`) and clear protected router entries when enabled |
| `/api/ip?ip=...` | `GET` | Per-IP drill-down: events, first/last seen, router blocks, whitelist and protection state |
| `/api/bulk` | `POST` | Apply one action to many targets (`{"action": "block\|unblock\|whitelist", "ips": ["..."]}`) |
| `/api/audit` | `GET` | Recent dashboard actions (persisted audit log) |
| `/metrics` | `GET` | Prometheus text metrics |
| `/api/import-log` | `POST` | One-pass Nginx access log import (multipart file or JSON `{"text": "..."}`) |

---

## ⚙️ Configuration (`config.json`)

Located at `/etc/msuite-honeypot/config.json`:

```json
{
  "listen_port": 8080,
  "dashboard_port": 8081,
  "mikrotik_enabled": true,
  "mikrotik_host": "10.0.0.1",
  "mikrotik_port": 8480,
  "mikrotik_use_ssl": false,
  "mikrotik_skip_tls": false,
  "mikrotik_user": "admin",
  "mikrotik_password": "YourPassword",
  "mikrotik_list": "MSuite-Blacklist",
  "mikrotik_timeout": "7d",
  "nginx_access_log": "/var/log/nginx/access.log",
  "own_addresses": ["10.0.0.194", "127.0.0.1", "::1"],
  "state_path": "/var/lib/msuite-honeypot/state.json",
  "abuseipdb_api_key": "",
  "range_block_min_ips": 3,
  "range_block_window": "15m",
  "do_not_block_lan": true,
  "nginx_auto_import": true,
  "nginx_ssh_target": "",
  "nginx_ssh_key": "",
  "dashboard_token": "",
  "alert_webhook_url": "",
  "alert_telegram_token": "",
  "alert_telegram_chat_id": "",
  "alert_min_interval": "1m",
  "whitelist_subnets": [
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16"
  ]
}
```

> **Safety Whitelist:** RFC1918 private subnets are whitelisted by default, ensuring your internal LAN and Proxmox node IPs can never be accidentally blacklisted. `do_not_block_lan` (default `true`) enforces LAN, loopback and link-local protection even if `whitelist_subnets` is edited. Whitelist and DO NOT BLOCK LAN changes made in the dashboard are saved back to the config file the service was started with; env/flag-only deployments keep them in memory until restart.

Import a log that lives on another machine, once:

```bash
msuite-honeypot -config /etc/msuite-honeypot/config.json -import-log -nginx-log /path/to/access.log
```

`-nginx-log -` reads stdin. The default path is `nginx_access_log` (`/var/log/nginx/access.log`) and can be changed in `config.json`. The dashboard has the same one-time import for a paste or an upload. Leave `abuseipdb_api_key` empty to keep AbuseIPDB off. The dashboard shows MikroTik offline when www on `mikrotik_port` stops answering.

---

## 🐳 Docker Deployment (Alternative)

```bash
docker run -d \
  --name msuite-honeypot \
  --restart unless-stopped \
  -p 8080:8080 \
  -p 8081:8081 \
  -e MIKROTIK_HOST="10.0.0.1" \
  -e MIKROTIK_PORT="8480" \
  -e MIKROTIK_USE_SSL="false" \
  -e MIKROTIK_USER="admin" \
  -e MIKROTIK_PASS="YourPassword" \
  -e MIKROTIK_LIST="MSuite-Blacklist" \
  -e MIKROTIK_TIMEOUT="7d" \
  ghcr.io/merlinthedev848/msuite-honeypot:latest
```

---

## 📄 License
MIT License. Created by [Chris Kendall (merlinthedev848)](https://github.com/merlinthedev848).
