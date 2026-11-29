---
name: nodemcu-wifi-inspector
description: Install, configure, and operate the Symfony 8.2 & PHP 8.5 NodeMCU & Host Security Center (PostgreSQL 16, pgAdmin, Redis, DDEV, Docker Compose, Leaflet Live Map, Smart-TV/China Anti-Spyware Shield, Tor/Privoxy + Playwright/Perplexity Header Rotator, and /_mcp server with 5h/7d/limitless token quotas).
---

# NodeMCU & Host Security Center Skill (Symfony 8.2 • PHP 8.5 • `/_mcp`)

Use this skill whenever the user wants to:
1. Run or manage the **Symfony 8.2 / PHP 8.5 Security Center** via `./start.sh`, `./install.sh`, `ddev start`, or `docker compose up -d`.
2. Inspect live packets (Wireshark DPI) across **NodeMCU v3.4 (`/dev/ttyUSB0`)**, **`eth0`**, or **`wlan0`** on the **Leaflet Live Map** (`http://localhost:5055`).
3. Block **Smart TV telemetry (Samsung ACR, LG, Roku)**, **Chinese spyware/IoT servers**, or custom URLs/APIs per device or globally.
4. Rotate **Tor + Privoxy Free VPN** circuits and **Perplexity / Playwright Headless Browser headers** on Linux, macOS, or Windows.
5. Manage users and **`/_mcp` tokens** (`5h`, `7d`, or `limitless` quotas) to control the security center from a smartphone or AI client.

---

## Quick Commands

### Initialize Database, Admin Account (from `.env`) & `_mcp` Tokens
```bash
php bin/console app:setup:init --no-interaction
```

### Start the Security Center (`http://localhost:5055`)
```bash
./start.sh
```

### Call `/_mcp` to Analyze Today's Traffic or Block a Spyware Domain
```bash
curl -s -X POST http://localhost:5055/_mcp \
  -H "Authorization: Bearer mcp_admin_limitless_85416b6eb60a8d0b" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"analyze_today","arguments":{}}}'
```
