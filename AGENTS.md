# AGENTS.md — AI Agent Operational Guide (Symfony 8.2 • PHP 8.5 • PostgreSQL • Redis • `/_mcp`)

This document instructs autonomous AI coding agents (Antigravity, Claude Code, Cursor, Codex) on how to install, configure, and operate the **NodeMCU & Host Security Center**.

---

## 1. Technology Stack

* **Backend Framework:** Symfony 8.2 on **PHP 8.5** (`composer.json`), 100% Symfony Forms (`src/Form/*FormType.php`), Symfony Security (`LoginFormAuthenticator`).
* **Frontend Stack:** Tailwind CSS + **React 18** (`symfony/ux-react`) + **Hotwired Stimulus** (`symfony/stimulus-bundle`) + **Symfony UX Icons** (`symfony/ux-icons`) + **Leaflet.js** (First-View Geolocation Threat Map) + HTML5 3D Earth Globe.
* **Databases & Cache:** **PostgreSQL 16** (port `5439` / DDEV `db`) + **pgAdmin 4** (port `5059`) + **Redis 7 Alpine** (`O(1)` domain cache) + automatic SQLite WAL fallback.
* **Geolocation:** Offline `IP2Location` binary lookup (`ip2location/ip2location-php`) using `/var/www/html/ip2location/v4/IP2LOCATION-LITE-DB11.BIN` and IPv6 `DB11.IPV6.BIN`.
* **Anonymizer Layer:** Cross-platform **Tor (`socks5://127.0.0.1:9050`) + Privoxy (`http://127.0.0.1:8118`)** Free VPN + Per-Connection **Perplexity / Playwright Headless Browser Header Rotator**.
* **Built-in MCP Server (`/_mcp`):** JSON-RPC 2.0 endpoint (`src/Controller/McpServerController.php`) with token quotas (`5h`, `7d`, or `null` = `limitless`).

---

## 2. Installation & Startup Commands for Agents

### Step 1: Initialize `.env`, PostgreSQL 16, Admin User & Default `_mcp` Tokens
```bash
cp -n .env.example .env
COMPOSER_HOME=/tmp/composer-clean composer install --no-interaction --optimize-autoloader
php bin/console app:setup:init --no-interaction
```

### Step 2: Start in Standalone Mode, DDEV, or Production Docker Compose
* **Standalone / Quick Start (`http://localhost:5055`):**
  ```bash
  ./start.sh
  ```
* **DDEV Container Stack (`https://nodemcu-wifi-inspector.ddev.site`):**
  ```bash
  ./install.sh --ddev
  ```
* **Production Docker Compose (`http://localhost:5055`, pgAdmin `http://localhost:5059`):**
  ```bash
  ./install.sh --docker
  ```

---

## 3. Built-in `/_mcp` Tools Reference

Send `POST /_mcp` with header `Authorization: Bearer <TOKEN_KEY>` and JSON-RPC 2.0 payload:

1. `analyze_today`: Returns today's total connections, blocked spyware/Samsung Smart TV ACR/China telemetry attempts, and per-device website visit breakdown.
2. `block_domain`: Arguments `{"device_ip": "192.168.4.4", "domain": "acr0.samsungcloudsolution.com", "category": "SAMSUNG_ACR"}`.
3. `block_device`: Arguments `{"device_ip": "192.168.4.4", "block": true}`.
4. `list_devices`: Lists all devices discovered on `nodemcu_wifi`, `eth0`, and `wlan0`.
5. `rotate_anonymizer`: Arguments `{"strategy": "perplexity_ai"}` (or `playwright_stealth`, `tor_firefox_esr`, `ios_safari_private`).
6. `lookup_ip2location`: Arguments `{"ip": "203.246.84.12"}`.
