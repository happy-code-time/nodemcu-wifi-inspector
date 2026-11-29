# 🛡️ NodeMCU & Host Security Center • Symfony 8.2, PHP 8.5, Leaflet DPI, Anti-Spyware & `/_mcp`

[![Symfony: 8.2](https://img.shields.io/badge/Symfony-8.2%20%2B%20UX%20Icons-00f5d4.svg)](https://symfony.com)
[![PHP: 8.5](https://img.shields.io/badge/PHP-8.5%20%2B%20Nginx-38bdf8.svg)](https://www.php.net)
[![Stack: PostgreSQL 16 + pgAdmin + Redis](https://img.shields.io/badge/Data-PostgreSQL%2016%20%7C%20Redis%20%7C%20pgAdmin-a855f7.svg)](https://www.postgresql.org)
[![Privacy: Tor + Privoxy + Playwright Rotator](https://img.shields.io/badge/Anonymizer-Tor%20%2B%20Privoxy%20%2B%20Header%20Rotator-f43f5e.svg)](https://github.com/happy-code-time/nodemcu-wifi-inspector)
[![AI Protocol: /_mcp JSON-RPC 2.0](https://img.shields.io/badge/AI%20Control-%2F__mcp%20(5h%20%7C%207d%20%7C%20Limitless)-10b981.svg)](https://github.com/happy-code-time/nodemcu-wifi-inspector)

An enterprise-grade **Anti-Tracker, Smart-TV Anti-Spyware (Samsung ACR / China Telemetry), Wireshark Deep Packet Inspection (DPI), and Anonymization Security Center** built on **Symfony 8.2, PHP 8.5, 100% Symfony Forms, Tailwind CSS, React 18, Hotwired Stimulus, Symfony UX Icons, PostgreSQL 16, pgAdmin 4, Redis 7, and DDEV / Docker Compose**.

Monitors and protects traffic across both a **$3 NodeMCU v3.4 (ESP8266 Wi-Fi NAT Repeater)** and your host machine's network interfaces (**`eth0` / `wlan0`**).

---

## 📸 Screenshots

### 1. Live Geolocation Map (Leaflet + 3D Globe), Smart-TV Anti-Spyware Radar & Wireshark DPI
![Security Center Dashboard](docs/screenshots/dashboard-globe-3d.svg)

### 2. O(1) Redis/PostgreSQL Tracker Cache, `/_mcp` Mobile Quotas & `.txt` / `.tar.gz` Backups
![O(1) Tracker Cache & Portable Backup System](docs/screenshots/firewall-tracker-cache.svg)

---

## ✨ Key Capabilities

1. **🗺️ First-View Interactive Leaflet Live Map (+ 3D Earth Globe):**
   * Visualizes every active network connection in real time using offline **`IP2LOCATION-LITE-DB11.BIN` (`IPv4` & `IPv6`)** binaries.
   * Color-coded polylines and markers show **Blocked Spyware/Smart TV/China Telemetry (Red)**, **REST API Calls (Purple)**, and **HTTPS/WWW Traffic (Cyan)**.
   * Click any marker on the Leaflet map to inspect the server IP, city, client device, and **block the domain/API for that device with one click**.
2. **📺 Anti-Spyware & Smart-TV Shield (Samsung ACR, LG, Xiaomi, Chinese Cloud Telemetry):**
   * Automatically intercepts and blocks Smart TV Automatic Content Recognition (`acr0.samsungcloudsolution.com`, `config.samsungads.com`) and unauthorized Chinese telemetry endpoints (`log.byteoversea.com`, `aliyuncs.com`, `miui.com`).
   * Includes a live **React 18 UX Privacy Radar** showing intercepted spyware attempts per category.
3. **🦈 Wireshark-Style DPI Inspector (`ROLE_ADMIN`) Across `nodemcu_wifi`, `eth0` & `wlan0`:**
   * Inspects live packets from the NodeMCU PCAP stream (`:8888`) and local host interfaces (`eth0`, `wlan0`).
   * Admin users (`ROLE_ADMIN`) see full URL paths, HTTP methods (`GET`/`POST`), request payload snippets, TLS `ClientHello` SNI hostnames, and daily website visit statistics grouped by device.
4. **🧅 Tor + Privoxy Free VPN & Perplexity/Playwright Dynamic Header Rotator:**
   * Cross-platform auto-installer (`Linux`, `macOS`, `Windows`) for **Tor (`socks5://127.0.0.1:9050`)** and **Privoxy (`http://127.0.0.1:8118`)**.
   * Dynamically rotates HTTP browser fingerprint headers (`User-Agent`, `Sec-CH-UA`, `Sec-GPC`, `DNT`) on every connection using **Perplexity AI Crawler / Playwright Stealth Headless Chromium / Tor Firefox ESR** profiles.
5. **🤖 Built-in `/_mcp` Server with Admin-Controlled Quotas (`5h`, `7d`, `null` = Limitless):**
   * Admin creates users via Symfony Forms and issues `/_mcp` tokens with **`5h` (5 hours)**, **`7d` (7 days)**, or **`null` (`limitless`)** quotas.
   * Control your entire home network from your smartphone AI assistant: request today's security analysis (`analyze_today`), block any domain/API (`block_domain`), cut off a device (`block_device`), rotate Tor/Playwright headers (`rotate_anonymizer`), or geolocate IPs (`lookup_ip2location`).
6. **📋 100% Standard Symfony 8.2 Forms:**
   * `LoginFormType`, `BlockRuleFormType`, `McpUserTokenFormType`, `AnonymizerConfigFormType`, and `RepeaterConfigFormType` with CSRF protection and validation.

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph Devices["📱 Monitored Devices & Interfaces"]
        TV["Samsung Smart TV (192.168.4.4)"]
        PH["Smartphone Wi-Fi (192.168.4.2)"]
        ETH["Linux/Mac/Win Host (eth0 / wlan0)"]
    end

    subgraph Hardware["🔌 NodeMCU v3.4 + Host NICs"]
        MCU["NodeMCU v3.4 NAT Repeater\n(/dev/ttyUSB0 + PCAP :8888 + ACL)"]
        NIC["Host Socket Sniffer\n(eth0 / wlan0)"]
    end

    subgraph SymfonyApp["🛡️ Symfony 8.2 & PHP 8.5 Security Center"]
        FORMS["100% Symfony Forms + Security"]
        GEO["Offline IP2Location DB11\n(IPv4 & IPv6 Binaries)"]
        ANON["Tor + Privoxy Free VPN\n+ Perplexity/Playwright Header Rotator"]
        MCP["Built-in /_mcp JSON-RPC 2.0 Server\n(Quotas: 5h | 7d | Limitless)"]
        UI["Tailwind + React 18 + Stimulus + UX Icons\n+ Leaflet Live Map & 3D Globe"]
    end

    subgraph Data["🗄️ Data & Cache Layer (.ddev / Docker Compose)"]
        PG[("PostgreSQL 16\n+ pgAdmin 4 (:5059)")]
        RD[("Redis 7 Alpine\nO(1) Blocklist Cache")]
    end

    Devices <--> Hardware
    Hardware <--> SymfonyApp
    SymfonyApp <--> PG
    SymfonyApp <--> RD
```

---

## 🚀 Quick Start (3 Ways to Run)

### 1. Initial `.env` Configuration
When running for the first time, `./install.sh` creates `.env` from `.env.example` and lets you set credentials for:
* **Security Center Admin:** `APP_ADMIN_USERNAME` & `APP_ADMIN_PASSWORD`
* **PostgreSQL 16:** `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`
* **pgAdmin 4:** `PGADMIN_DEFAULT_EMAIL` & `PGADMIN_DEFAULT_PASSWORD`

### 2. Mode A: Standalone / Raspberry Pi / Local Host (One Command)
```bash
git clone https://github.com/happy-code-time/nodemcu-wifi-inspector.git
cd nodemcu-wifi-inspector
./install.sh
```
* **Security Center UI:** [http://localhost:5055](http://localhost:5055)
* **Login Page:** [http://localhost:5055/login](http://localhost:5055/login)
* **AI MCP Server:** [http://localhost:5055/_mcp](http://localhost:5055/_mcp)

### 3. Mode B: DDEV Development Environment (`.ddev`)
```bash
./install.sh --ddev
# or directly:
ddev start
```
* **DDEV URL:** `https://nodemcu-wifi-inspector.ddev.site`

### 4. Mode C: Full Production Docker Compose (Nginx + PHP 8.5 + PostgreSQL 16 + pgAdmin + Redis + Tor/Privoxy)
```bash
./install.sh --docker
# or directly:
cp -n .env.example .env
docker compose up -d --build
```
* **Security Center UI:** `http://localhost:5055`
* **pgAdmin 4 Web Console:** `http://localhost:5059`

---

## 🤖 Controlling from Your Phone via `/_mcp` (Model Context Protocol)

Admin can generate tokens with **`5h`**, **`7d`**, or **`limitless` (`null`)** quotas in the **`/_mcp` tab**.

### Example 1: Ask AI for Today's Traffic & Spyware Analysis (`analyze_today`)
```bash
curl -s -X POST http://localhost:5055/_mcp \
  -H "Authorization: Bearer mcp_admin_limitless_85416b6eb60a8d0b" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "analyze_today",
      "arguments": {}
    }
  }'
```

### Example 2: Block a Spyware / Telemetry API for Your Smart TV (`block_domain`)
```bash
curl -s -X POST http://localhost:5055/_mcp \
  -H "Authorization: Bearer mcp_admin_limitless_85416b6eb60a8d0b" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "block_domain",
      "arguments": {
        "device_ip": "192.168.4.4",
        "domain": "acr0.samsungcloudsolution.com",
        "category": "SAMSUNG_ACR"
      }
    }
  }'
```

### Example 3: Rotate Tor + Privoxy + Perplexity/Playwright Browser Headers (`rotate_anonymizer`)
```bash
curl -s -X POST http://localhost:5055/_mcp \
  -H "Authorization: Bearer mcp_admin_limitless_85416b6eb60a8d0b" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
      "name": "rotate_anonymizer",
      "arguments": {
        "strategy": "perplexity_ai"
      }
    }
  }'
```

---

## 🤖 AI Coding Agents (`AGENTS.md` & `skills/`)

* **[`AGENTS.md`](AGENTS.md)** – Autonomous instructions for AI agents covering Symfony 8.2 / PHP 8.5 console commands, DDEV/Docker lifecycle, `/_mcp` tools, and NodeMCU hardware serial rules.
* **[`skills/nodemcu-wifi-inspector/SKILL.md`](skills/nodemcu-wifi-inspector/SKILL.md)** – Ready-to-load skill definition for Antigravity, Claude Code, Cursor, and Codex.
