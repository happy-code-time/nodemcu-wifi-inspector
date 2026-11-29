# 🌍 NodeMCU v3.4 • Wi-Fi Repeater, Wireshark DPI & 3D Globe Firewall

[![License: MIT](https://img.shields.io/badge/License-MIT-00f5d4.svg)](https://opensource.org/licenses/MIT)
[![Hardware: ESP8266 NodeMCU v3](https://img.shields.io/badge/Hardware-NodeMCU%20v3.4%20(ESP8266)-38bdf8.svg)](https://github.com/happy-code-time/nodemcu-wifi-inspector)
[![Platform: Raspberry Pi / Linux / Docker](https://img.shields.io/badge/Platform-Raspberry%20Pi%20%7C%20Linux%20%7C%20Docker-a855f7.svg)](https://github.com/happy-code-time/nodemcu-wifi-inspector)
[![Cache: O(1) Memory + Redis + SQLite WAL](https://img.shields.io/badge/Blocklist%20Cache-O(1)%20%3C0.002ms-10b981.svg)](https://github.com/happy-code-time/nodemcu-wifi-inspector)

Turn a **$3 NodeMCU v3.4 (ESP8266EX / ESP-12E)** connected to a **Raspberry Pi, Linux laptop, or Docker host** into a **Wi-Fi Signal Repeater (NAT Router)** with a **Live Wireshark Deep Packet Inspection (DPI) Dashboard**, an **Interactive 3D Earth Globe (`IP2Location DB11`)**, and an **Ultra-Fast `O(1)` Hardware ACL Firewall & Tracker Blocker**.

---

## 📸 Screenshots

### 1. Interactive 3D Earth Globe, Connected Devices & Per-Device URL/API Inspector
![3D Globe & Wireshark DPI Dashboard](docs/screenshots/dashboard-globe-3d.svg)

### 2. Ultra-Fast `O(1)` Tracker Database, Redis/SQLite WAL Cache & `.txt` / `.tar.gz` Backups
![O(1) Tracker Cache & Portable Backup System](docs/screenshots/firewall-tracker-cache.svg)

---

## ✨ Key Features

* **📡 Wi-Fi Signal Repeater (160 MHz NAT Router):**
  Powered by [`martin-ger/esp_wifi_repeater`](https://github.com/martin-ger/esp_wifi_repeater) firmware (`firmware/0x00000.bin` & `firmware/0x02000.bin`). Extends your existing 2.4 GHz Wi-Fi coverage to another part of your home or office while providing full NAPT routing, DHCP, and packet filtering.
* **🦈 Live "Mini-Wireshark" Deep Packet Inspection (DPI):**
  Streams live `PCAP` frames (`monitor on 8888`) from the NodeMCU and decodes in real time:
  * **DNS Queries (`UDP 53`)** – every domain queried by any connected client.
  * **HTTPS TLS SNI (`TCP 443`)** – extracts the exact domain from encrypted TLS `ClientHello` handshakes.
  * **HTTP URLs & REST API Endpoints (`TCP 80/8080`)** – captures full HTTP methods (`GET`, `POST`, `PUT`) and API paths (`/api/v1/...`, `/graphql`).
  * **QUIC / HTTP3 (`UDP 443`)** – correlates UDP streams with recent DNS resolutions.
* **🌍 Offline IP Geolocation & 3D Earth Globe (`IP2Location DB11`):**
  Resolves destination server IPs offline in microseconds using `IP2LOCATION-LITE-DB11.BIN` (`IPv4` & `IPv6`) into **Country, Flag, Region, City, Latitude, and Longitude**, drawing live 3D elevated arcs from your repeater to servers around the world.
* **🚫 Per-Device Domain/API Blocking & Automatic Hardware Bans:**
  * Block a specific website or API **only for one specific device** (e.g., block `tiktok.com` on `192.168.4.2` while keeping it open for `192.168.4.3`), or cut off an entire device from the internet with one click.
  * **Auto-Enforce Watchdog:** As soon as the NodeMCU is powered on or a client attempts to reach a banned tracker/domain, the engine pushes hardware Cisco-style `acl from_sta IP <device_ip> <target_ip> deny_monitor` rules directly to the microcontroller.
* **⚡ Raspberry Pi Ready (`O(1)` Memory + SQLite WAL + Optional Redis Docker Cache):**
  * On startup, verifies `blocklists/default_trackers.txt` via SHA-256 and warms up an in-memory `O(1)` suffix set (`< 0.002 ms` per lookup, `< 35 MB RAM`).
  * One-click downloader for public threat & tracker feeds (**AdGuard CNAME Trackers**, **Abuse.ch URLhaus Malware APIs**, **StevenBlack Hosts**).
* **💾 Portable `.txt` & `.tar.gz` Backup / Restore:**
  Export all device profiles, per-device ACL bans, and custom blocklists to a plain `.txt` file or a compressed `.tar.gz` bundle to migrate your setup to another Raspberry Pi or PC in seconds.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    subgraph Clients["📱 Connected Wi-Fi Clients"]
        C1["Smartphone (192.168.4.2)"]
        C2["Laptop (192.168.4.3)"]
        C3["Smart TV (192.168.4.4)"]
    end

    subgraph NodeMCU["🔌 NodeMCU v3.4 (ESP8266 @ 160MHz)"]
        AP["SoftAP + DHCP + NAT"]
        ACL["Hardware Firewall ACL\n(allow_monitor / deny_monitor)"]
        PCAP["Live PCAP Stream (:8888)\n& CLI Console (:7777 / ttyUSB0)"]
    end

    subgraph Host["🍓 Raspberry Pi / Linux / Docker Host"]
        DPI["Python DPI Sniffer\n(DNS + TLS SNI + HTTP/API)"]
        CACHE["O(1) FastBlocklistEngine\n(RAM Set + Redis + SQLite WAL)"]
        GEO["Offline IP2Location DB11\n(Country, City, Lat/Lon)"]
        UI["Flask Web UI & 3D Globe\n(http://localhost:5055)"]
    end

    Clients <-->|"2.4 GHz Wi-Fi"| AP
    AP <--> ACL
    ACL <-->|"Uplink Wi-Fi"| Internet(("🌐 Internet"))
    ACL -.->|"Mirrored Frames"| PCAP
    PCAP <-->|"USB Serial / TCP"| DPI
    DPI --> CACHE
    DPI --> GEO
    CACHE -.->|"Auto-Ban ACL Push"| ACL
    CACHE <--> UI
    GEO --> UI
```

---

## 🚀 Quick Start (Human Guide)

### Step 1: Flash the NodeMCU v3.4 Board (One-Time Setup)

Connect your NodeMCU v3.4 via a data-capable Micro-USB cable (`/dev/ttyUSB0`):

```bash
git clone https://github.com/happy-code-time/nodemcu-wifi-inspector.git
cd nodemcu-wifi-inspector

python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt

# Flash the rboot bootloader (0x00000) and esp_wifi_repeater firmware (0x02000)
./.venv/bin/esptool --port /dev/ttyUSB0 write-flash -fs 4MB -ff 80m -fm dio \
  0x00000 firmware/0x00000.bin \
  0x02000 firmware/0x02000.bin
```

### Step 2: Launch the Application (Native Linux / Raspberry Pi)

```bash
./start.sh
```

Open your browser at:
👉 **[http://localhost:5055](http://localhost:5055)**

### Step 3: Or Run with Docker Compose (with Redis `O(1)` Cache)

```bash
cp .env.example .env
docker compose up -d --build
```

---

## 🛠️ CLI & REST API Examples

### 1. Scan Nearby 2.4 GHz Wi-Fi Networks & Configure Repeater
```bash
# Scan via NodeMCU antenna
./.venv/bin/python3 repeater_control.py scan

# Configure uplink Wi-Fi and extended repeater AP (saved permanently to Flash)
./.venv/bin/python3 repeater_control.py setup \
  --ssid "Your_Home_WiFi" \
  --password "Your_Home_Password" \
  --ap-ssid "Home_Repeater_EXT" \
  --ap-password "Repeater_Password_123"
```

### 2. Block a Website or API for a Specific Device Only
```bash
# Via CLI:
./.venv/bin/python3 repeater_control.py block --device 192.168.4.2 --domain tiktok.com

# Via REST API:
curl -X POST http://localhost:5055/api/block-domain \
  -H "Content-Type: application/json" \
  -d '{"device_ip": "192.168.4.2", "domain": "analytics.tiktok.com"}'
```

### 3. Sync Public Tracker & Malware Databases into `O(1)` Cache
```bash
# Feeds: "adguard_cname_trackers", "urlhaus_malware", "stevenblack_hosts"
curl -X POST http://localhost:5055/api/blocklist/sync-feed \
  -H "Content-Type: application/json" \
  -d '{"feed": "adguard_cname_trackers"}'
```

### 4. Export & Restore Portable Backups (`.txt` / `.tar.gz`)
```bash
# Download plain-text rules backup
curl -s http://localhost:5055/api/export/txt -o my-blocklist-rules.txt

# Download full .tar.gz archive (devices + rules + tracker DB)
curl -s http://localhost:5055/api/export/targz -o nodemcu-backup.tar.gz

# Restore backup on another Raspberry Pi or laptop
curl -X POST http://localhost:5055/api/import -F "file=@nodemcu-backup.tar.gz"
```

---

## 🤖 AI Agent Support (`AGENTS.md` & `skills/`)

This repository is built AI-First and includes complete self-documentation for autonomous coding agents:
* **[`AGENTS.md`](AGENTS.md)** – Hardware discovery rules (`1a86:7523` CH340, non-resetting `dtr=False/rts=False` serial handling), flashing instructions, and API specification.
* **[`skills/nodemcu-wifi-inspector/SKILL.md`](skills/nodemcu-wifi-inspector/SKILL.md)** – Turnkey skill definition ready to be loaded by Antigravity, Claude Code, Cursor, or Codex.

---

## 📜 Credits & License

* ESP8266 NAT Router firmware based on [`martin-ger/esp_wifi_repeater`](https://github.com/martin-ger/esp_wifi_repeater) (MIT License).
* Geolocation powered by [IP2Location LITE DB11](https://lite.ip2location.com).
* Released under the **MIT License**.
