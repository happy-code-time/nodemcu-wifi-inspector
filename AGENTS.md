# AGENTS.md — Operational Manual for AI Coding Agents

This file provides complete instructions for autonomous AI coding agents (Antigravity, Claude Code, Cursor, Codex, OpenDevin) working with **`nodemcu-wifi-inspector`**.

---

## 1. Project Overview & Architecture

`nodemcu-wifi-inspector` turns an inexpensive **NodeMCU v3.4 (ESP8266EX / ESP-12E, 4 MB Flash, CH340 USB-UART)** connected to a **Raspberry Pi, Linux laptop, or Docker server** into:
1. **Wi-Fi NAT Router & Signal Repeater** running [`esp_wifi_repeater`](https://github.com/martin-ger/esp_wifi_repeater) firmware (`160 MHz`, NAPT + Cisco-style packet ACL firewall + TCP PCAP server).
2. **Real-Time DPI Packet Inspector ("Mini-Wireshark")** parsing live PCAP streams (`port 8888`) for **DNS queries (`UDP 53`)**, **HTTPS TLS ClientHello SNI (`TCP 443`)**, **QUIC/HTTP3 (`UDP 443`)**, and **HTTP URLs / REST API calls (`TCP 80/8080`)**.
3. **Offline IP Geolocation & Interactive 3D Earth Globe** powered by `IP2LOCATION-LITE-DB11.BIN` (`IPv4` & `IPv6`), rendering live 3D arcs from the repeater to destination servers worldwide.
4. **Ultra-Fast O(1) Domain/Tracker Blocklist Engine (`blocklist_engine.py`)**:
   - Startup checksum verification of `blocklists/default_trackers.txt` and SQLite `WAL` (`mmap_size=64MB`) tables.
   - O(1) Python in-memory suffix set lookup (`< 0.002 ms` per check) + optional Docker `redis:7-alpine` cache.
   - Automatic permanent hardware ACL syncing (`AutoEnforceWatchdog`): whenever the NodeMCU boots or a client device accesses a banned domain/tracker/API, the resolved IP is pushed to the NodeMCU's hardware firewall (`acl from_sta IP <device_ip> <target_ip> deny_monitor`).
5. **Portable `.txt` and `.tar.gz` Backup / Restore System** for migrating rules and device profiles between hosts or Raspberry Pi units.

---

## 2. Quick Verification & Hardware Discovery (For Agents)

When asked to check, flash, or start this project, execute these steps:

### Step 2.1: Detect the NodeMCU USB-UART Interface
```bash
lsusb | grep -iE "1a86:7523|10c4:ea60|ch340|cp210"
ls -l /dev/ttyUSB*
```
* If `lsusb` does not list `1a86:7523` (CH340) or `10c4:ea60` (CP2102), inform the user that the Micro-USB cable may be power-only (missing `D+`/`D-` data lines).
* Ensure `/dev/ttyUSB0` is readable/writable without resetting DTR/RTS (`sudo chmod 666 /dev/ttyUSB0` or user in `dialout` group).
* **Important Serial Rule:** Always set `ser.dtr = False` and `ser.rts = False` before calling `ser.open()` in `pyserial`; otherwise Linux asserts DTR/RTS and reboots the ESP8266.

### Step 2.2: Flash Firmware (Only required once on a new board)
```bash
./.venv/bin/esptool --port /dev/ttyUSB0 write-flash -fs 4MB -ff 80m -fm dio \
  0x00000 firmware/0x00000.bin \
  0x02000 firmware/0x02000.bin
```

### Step 2.3: Install & Start the Application
**Native Linux / Raspberry Pi (Recommended when USB serial is attached):**
```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./start.sh
```
**Docker Compose (with Redis O(1) Cache):**
```bash
docker compose up -d --build
```
The web dashboard listens on **`http://localhost:5055`**.

---

## 3. Programmatic Control via REST API & CLI

Agents can interact with the running server on `http://localhost:5055` or use `repeater_control.py`:

| Task | Command / HTTP Endpoint |
| :--- | :--- |
| **Get full status, devices, 3D arcs & ACLs** | `GET http://localhost:5055/api/dashboard?device=all` |
| **Scan nearby 2.4 GHz Wi-Fi networks** | `POST http://localhost:5055/api/scan` or `./.venv/bin/python3 repeater_control.py scan` |
| **Configure Wi-Fi Repeater SSID/AP** | `POST http://localhost:5055/api/setup-repeater` (`{"ssid":"...","password":"...","ap_ssid":"...","ap_password":"..."}`) |
| **Block a domain/API for one device** | `POST http://localhost:5055/api/block-domain` (`{"device_ip":"192.168.4.2","domain":"tiktok.com"}`) |
| **Block/unblock an entire device** | `POST http://localhost:5055/api/toggle-device-block` (`{"device_ip":"192.168.4.2","block":true}`) |
| **Sync public tracker/malware feed** | `POST http://localhost:5055/api/blocklist/sync-feed` (`{"feed":"adguard_cname_trackers"}`) |
| **Export rules to `.txt`** | `GET http://localhost:5055/api/export/txt` |
| **Export full backup to `.tar.gz`** | `GET http://localhost:5055/api/export/targz` |
| **Import `.txt` or `.tar.gz` backup** | `POST http://localhost:5055/api/import` (multipart form `file=@backup.tar.gz`) |

---

## 4. Security & Repository Hygiene Rules

1. **Zero Personal Data:** Never commit real home Wi-Fi SSIDs, passwords, personal MAC addresses, or `traffic_history.db` / `*.pcap` dumps to Git.
2. **Skill Discovery:** See [`skills/nodemcu-wifi-inspector/SKILL.md`](skills/nodemcu-wifi-inspector/SKILL.md) for the packaged agent skill specification.
