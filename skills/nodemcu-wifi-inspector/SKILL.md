---
name: nodemcu-wifi-inspector
description: Flash, configure, and operate the NodeMCU v3.4 (ESP8266) Wi-Fi NAT Repeater, Real-Time Wireshark DPI Sniffer, O(1) Tracker/API Firewall ACL Blocker, IP2Location 3D Earth Globe UI, and .txt/.tar.gz backup system on Linux, Raspberry Pi, or Docker.
---

# NodeMCU Wi-Fi Inspector Skill

Use this skill whenever the user wants to:
1. Flash or configure a **NodeMCU v3.4 (ESP8266)** as a Wi-Fi NAT Repeater and Firewall.
2. Start or manage the **NodeMCU Wi-Fi Inspector Web UI (`http://localhost:5055`)** with the 3D Earth Globe and IP2Location geolocation.
3. Monitor which connected client devices (`192.168.4.x`) visit which websites, domains, or REST API endpoints.
4. Block or unblock specific websites/APIs/trackers for a single device or globally, sync open-source tracker databases into the O(1) cache, or export/import `.txt` and `.tar.gz` backups.

---

## 1. Environment & Hardware Verification

1. Verify that `/dev/ttyUSB0` is present (`lsusb | grep 1a86:7523`).
2. Ensure permissions allow non-root serial access:
   ```bash
   sudo chmod 666 /dev/ttyUSB0 2>/dev/null || true
   ```
3. Never open `/dev/ttyUSB0` with default DTR/RTS asserted unless you intend to reboot the ESP8266. Both `app.py` and `repeater_control.py` set `ser.dtr = False` and `ser.rts = False` before opening the port.

---

## 2. Launching the Application

### Option A: Native Python (Raspberry Pi / Linux Host)
```bash
./start.sh
```

### Option B: Docker Compose (with Redis O(1) Cache)
```bash
docker compose up -d --build
```

---

## 3. Common Operations

### Scan 2.4 GHz Wi-Fi Networks via NodeMCU Antenna
```bash
./.venv/bin/python3 repeater_control.py scan
```

### Configure Wi-Fi Repeater Uplink & Extended AP
```bash
./.venv/bin/python3 repeater_control.py setup \
  --ssid "HOME_WIFI_SSID" \
  --password "HOME_WIFI_PASSWORD" \
  --ap-ssid "Extended_WiFi_AP" \
  --ap-password "EXTENDED_AP_PASSWORD"
```

### Block a Domain or API for a Specific Device
```bash
curl -s -X POST http://localhost:5055/api/block-domain \
  -H "Content-Type: application/json" \
  -d '{"device_ip": "192.168.4.2", "domain": "analytics.tiktok.com"}'
```

### Sync Global Tracker & Malware Feeds into O(1) Cache
Available feeds: `adguard_cname_trackers`, `urlhaus_malware`, `stevenblack_hosts`.
```bash
curl -s -X POST http://localhost:5055/api/blocklist/sync-feed \
  -H "Content-Type: application/json" \
  -d '{"feed": "adguard_cname_trackers"}'
```

### Export & Restore Portable Backups (`.txt` and `.tar.gz`)
```bash
# Export text rules
curl -s http://localhost:5055/api/export/txt -o nodemcu-rules.txt

# Export full .tar.gz archive
curl -s http://localhost:5055/api/export/targz -o nodemcu-backup.tar.gz

# Restore backup on another Raspberry Pi or PC
curl -s -X POST http://localhost:5055/api/import -F "file=@nodemcu-backup.tar.gz"
```
