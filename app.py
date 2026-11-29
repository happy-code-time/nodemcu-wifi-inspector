#!/usr/bin/env python3
"""
NodeMCU v3.4 Wi-Fi Repeater + Mini-Wireshark DPI + Firewall ACL + IP2Location 3D Globe UI
Ultra-lightweight edition for Raspberry Pi, Linux laptops/desktops, and Docker (SQLite WAL + O(1) RAM / Redis Cache).
"""

import datetime
import io
import json
import os
import re
import socket
import sqlite3
import struct
import threading
import time
from functools import lru_cache
from flask import Flask, Response, jsonify, render_template, request, send_file
import serial

try:
    import IP2Location
except ImportError:
    IP2Location = None

from blocklist_engine import FastBlocklistEngine, PUBLIC_FEEDS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("INSPECTOR_DB_PATH", os.path.join(BASE_DIR, "traffic_history.db"))
IPV4_BIN = os.environ.get("IP2LOCATION_IPV4_BIN", "/var/www/html/ip2location/v4/IP2LOCATION-LITE-DB11.BIN")
IPV6_BIN = os.environ.get("IP2LOCATION_IPV6_BIN", "/var/www/html/ip2location/v6/IP2LOCATION-LITE-DB11.IPV6.BIN")
REDIS_URL = os.environ.get("REDIS_URL", "")
SERIAL_PORT = os.environ.get("NODEMCU_SERIAL_PORT", "/dev/ttyUSB0")
TCP_HOST = os.environ.get("NODEMCU_TCP_HOST", "")

HOME_LAT = float(os.environ.get("INSPECTOR_HOME_LAT", "52.2297"))
HOME_LON = float(os.environ.get("INSPECTOR_HOME_LON", "21.0122"))

app = Flask(__name__)

# ---------------------------------------------------------------------------
# 1. Geolokalizacja IP2Location (Offline Binary DB11 + Fallback)
# ---------------------------------------------------------------------------
ip2loc_v4 = IP2Location.IP2Location(IPV4_BIN) if (IP2Location and os.path.exists(IPV4_BIN)) else None
ip2loc_v6 = IP2Location.IP2Location(IPV6_BIN) if (IP2Location and os.path.exists(IPV6_BIN)) else None


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2 or code == "-":
        return "🌐"
    code = code.upper()
    return chr(ord(code[0]) + 127397) + chr(ord(code[1]) + 127397)


def is_private_ip(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return False
        if parts[0] in (10, 127) or parts[0] >= 224:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
    except Exception:
        return True
    return False


@lru_cache(maxsize=8192)
def geolocate_ip(ip: str) -> dict:
    if not ip or is_private_ip(ip):
        return {
            "ip": ip,
            "country_code": "LAN",
            "country": "Local Network (LAN)",
            "region": "Home",
            "city": "NodeMCU Repeater",
            "lat": HOME_LAT,
            "lon": HOME_LON,
            "flag": "🏠",
            "timezone": "+01:00",
            "is_private": True,
        }
    try:
        db = ip2loc_v6 if ":" in ip else ip2loc_v4
        if db is None:
            raise RuntimeError("IP2Location DB11 binary not loaded")
        rec = db.get_all(ip)
        cc = rec.country_short if rec and rec.country_short and rec.country_short != "-" else "UN"
        lat = float(rec.latitude) if rec and rec.latitude else 0.0
        lon = float(rec.longitude) if rec and rec.longitude else 0.0
        return {
            "ip": ip,
            "country_code": cc,
            "country": rec.country_long if rec and rec.country_long != "-" else "Unknown",
            "region": rec.region if rec and rec.region != "-" else "",
            "city": rec.city if rec and rec.city != "-" else "",
            "lat": round(lat, 4),
            "lon": round(lon, 4),
            "flag": country_code_to_flag(cc),
            "timezone": rec.timezone if rec and rec.timezone != "-" else "",
            "is_private": False,
        }
    except Exception:
        return {
            "ip": ip,
            "country_code": "UN",
            "country": "Unknown",
            "region": "",
            "city": "",
            "lat": 0.0,
            "lon": 0.0,
            "flag": "🌐",
            "timezone": "",
            "is_private": False,
        }


# ---------------------------------------------------------------------------
# 2. Baza danych SQLite WAL + Silnik FastBlocklistEngine O(1)
# ---------------------------------------------------------------------------
db_lock = threading.Lock()
blocklist_engine = FastBlocklistEngine(DB_PATH, BASE_DIR, redis_url=REDIS_URL)


def get_db_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db():
    with db_lock, get_db_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                mac TEXT,
                alias TEXT,
                first_seen TEXT,
                last_seen TEXT,
                is_blocked INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                device_ip TEXT,
                device_mac TEXT,
                protocol TEXT,
                category TEXT,
                domain TEXT,
                url TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                country_code TEXT,
                country TEXT,
                city TEXT,
                flag TEXT,
                lat REAL,
                lon REAL,
                action TEXT DEFAULT 'ALLOWED'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS block_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT,
                device_ip TEXT,
                rule_type TEXT,
                domain TEXT,
                resolved_ips TEXT,
                active INTEGER DEFAULT 1
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_conn_device ON connections(device_ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_conn_domain ON connections(domain)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_conn_time ON connections(id DESC)")
        conn.commit()

    # Weryfikacja startowa i rozgrzanie cache O(1)
    blocklist_engine.startup_verify_and_warm_cache()


# ---------------------------------------------------------------------------
# 3. Sterownik płytki NodeMCU v3.4 + Auto-Enforce Watchdog
# ---------------------------------------------------------------------------
class NodeMCUController:
    def __init__(self, serial_port=SERIAL_PORT, baudrate=115200, tcp_host=TCP_HOST):
        self.serial_port = serial_port
        self.baudrate = baudrate
        self.tcp_host = tcp_host or None
        self.tcp_port = 7777
        self.lock = threading.Lock()
        self.last_status = {}
        self.last_status_time = 0
        self.pushed_acl_ips = set()

    def send_commands(self, commands, wait_per_cmd=0.32):
        outputs = []
        with self.lock:
            if self.tcp_host:
                try:
                    with socket.create_connection((self.tcp_host, self.tcp_port), timeout=3) as sock:
                        sock.settimeout(0.8)
                        for cmd in commands:
                            sock.sendall((cmd + "\r\n").encode("utf-8"))
                            time.sleep(wait_per_cmd)
                            chunks = []
                            while True:
                                try:
                                    data = sock.recv(4096)
                                    if not data:
                                        break
                                    chunks.append(data.decode("utf-8", errors="replace"))
                                except socket.timeout:
                                    break
                            outputs.append((cmd, "".join(chunks)))
                    return outputs
                except Exception:
                    pass

            if not os.path.exists(self.serial_port):
                return [(cmd, "ERROR: Serial port not connected") for cmd in commands]

            ser = serial.Serial()
            ser.port = self.serial_port
            ser.baudrate = self.baudrate
            ser.timeout = 0.4
            ser.dtr = False
            ser.rts = False
            ser.open()
            try:
                ser.reset_input_buffer()
                ser.write(b"\r\n")
                time.sleep(0.08)
                ser.reset_input_buffer()
                for cmd in commands:
                    ser.write((cmd + "\r\n").encode("utf-8"))
                    time.sleep(wait_per_cmd)
                    out = ser.read(16384).decode("utf-8", errors="replace")
                    outputs.append((cmd, out))
            finally:
                ser.close()
        return outputs

    def fetch_board_status(self, force=False):
        if not force and (time.time() - self.last_status_time < 3.0) and self.last_status:
            return self.last_status

        res = dict(self.send_commands(["show", "show stats", "show dhcp", "show acl"], wait_per_cmd=0.28))
        show_txt = res.get("show", "")
        stats_txt = res.get("show stats", "")
        dhcp_txt = res.get("show dhcp", "")
        acl_txt = res.get("show acl", "")

        info = {
            "connected_usb": os.path.exists(self.serial_port),
            "serial_port": self.serial_port,
            "version": "V2.2.19",
            "sta_ssid": "",
            "ap_ssid": "MyAP",
            "ap_ip": "192.168.4.1",
            "sta_ip": "",
            "sta_connected": False,
            "sta_mac": "",
            "ap_mac": "",
            "clock_speed": 160,
            "uptime": "0:00:00",
            "kib_in": 0,
            "kib_out": 0,
            "packets_in": 0,
            "packets_out": 0,
            "vdd": "3.3 V",
            "free_mem": 35768,
            "stations_count": 0,
            "dhcp_leases": [],
            "acl_denied": 0,
            "acl_allowed": 0,
            "acl_raw": acl_txt.strip(),
        }

        m = re.search(r"STA:\s*SSID:(.*?)\s+PW:", show_txt)
        if m:
            info["sta_ssid"] = m.group(1).strip()
        m = re.search(r"AP:\s*SSID:(.*?)\s+PW:.*?IP:([0-9.]+)", show_txt)
        if m:
            info["ap_ssid"] = m.group(1).strip()
            info["ap_ip"] = m.group(2).strip()
        m = re.search(r"Clock speed:\s*(\d+)", show_txt)
        if m:
            info["clock_speed"] = int(m.group(1))

        m = re.search(r"System uptime:\s*([0-9:]+)", stats_txt)
        if m:
            info["uptime"] = m.group(1)
        m = re.search(r"(\d+)\s*KiB in\s*\((\d+)\s*packets\)", stats_txt)
        if m:
            info["kib_in"] = int(m.group(1))
            info["packets_in"] = int(m.group(2))
        m = re.search(r"(\d+)\s*KiB out\s*\((\d+)\s*packets\)", stats_txt)
        if m:
            info["kib_out"] = int(m.group(1))
            info["packets_out"] = int(m.group(2))
        m = re.search(r"Power supply:\s*([0-9.]+\s*V)", stats_txt)
        if m:
            info["vdd"] = m.group(1)
        m = re.search(r"Free mem:\s*(\d+)", stats_txt)
        if m:
            info["free_mem"] = int(m.group(1))
        m = re.search(r"STA connected.*?IP:\s*([0-9.]+)", stats_txt, re.DOTALL)
        if m:
            info["sta_connected"] = True
            info["sta_ip"] = m.group(1)
        m = re.search(r"(\d+)\s*Stations connected to SoftAP", stats_txt)
        if m:
            info["stations_count"] = int(m.group(1))

        leases = []
        for line in dhcp_txt.splitlines():
            m_dhcp = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})", line)
            if m_dhcp:
                mac, ip = m_dhcp.group(1).lower(), m_dhcp.group(2)
                leases.append({"mac": mac, "ip": ip})
                upsert_device(ip, mac)
        info["dhcp_leases"] = leases

        m_acl = re.search(r"Packets denied:\s*(\d+)\s*Packets allowed:\s*(\d+)", acl_txt)
        if m_acl:
            info["acl_denied"] = int(m_acl.group(1))
            info["acl_allowed"] = int(m_acl.group(2))

        self.last_status = info
        self.last_status_time = time.time()
        return info

    def sync_acl_rules_to_board(self):
        """
        Synchronizuje aktywne bany urządzeń oraz zablokowanych domen/API
        do sprzętowego firewalla ACL płytki NodeMCU (i odświeża cache O(1)).
        """
        blocklist_engine.reload_memory_cache()
        with db_lock, get_db_conn() as conn:
            conn.row_factory = sqlite3.Row
            rules = conn.execute("SELECT * FROM block_rules WHERE active = 1 ORDER BY id ASC").fetchall()
            blocked_devs = conn.execute("SELECT ip FROM devices WHERE is_blocked = 1").fetchall()

        cmds = [
            "acl from_sta clear",
            "acl from_sta IP any 255.255.255.255 allow",
        ]
        pushed = set()

        for row in blocked_devs:
            dev_ip = row["ip"]
            cmds.append(f"acl from_sta IP {dev_ip} any deny_monitor")

        for r in rules:
            dev_ip = r["device_ip"] or "any"
            ips = json.loads(r["resolved_ips"] or "[]")
            if r["rule_type"] == "device":
                cmds.append(f"acl from_sta IP {dev_ip} any deny_monitor")
            else:
                for target_ip in ips[:12]:
                    key = (dev_ip, target_ip)
                    if key not in pushed:
                        cmds.append(f"acl from_sta IP {dev_ip} {target_ip} deny_monitor")
                        pushed.add(key)

        cmds.extend([
            "acl from_sta IP any any allow_monitor",
            "set acl_debug 1",
            "save",
            "show acl",
        ])
        self.pushed_acl_ips = pushed
        self.send_commands(cmds, wait_per_cmd=0.22)
        self.fetch_board_status(force=True)

    def auto_ban_ip_on_board(self, device_ip: str, domain: str, dst_ip: str):
        """
        Automatycznie dołącza regułę blokującą na płytce NodeMCU w momencie,
        gdy podłączone urządzenie próbuje połączyć się z domeną z bazy trackerów / zablokowanych API.
        """
        if not dst_ip or is_private_ip(dst_ip):
            return
        key = ("any", dst_ip)
        dev_key = (device_ip, dst_ip)
        if key in self.pushed_acl_ips or dev_key in self.pushed_acl_ips:
            return
        self.pushed_acl_ips.add(dev_key)

        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with db_lock, get_db_conn() as conn:
            exists = conn.execute(
                "SELECT id FROM block_rules WHERE domain = ? AND device_ip IN ('any', ?)",
                (domain, device_ip),
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO block_rules (created_at, device_ip, rule_type, domain, resolved_ips, active) VALUES (?, ?, 'auto_tracker', ?, ?, 1)",
                    (now, device_ip, domain, json.dumps([dst_ip])),
                )
                conn.commit()

        threading.Thread(target=self.sync_acl_rules_to_board, daemon=True).start()


controller = NodeMCUController()


def auto_enforce_watchdog():
    """
    Wątek w tle: gdy płytka NodeMCU zostaje włączona lub zresetowana,
    automatycznie wgrywa do niej zapisane w bazie blokady ACL.
    """
    was_connected = False
    while True:
        try:
            is_conn = os.path.exists(controller.serial_port) or bool(controller.tcp_host)
            if is_conn and not was_connected:
                time.sleep(1.5)
                controller.sync_acl_rules_to_board()
                was_connected = True
            elif not is_conn:
                was_connected = False
        except Exception:
            pass
        time.sleep(10)


# ---------------------------------------------------------------------------
# 4. Rejestracja urządzeń i połączeń + O(1) weryfikacja blokad
# ---------------------------------------------------------------------------
dns_ip_to_domain = {}


def upsert_device(ip: str, mac: str = "", alias: str = ""):
    if not ip or ip == "0.0.0.0":
        return
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_lock, get_db_conn() as conn:
        row = conn.execute("SELECT ip, mac, alias FROM devices WHERE ip = ?", (ip,)).fetchone()
        if not row:
            default_alias = alias or f"Client-{ip.split('.')[-1]}"
            conn.execute(
                "INSERT INTO devices (ip, mac, alias, first_seen, last_seen, is_blocked) VALUES (?, ?, ?, ?, ?, 0)",
                (ip, mac or "unknown", default_alias, now, now),
            )
        else:
            new_mac = mac if mac else row[1]
            new_alias = alias if alias else row[2]
            conn.execute(
                "UPDATE devices SET mac = ?, alias = ?, last_seen = ? WHERE ip = ?",
                (new_mac, new_alias, now, ip),
            )
        conn.commit()


def classify_traffic(protocol: str, domain: str, url: str, dst_port: int) -> str:
    u = (url or "").lower()
    d = (domain or "").lower()
    if protocol == "DNS":
        return "DNS"
    if (
        "/api/" in u
        or "/v1/" in u
        or "/v2/" in u
        or "/graphql" in u
        or u.endswith(".json")
        or d.startswith(("api.", "gateway.", "graph.", "telemetry.", "collector.", "analytics.", "ads."))
        or dst_port in (8080, 8443, 3000, 5000, 9000)
    ):
        return "API"
    return "WWW"


def record_connection(device_ip: str, protocol: str, domain: str, url: str, dst_ip: str, dst_port: int, device_mac: str = ""):
    upsert_device(device_ip, device_mac)
    if (not dst_ip or is_private_ip(dst_ip)) and domain:
        try:
            resolved = socket.gethostbyname(domain)
            if resolved and not is_private_ip(resolved):
                dst_ip = resolved
                dns_ip_to_domain[resolved] = domain
        except Exception:
            pass

    geo = geolocate_ip(dst_ip)
    # Ultra-szybkie sprawdzenie O(1) w pamięci RAM / Cache
    blocked = blocklist_engine.is_blocked_fast(device_ip, domain)
    if blocked and dst_ip and not is_private_ip(dst_ip):
        controller.auto_ban_ip_on_board(device_ip, domain, dst_ip)

    action = "BLOCKED" if blocked else "ALLOWED"
    category = classify_traffic(protocol, domain, url, dst_port)
    now = datetime.datetime.now().strftime("%H:%M:%S")

    with db_lock, get_db_conn() as conn:
        conn.execute(
            """
            INSERT INTO connections (
                timestamp, device_ip, device_mac, protocol, category,
                domain, url, dst_ip, dst_port,
                country_code, country, city, flag, lat, lon, action
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                device_ip,
                device_mac,
                protocol,
                category,
                domain or dst_ip,
                url or (f"https://{domain}/" if domain else f"tcp://{dst_ip}:{dst_port}"),
                dst_ip,
                dst_port,
                geo["country_code"],
                geo["country"],
                geo["city"],
                geo["flag"],
                geo["lat"],
                geo["lon"],
                action,
            ),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# 5. Silnik DPI (Deep Packet Inspection) dla strumienia PCAP z płytki NodeMCU
# ---------------------------------------------------------------------------
def parse_dns_qname(payload: bytes, offset: int) -> str:
    labels = []
    jumps = 0
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(payload) or jumps >= 10:
                break
            offset = ((length & 0x3F) << 8) | payload[offset + 1]
            jumps += 1
            continue
        offset += 1
        if offset + length > len(payload):
            break
        labels.append(payload[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels)


def extract_tls_sni(tcp_payload: bytes):
    if len(tcp_payload) < 43 or tcp_payload[0] != 0x16 or tcp_payload[1] != 0x03 or tcp_payload[5] != 0x01:
        return None
    try:
        pos = 43
        session_id_len = tcp_payload[pos]
        pos += 1 + session_id_len
        cipher_suites_len = struct.unpack("!H", tcp_payload[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        comp_methods_len = tcp_payload[pos]
        pos += 1 + comp_methods_len
        extensions_len = struct.unpack("!H", tcp_payload[pos:pos + 2])[0]
        pos += 2
        end_ext = min(len(tcp_payload), pos + extensions_len)
        while pos + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", tcp_payload[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= end_ext:
                name_type = tcp_payload[pos + 2]
                name_len = struct.unpack("!H", tcp_payload[pos + 3:pos + 5])[0]
                if name_type == 0 and pos + 5 + name_len <= end_ext:
                    return tcp_payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_request(tcp_payload: bytes):
    try:
        methods = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")
        if not tcp_payload.startswith(methods):
            return None, None, None
        head = tcp_payload[:2048].decode("ascii", errors="ignore")
        lines = head.split("\r\n")
        first_parts = lines[0].split(" ")
        method = first_parts[0]
        path = first_parts[1] if len(first_parts) > 1 else "/"
        host = None
        for line in lines[1:]:
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        if host:
            return method, host, f"http://{host}{path}"
    except Exception:
        pass
    return None, None, None


class PcapSnifferManager:
    def __init__(self):
        self.running = False
        self.connected = False
        self.target_host = "192.168.4.1"
        self.target_port = 8888
        self.thread = None
        self.packets_captured = 0

    def start(self, host="192.168.4.1", port=8888):
        self.target_host = host
        self.target_port = port
        controller.send_commands([f"monitor on {port}"], wait_per_cmd=0.3)
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._worker, daemon=True)
        self.thread.start()

    def _worker(self):
        while self.running:
            try:
                with socket.create_connection((self.target_host, self.target_port), timeout=4) as sock:
                    self.connected = True
                    global_hdr = sock.recv(24)
                    if len(global_hdr) < 24:
                        self.connected = False
                        time.sleep(3)
                        continue

                    while self.running:
                        pkt_hdr = b""
                        while len(pkt_hdr) < 16:
                            chunk = sock.recv(16 - len(pkt_hdr))
                            if not chunk:
                                raise ConnectionError("EOF")
                            pkt_hdr += chunk
                        _, _, incl_len, _ = struct.unpack("<IIII", pkt_hdr)
                        pkt_data = b""
                        while len(pkt_data) < incl_len:
                            chunk = sock.recv(incl_len - len(pkt_data))
                            if not chunk:
                                raise ConnectionError("EOF")
                            pkt_data += chunk

                        self.packets_captured += 1
                        self._parse_packet(pkt_data)
            except Exception:
                self.connected = False
                time.sleep(4)

    def _parse_packet(self, pkt_data: bytes):
        if len(pkt_data) < 34:
            return
        src_mac = ":".join(f"{b:02x}" for b in pkt_data[6:12])
        eth_proto = struct.unpack("!H", pkt_data[12:14])[0]
        if eth_proto != 0x0800:
            return
        ip_hdr = pkt_data[14:]
        ihl = (ip_hdr[0] & 0x0F) * 4
        proto = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])
        l4_data = ip_hdr[ihl:]

        if not src_ip.startswith(("192.168.4.", "10.")):
            return
        if src_ip.endswith(".1"):
            return

        if proto == 17 and len(l4_data) >= 8:
            _, dst_port = struct.unpack("!HH", l4_data[:4])
            dns_data = l4_data[8:]
            if dst_port == 53 and len(dns_data) >= 12:
                qdcount = struct.unpack("!H", dns_data[4:6])[0]
                if qdcount > 0:
                    qname = parse_dns_qname(dns_data, 12)
                    if qname:
                        record_connection(src_ip, "DNS", qname, f"dns://{qname}", "", 53, src_mac)
            elif dst_port == 443:
                dom = dns_ip_to_domain.get(dst_ip, dst_ip)
                record_connection(src_ip, "QUIC/HTTP3", dom, f"https://{dom}/", dst_ip, 443, src_mac)

        elif proto == 6 and len(l4_data) >= 20:
            _, dst_port = struct.unpack("!HH", l4_data[:4])
            tcp_hdr_len = ((l4_data[12] >> 4) & 0x0F) * 4
            tcp_payload = l4_data[tcp_hdr_len:]
            if not tcp_payload:
                return
            if dst_port == 443:
                sni = extract_tls_sni(tcp_payload)
                if sni:
                    dns_ip_to_domain[dst_ip] = sni
                    record_connection(src_ip, "HTTPS/SNI", sni, f"https://{sni}/", dst_ip, 443, src_mac)
            else:
                method, host_hdr, full_url = extract_http_request(tcp_payload)
                if host_hdr:
                    dns_ip_to_domain[dst_ip] = host_hdr
                    record_connection(src_ip, f"HTTP {method}", host_hdr, full_url, dst_ip, dst_port, src_mac)


sniffer = PcapSnifferManager()


# ---------------------------------------------------------------------------
# 6. Endpointy REST API
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/dashboard")
def api_dashboard():
    device_filter = request.args.get("device", "all")
    board = controller.fetch_board_status(force=False)

    with db_lock, get_db_conn() as conn:
        conn.row_factory = sqlite3.Row
        devices_rows = conn.execute("SELECT * FROM devices ORDER BY ip ASC").fetchall()
        rules_rows = conn.execute("SELECT * FROM block_rules WHERE active = 1 ORDER BY id DESC").fetchall()

        if device_filter and device_filter != "all":
            conns = conn.execute(
                "SELECT * FROM connections WHERE device_ip = ? ORDER BY id DESC LIMIT 200",
                (device_filter,),
            ).fetchall()
            top_domains = conn.execute(
                """
                SELECT domain, category, dst_ip, country_code, country, city, flag, lat, lon,
                       COUNT(*) as hits,
                       SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_hits,
                       MAX(timestamp) as last_time
                FROM connections
                WHERE device_ip = ?
                GROUP BY domain
                ORDER BY hits DESC LIMIT 50
                """,
                (device_filter,),
            ).fetchall()
            countries = conn.execute(
                """
                SELECT country_code, country, flag, COUNT(*) as hits, COUNT(DISTINCT domain) as domains_count
                FROM connections
                WHERE device_ip = ? AND country_code != 'LAN'
                GROUP BY country_code
                ORDER BY hits DESC
                """,
                (device_filter,),
            ).fetchall()
        else:
            conns = conn.execute("SELECT * FROM connections ORDER BY id DESC LIMIT 200").fetchall()
            top_domains = conn.execute(
                """
                SELECT domain, category, dst_ip, country_code, country, city, flag, lat, lon,
                       COUNT(*) as hits,
                       SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_hits,
                       MAX(timestamp) as last_time
                FROM connections
                GROUP BY domain
                ORDER BY hits DESC LIMIT 50
                """
            ).fetchall()
            countries = conn.execute(
                """
                SELECT country_code, country, flag, COUNT(*) as hits, COUNT(DISTINCT domain) as domains_count
                FROM connections
                WHERE country_code != 'LAN'
                GROUP BY country_code
                ORDER BY hits DESC
                """
            ).fetchall()

        dev_stats = {}
        for r in conn.execute(
            "SELECT device_ip, COUNT(*) as total, COUNT(DISTINCT domain) as doms, SUM(CASE WHEN category='API' THEN 1 ELSE 0 END) as apis FROM connections GROUP BY device_ip"
        ).fetchall():
            dev_stats[r["device_ip"]] = dict(r)

    devices = []
    for d in devices_rows:
        st = dev_stats.get(d["ip"], {"total": 0, "doms": 0, "apis": 0})
        devices.append({
            **dict(d),
            "total_connections": st["total"],
            "unique_domains": st["doms"],
            "api_calls": st["apis"],
        })

    arcs_map = {}
    for c in conns:
        lat, lon = c["lat"], c["lon"]
        if (lat == 0 and lon == 0) or c["country_code"] == "LAN":
            continue
        key = f"{c['domain']}_{lat}_{lon}"
        if key not in arcs_map:
            arcs_map[key] = {
                "domain": c["domain"],
                "url": c["url"],
                "dst_ip": c["dst_ip"],
                "device_ip": c["device_ip"],
                "category": c["category"],
                "country": c["country"],
                "country_code": c["country_code"],
                "city": c["city"] or c["country"],
                "flag": c["flag"],
                "src_lat": HOME_LAT,
                "src_lon": HOME_LON,
                "dst_lat": lat,
                "dst_lon": lon,
                "action": c["action"],
                "hits": 1,
            }
        else:
            arcs_map[key]["hits"] += 1
            if c["action"] == "BLOCKED":
                arcs_map[key]["action"] = "BLOCKED"

    return jsonify({
        "board": board,
        "sniffer": {
            "running": sniffer.running,
            "connected": sniffer.connected,
            "packets": sniffer.packets_captured,
            "target": f"{sniffer.target_host}:{sniffer.target_port}",
        },
        "blocklist_cache": blocklist_engine.last_sync_info,
        "available_feeds": PUBLIC_FEEDS,
        "home": {"lat": HOME_LAT, "lon": HOME_LON, "label": "NodeMCU Repeater"},
        "devices": devices,
        "connections": [dict(x) for x in conns],
        "top_domains": [dict(x) for x in top_domains],
        "countries": [dict(x) for x in countries],
        "arcs": list(arcs_map.values()),
        "rules": [dict(x) for x in rules_rows],
    })


@app.route("/api/blocklist/sync-feed", methods=["POST"])
def api_sync_feed():
    data = request.json or {}
    feed_key = data.get("feed", "adguard_cname_trackers")
    max_domains = int(data.get("max_domains", 25000))
    try:
        res = blocklist_engine.download_public_feed(feed_key, max_domains=max_domains)
        return jsonify({"ok": True, **res})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/export/txt")
def api_export_txt():
    content = blocklist_engine.export_to_txt()
    filename = f"nodemcu-blocklist-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
    return Response(
        content,
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/export/targz")
def api_export_targz():
    archive_bytes = blocklist_engine.export_to_targz_bytes()
    filename = f"nodemcu-inspector-backup-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.tar.gz"
    return send_file(
        io.BytesIO(archive_bytes),
        mimetype="application/gzip",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/api/import", methods=["POST"])
def api_import_backup():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "Brak pliku w żądaniu"}), 400
    f = request.files["file"]
    raw_bytes = f.read()
    try:
        stats = blocklist_engine.import_from_txt_or_targz(f.filename or "backup.txt", raw_bytes)
        controller.sync_acl_rules_to_board()
        return jsonify({"ok": True, **stats})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/scan", methods=["POST"])
def api_scan():
    res = controller.send_commands(["scan"], wait_per_cmd=4.2)
    raw = "\n".join(out for _, out in res)
    networks = []
    for line in raw.splitlines():
        m = re.search(r'(\d+),"([^"]*)",(-?\d+),"([^"]+)",(\d+)', line)
        if m:
            networks.append({
                "security_code": int(m.group(1)),
                "ssid": m.group(2),
                "rssi": int(m.group(3)),
                "bssid": m.group(4),
                "channel": int(m.group(5)),
            })
    networks.sort(key=lambda x: x["rssi"], reverse=True)
    return jsonify({"networks": networks, "raw": raw})


@app.route("/api/setup-repeater", methods=["POST"])
def api_setup_repeater():
    data = request.json or {}
    ssid = data.get("ssid", "").strip()
    password = data.get("password", "").strip()
    ap_ssid = data.get("ap_ssid", "NodeMCU_Repeater").strip()
    ap_password = data.get("ap_password", "").strip()

    if not ssid:
        return jsonify({"error": "Podaj nazwę sieci domowej (SSID)"}), 400

    cmds = [
        f'set ssid "{ssid}"',
        f'set password "{password}"',
        f'set ap_ssid "{ap_ssid}"',
    ]
    if ap_password and len(ap_password) >= 8:
        cmds.extend([f'set ap_password "{ap_password}"', "set ap_open 0"])
    else:
        cmds.extend(['set ap_password "none"', "set ap_open 1"])
    cmds.extend(["set speed 160", "save", "reset"])
    controller.send_commands(cmds, wait_per_cmd=0.4)
    time.sleep(1.5)
    return jsonify({"ok": True, "message": f"Zapisano konfigurację repeatera ({ssid} -> {ap_ssid}) i zrestartowano płytkę."})


@app.route("/api/block-domain", methods=["POST"])
def api_block_domain():
    data = request.json or {}
    device_ip = data.get("device_ip", "any").strip() or "any"
    domain = data.get("domain", "").strip().lower()
    if not domain:
        return jsonify({"error": "Podaj domenę lub adres IP do zablokowania"}), 400

    ips = set()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        ips.add(domain)
    else:
        for candidate in (domain, f"www.{domain}", f"api.{domain}"):
            try:
                for info in socket.getaddrinfo(candidate, None, socket.AF_INET):
                    ip = info[4][0]
                    if not ip.startswith("127."):
                        ips.add(ip)
            except Exception:
                pass
        res = controller.send_commands([f"nslookup {domain}"], wait_per_cmd=0.9)
        for _, out in res:
            for tok in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", out):
                if not tok.startswith("127."):
                    ips.add(tok)

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_lock, get_db_conn() as conn:
        conn.execute(
            "INSERT INTO block_rules (created_at, device_ip, rule_type, domain, resolved_ips, active) VALUES (?, ?, 'domain', ?, ?, 1)",
            (now, device_ip, domain, json.dumps(sorted(ips))),
        )
        if device_ip == "any":
            conn.execute(
                "INSERT OR REPLACE INTO global_blocklist (domain, category, source, added_at) VALUES (?, 'custom_ui', 'user_click', ?)",
                (domain, now),
            )
            conn.execute("UPDATE connections SET action = 'BLOCKED' WHERE domain = ? OR domain LIKE ?", (domain, f"%.{domain}"))
        else:
            conn.execute(
                "UPDATE connections SET action = 'BLOCKED' WHERE device_ip = ? AND (domain = ? OR domain LIKE ?)",
                (device_ip, domain, f"%.{domain}"),
            )
        conn.commit()

    controller.sync_acl_rules_to_board()
    return jsonify({
        "ok": True,
        "domain": domain,
        "device_ip": device_ip,
        "resolved_ips": sorted(ips),
    })


@app.route("/api/toggle-device-block", methods=["POST"])
def api_toggle_device_block():
    data = request.json or {}
    device_ip = data.get("device_ip", "").strip()
    block = bool(data.get("block", True))
    if not device_ip:
        return jsonify({"error": "Brak adresu IP urządzenia"}), 400

    upsert_device(device_ip)
    with db_lock, get_db_conn() as conn:
        conn.execute("UPDATE devices SET is_blocked = ? WHERE ip = ?", (1 if block else 0, device_ip))
        if block:
            conn.execute("UPDATE connections SET action = 'BLOCKED' WHERE device_ip = ?", (device_ip,))
        conn.commit()

    controller.sync_acl_rules_to_board()
    return jsonify({"ok": True, "device_ip": device_ip, "is_blocked": block})


@app.route("/api/unblock-rule", methods=["POST"])
def api_unblock_rule():
    data = request.json or {}
    rule_id = data.get("id")
    with db_lock, get_db_conn() as conn:
        if rule_id == "all":
            conn.execute("DELETE FROM block_rules")
            conn.execute("UPDATE devices SET is_blocked = 0")
            conn.execute("UPDATE connections SET action = 'ALLOWED'")
        else:
            row = conn.execute("SELECT device_ip, domain FROM block_rules WHERE id = ?", (rule_id,)).fetchone()
            conn.execute("DELETE FROM block_rules WHERE id = ?", (rule_id,))
            if row:
                dev_ip, dom = row[0], row[1]
                conn.execute("DELETE FROM global_blocklist WHERE domain = ? AND source = 'user_click'", (dom,))
                if dev_ip == "any":
                    conn.execute("UPDATE connections SET action = 'ALLOWED' WHERE domain = ?", (dom,))
                else:
                    conn.execute("UPDATE connections SET action = 'ALLOWED' WHERE device_ip = ? AND domain = ?", (dev_ip, dom))
        conn.commit()

    controller.sync_acl_rules_to_board()
    return jsonify({"ok": True})


@app.route("/api/rename-device", methods=["POST"])
def api_rename_device():
    data = request.json or {}
    ip = data.get("ip", "").strip()
    alias = data.get("alias", "").strip()
    if ip and alias:
        upsert_device(ip, alias=alias)
    return jsonify({"ok": True})


@app.route("/api/probe-traffic", methods=["POST"])
def api_probe_traffic():
    data = request.json or {}
    mode = data.get("mode", "custom")

    if mode == "sample":
        samples = [
            ("192.168.4.2", "02:42:ac:11:00:02", "Mobile-Smartphone", "HTTPS/SNI", "www.youtube.com", "https://www.youtube.com/watch?v=demo", "142.250.186.174", 443),
            ("192.168.4.2", "02:42:ac:11:00:02", "Mobile-Smartphone", "HTTP GET", "analytics.tiktok.com", "https://analytics.tiktok.com/api/v2/pixel", "161.117.231.105", 443),
            ("192.168.4.2", "02:42:ac:11:00:02", "Mobile-Smartphone", "HTTPS/SNI", "api.spotify.com", "https://api.spotify.com/v1/me/player", "35.186.224.24", 443),
            ("192.168.4.3", "02:42:ac:11:00:03", "Linux-Workstation", "HTTPS/SNI", "api.github.com", "https://api.github.com/repos/happy-code-time/nodemcu-wifi-inspector", "140.82.121.6", 443),
            ("192.168.4.3", "02:42:ac:11:00:03", "Linux-Workstation", "HTTP POST", "api.openai.com", "https://api.openai.com/v1/chat/completions", "104.18.33.45", 443),
            ("192.168.4.4", "02:42:ac:11:00:04", "Smart-TV-LivingRoom", "HTTPS/SNI", "netflix.com", "https://api-global.netflix.com/iosui/user/10", "52.210.133.44", 443),
            ("192.168.4.4", "02:42:ac:11:00:04", "Smart-TV-LivingRoom", "DNS", "telemetry.samsung.com", "dns://telemetry.samsung.com", "203.246.84.12", 53),
            ("192.168.4.2", "02:42:ac:11:00:02", "Mobile-Smartphone", "HTTPS/SNI", "nintendo.co.jp", "https://api.nintendo.co.jp/v1/status", "210.172.144.81", 443),
        ]
        for dev_ip, mac, alias, proto, dom, url, dst_ip, port in samples:
            upsert_device(dev_ip, mac, alias)
            record_connection(dev_ip, proto, dom, url, dst_ip, port, mac)
        return jsonify({"ok": True, "added": len(samples)})

    device_ip = data.get("device_ip", "192.168.4.2").strip()
    url_or_domain = data.get("url", "https://api.github.com/v1/users").strip()
    proto = data.get("protocol", "HTTPS/SNI").strip()

    domain = url_or_domain
    if "://" in domain:
        domain = domain.split("://", 1)[1]
    domain = domain.split("/", 1)[0].split(":", 1)[0]

    dst_ip = data.get("dst_ip", "").strip()
    if not dst_ip:
        try:
            dst_ip = socket.gethostbyname(domain)
        except Exception:
            dst_ip = "8.8.8.8"

    full_url = url_or_domain if "://" in url_or_domain else f"https://{url_or_domain}"
    record_connection(device_ip, proto, domain, full_url, dst_ip, 443)
    return jsonify({"ok": True, "domain": domain, "dst_ip": dst_ip, "geo": geolocate_ip(dst_ip)})


@app.route("/api/start-sniffer", methods=["POST"])
def api_start_sniffer():
    data = request.json or {}
    host = data.get("host", "192.168.4.1").strip()
    port = int(data.get("port", 8888))
    sniffer.start(host, port)
    return jsonify({"ok": True, "target": f"{host}:{port}"})


@app.route("/api/clear-history", methods=["POST"])
def api_clear_history():
    with db_lock, get_db_conn() as conn:
        conn.execute("DELETE FROM connections")
        conn.commit()
    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    threading.Thread(target=auto_enforce_watchdog, daemon=True).start()
    with db_lock, get_db_conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM connections").fetchone()[0]
    if count == 0:
        with app.test_client() as c:
            c.post("/api/probe-traffic", json={"mode": "sample"})
    port = int(os.environ.get("PORT", "5055"))
    app.run(host="0.0.0.0", port=port, debug=False)
