#!/usr/bin/env python3
"""
Narzędzie do zarządzania płytką NodeMCU (esp_wifi_repeater):
1. Konfiguracja wzmacniacza sygnału Wi-Fi (NAT Repeater)
2. Podgląd na żywo ("mini-Wireshark") jakie urządzenie wchodzi na jakie strony (DNS + HTTPS TLS SNI + HTTP Host)
3. Blokowanie wskazanych stron (domen/IP) dla konkretnego urządzenia podłączonego do repeatera (Firewall ACL)
"""

import argparse
import datetime
import socket
import struct
import sys
import time
import serial


class RepeaterClient:
    def __init__(self, serial_port="/dev/ttyUSB0", baudrate=115200, tcp_host=None, tcp_port=7777):
        self.serial_port = serial_port
        self.baudrate = baudrate
        self.tcp_host = tcp_host
        self.tcp_port = tcp_port

    def send_commands(self, commands, wait_per_cmd=0.4):
        """Wysyła listę komend CLI do esp_wifi_repeater przez USB (/dev/ttyUSB0) lub TCP (port 7777)."""
        outputs = []
        if self.tcp_host:
            with socket.create_connection((self.tcp_host, self.tcp_port), timeout=5) as sock:
                sock.settimeout(1.0)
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
        else:
            ser = serial.Serial()
            ser.port = self.serial_port
            ser.baudrate = self.baudrate
            ser.timeout = 0.5
            ser.dtr = False
            ser.rts = False
            ser.open()
            try:
                ser.reset_input_buffer()
                ser.write(b"\r\n")
                time.sleep(0.1)
                ser.reset_input_buffer()
                for cmd in commands:
                    ser.write((cmd + "\r\n").encode("utf-8"))
                    time.sleep(wait_per_cmd)
                    out = ser.read(8192).decode("utf-8", errors="replace")
                    outputs.append((cmd, out))
            finally:
                ser.close()
        return outputs


def parse_dns_qname(payload, offset):
    """Wyciąga nazwę domeny z pakietu DNS."""
    labels = []
    max_jumps = 10
    jumps = 0
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(payload) or jumps >= max_jumps:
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


def extract_tls_sni(tcp_payload):
    """Wyciąga nazwę domeny (SNI) z pakietu TLS ClientHello (HTTPS port 443)."""
    if len(tcp_payload) < 43:
        return None
    # TLS Record: ContentType 0x16 (Handshake), Version 0x0301..0x0303
    if tcp_payload[0] != 0x16 or tcp_payload[1] != 0x03:
        return None
    # Handshake Type: 0x01 (ClientHello)
    if tcp_payload[5] != 0x01:
        return None
    try:
        pos = 43  # Skip fixed ClientHello header + 32-byte Random
        session_id_len = tcp_payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(tcp_payload):
            return None
        cipher_suites_len = struct.unpack("!H", tcp_payload[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(tcp_payload):
            return None
        comp_methods_len = tcp_payload[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(tcp_payload):
            return None
        extensions_len = struct.unpack("!H", tcp_payload[pos:pos + 2])[0]
        pos += 2
        end_ext = min(len(tcp_payload), pos + extensions_len)
        while pos + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", tcp_payload[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= end_ext:  # Server Name Indication (SNI)
                name_type = tcp_payload[pos + 2]
                name_len = struct.unpack("!H", tcp_payload[pos + 3:pos + 5])[0]
                if name_type == 0 and pos + 5 + name_len <= end_ext:
                    return tcp_payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_host(tcp_payload):
    """Wyciąga nagłówek Host z nieszyfrowanego zapytania HTTP (port 80)."""
    try:
        if not tcp_payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ")):
            return None
        text = tcp_payload[:1024].decode("ascii", errors="ignore")
        for line in text.split("\r\n"):
            if line.lower().startswith("host:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None


def monitor_pcap_stream(host, port=8888, save_pcap=None):
    """Łączy się ze strumieniem PCAP płytki NodeMCU i wyświetla na żywo odwiedzane strony WWW."""
    print(f"[*] Łączenie ze strumieniem PCAP płytki NodeMCU ({host}:{port})...")
    pcap_file = open(save_pcap, "wb") if save_pcap else None
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            # Odczyt 24-bajtowego nagłówka globalnego PCAP
            global_hdr = sock.recv(24)
            if len(global_hdr) < 24:
                print("[!] Nie udało się odczytać nagłówka PCAP.")
                return
            if pcap_file:
                pcap_file.write(global_hdr)

            print("=" * 88)
            print(f"{'CZAS':<10} | {'URZĄDZENIE (KLIENT)':<18} | {'PROTOKÓŁ':<10} | {'ODWIEDZANA STRONA / DOMENA'}")
            print("=" * 88)

            while True:
                pkt_hdr = b""
                while len(pkt_hdr) < 16:
                    chunk = sock.recv(16 - len(pkt_hdr))
                    if not chunk:
                        return
                    pkt_hdr += chunk
                if pcap_file:
                    pcap_file.write(pkt_hdr)

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", pkt_hdr)
                pkt_data = b""
                while len(pkt_data) < incl_len:
                    chunk = sock.recv(incl_len - len(pkt_data))
                    if not chunk:
                        return
                    pkt_data += chunk
                if pcap_file:
                    pcap_file.write(pkt_data)
                    pcap_file.flush()

                # Ramka Ethernet (14 bajtów) + IPv4
                if len(pkt_data) < 34:
                    continue
                eth_proto = struct.unpack("!H", pkt_data[12:14])[0]
                if eth_proto != 0x0800:  # Tylko IPv4
                    continue

                ip_hdr = pkt_data[14:]
                ihl = (ip_hdr[0] & 0x0F) * 4
                proto = ip_hdr[9]
                src_ip = socket.inet_ntoa(ip_hdr[12:16])
                dst_ip = socket.inet_ntoa(ip_hdr[16:20])
                l4_data = ip_hdr[ihl:]
                now_str = datetime.datetime.now().strftime("%H:%M:%S")

                # UDP (DNS port 53)
                if proto == 17 and len(l4_data) >= 8:
                    src_port, dst_port = struct.unpack("!HH", l4_data[:4])
                    dns_data = l4_data[8:]
                    if dst_port == 53 and len(dns_data) >= 12:
                        qdcount = struct.unpack("!H", dns_data[4:6])[0]
                        if qdcount > 0:
                            qname = parse_dns_qname(dns_data, 12)
                            if qname:
                                print(f"{now_str:<10} | {src_ip:<18} | {'DNS':<10} | {qname}")

                # TCP (HTTP port 80 / HTTPS port 443)
                elif proto == 6 and len(l4_data) >= 20:
                    src_port, dst_port = struct.unpack("!HH", l4_data[:4])
                    tcp_hdr_len = ((l4_data[12] >> 4) & 0x0F) * 4
                    tcp_payload = l4_data[tcp_hdr_len:]
                    if not tcp_payload:
                        continue
                    if dst_port == 443:
                        sni = extract_tls_sni(tcp_payload)
                        if sni:
                            print(f"{now_str:<10} | {src_ip:<18} | {'HTTPS/SNI':<10} | {sni} ({dst_ip})")
                    elif dst_port == 80:
                        host_hdr = extract_http_host(tcp_payload)
                        if host_hdr:
                            print(f"{now_str:<10} | {src_ip:<18} | {'HTTP':<10} | {host_hdr} ({dst_ip})")
    except KeyboardInterrupt:
        print("\n[*] Zatrzymano nasłuchiwanie.")
    finally:
        if pcap_file:
            pcap_file.close()


def main():
    parser = argparse.ArgumentParser(description="Sterowanie NodeMCU Wi-Fi Repeater + Analiza Ruchu + Firewall ACL")
    parser.add_argument("--port", default="/dev/ttyUSB0", help="Port szeregowy USB płytki (domyślnie /dev/ttyUSB0)")
    parser.add_argument("--host", default=None, help="Opcjonalny adres IP repeatera do sterowania po Wi-Fi (port 7777)")

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Pokaż konfigurację, podłączone urządzenia DHCP i statystyki ACL")
    sub.add_parser("scan", help="Zeskanuj dostępne sieci Wi-Fi w zasięgu płytki NodeMCU")

    p_setup = sub.add_parser("setup", help="Skonfiguruj wzmacniacz Wi-Fi (sieć domową oraz nazwę sieci repeatera)")
    p_setup.add_argument("--ssid", required=True, help="Nazwa Twojej domowej sieci Wi-Fi (do wzmocnienia)")
    p_setup.add_argument("--password", required=True, help="Hasło do Twojej domowej sieci Wi-Fi")
    p_setup.add_argument("--ap-ssid", required=True, help="Nazwa nowej sieci Wi-Fi rozgłaszanej przez NodeMCU")
    p_setup.add_argument("--ap-password", required=True, help="Hasło do sieci rozgłaszanej przez NodeMCU (min. 8 znaków)")

    p_block = sub.add_parser("block", help="Zablokuj stronę (domenę lub IP) dla wybranego urządzenia (lub wszystkich)")
    p_block.add_argument("--device", default="any", help="IP urządzenia w sieci repeatera (np. 192.168.4.2) lub 'any'")
    p_block.add_argument("--domain", required=True, help="Domena do zablokowania (np. tiktok.com, youtube.com) lub adres IP")

    sub.add_parser("unblock-all", help="Wyczyść wszystkie blokady stron (ACL)")

    p_mon = sub.add_parser("monitor", help="Włącz analizator stron na żywo (DNS + HTTPS SNI + HTTP) lub zapis do Wiresharka")
    p_mon.add_argument("--repeater-ip", default="192.168.4.1", help="Adres IP płytki NodeMCU (domyślnie 192.168.4.1)")
    p_mon.add_argument("--pcap-port", type=int, default=8888, help="Port TCP strumienia PCAP (domyślnie 8888)")
    p_mon.add_argument("--save-pcap", default=None, help="Opcjonalna ścieżka zapisu pliku .pcap dla programu Wireshark")

    args = parser.parse_args()
    client = RepeaterClient(serial_port=args.port, tcp_host=args.host)

    if args.cmd == "status":
        res = client.send_commands(["show", "show stats", "show dhcp", "show acl"], wait_per_cmd=0.5)
        for cmd, out in res:
            print(f"--- [{cmd}] ---")
            print(out.strip())

    elif args.cmd == "scan":
        print("[*] Skanowanie sieci Wi-Fi 2.4 GHz przez NodeMCU (ok. 4 sekundy)...")
        res = client.send_commands(["scan"], wait_per_cmd=4.0)
        for cmd, out in res:
            print(out.strip())

    elif args.cmd == "setup":
        cmds = [
            f'set ssid "{args.ssid}"',
            f'set password "{args.password}"',
            f'set ap_ssid "{args.ap_ssid}"',
            f'set ap_password "{args.ap_password}"',
            "set speed 160",
            "save",
            "reset",
        ]
        for cmd, out in client.send_commands(cmds, wait_per_cmd=0.5):
            print(f"> {cmd}\n{out.strip()}")
        print("[+] Konfiguracja zapisana! Płytka uruchamia się ponownie jako wzmacniacz Wi-Fi.")

    elif args.cmd == "block":
        # Rozwiąż domenę na wszystkie adresy IPv4
        target = args.domain.strip()
        ips = set()
        try:
            for info in socket.getaddrinfo(target, None, socket.AF_INET):
                ips.add(info[4][0])
        except Exception as e:
            print(f"[!] Nie udało się rozwiązać domeny lokalnie ({e}), próbuję przez nslookup na płytce...")

        # Dodatkowo zapytaj nslookup na samej płytce NodeMCU
        res = client.send_commands([f"nslookup {target}"], wait_per_cmd=1.2)
        for _, out in res:
            print(out.strip())
            for token in out.replace("\r", " ").replace("\n", " ").split():
                parts = token.split(".")
                if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                    if not token.startswith("127."):
                        ips.add(token)

        if not ips:
            print(f"[!] Nie znaleziono adresu IP dla '{target}'.")
            sys.exit(1)

        cmds = []
        for ip in sorted(ips):
            cmds.append(f"acl from_sta IP {args.device} {ip} deny_monitor")
        # Upewnij się, że pozostały ruch jest dozwolony (i monitorowany)
        cmds.extend([
            "acl from_sta IP any any allow_monitor",
            "set acl_debug 1",
            "save",
            "show acl",
        ])
        for cmd, out in client.send_commands(cmds, wait_per_cmd=0.4):
            print(f"> {cmd}\n{out.strip()}")
        print(f"[+] Zablokowano '{target}' ({', '.join(sorted(ips))}) dla urządzenia: {args.device}")

    elif args.cmd == "unblock-all":
        cmds = ["acl from_sta clear", "save", "show acl"]
        for cmd, out in client.send_commands(cmds, wait_per_cmd=0.4):
            print(f"> {cmd}\n{out.strip()}")
        print("[+] Wyczyszczono wszystkie blokady ACL.")

    elif args.cmd == "monitor":
        print(f"[*] Uruchamianie serwera PCAP na porcie {args.pcap_port} płytki...")
        client.send_commands([f"monitor on {args.pcap_port}"], wait_per_cmd=0.5)
        monitor_pcap_stream(args.repeater_ip, args.pcap_port, args.save_pcap)


if __name__ == "__main__":
    main()
