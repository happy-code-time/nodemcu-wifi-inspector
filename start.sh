#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

# Nadaj uprawnienia do portu szeregowego płytki NodeMCU, jeśli jest podpięta do USB
if [ -e /dev/ttyUSB0 ]; then
    sudo chmod 666 /dev/ttyUSB0 2>/dev/null || true
fi

echo "============================================================"
echo " NodeMCU v3.4 • Wi-Fi Repeater & Wireshark 3D Globe UI"
echo " Adres w przeglądarce: http://localhost:5055"
echo "============================================================"

exec "$DIR/.venv/bin/python3" "$DIR/app.py"
