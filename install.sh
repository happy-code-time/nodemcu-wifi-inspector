#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

MODE="${1:---standalone}"

echo "======================================================================"
echo " 🛡️  NodeMCU & Host Security Center (Symfony 8.2 • PHP 8.5 • _mcp)   "
echo "======================================================================"

# 1. Przygotowanie pliku .env (jeśli nie istnieje, zapytaj lub skopiuj z .env.example)
if [ ! -f "$DIR/.env" ]; then
    cp "$DIR/.env.example" "$DIR/.env"
    echo "[*] Utworzono plik .env na podstawie .env.example."
    if [ -t 0 ] && [ "$MODE" != "--non-interactive" ]; then
        read -r -p "Podaj nazwę konta Administratora [admin]: " ADM_USER
        ADM_USER="${ADM_USER:-admin}"
        read -r -s -p "Podaj hasło Administratora [ChangeMe_SecurityCenter_2026!]: " ADM_PASS
        echo ""
        ADM_PASS="${ADM_PASS:-ChangeMe_SecurityCenter_2026!}"
        read -r -p "Podaj użytkownika PostgreSQL [inspector_admin]: " PG_USER
        PG_USER="${PG_USER:-inspector_admin}"
        read -r -s -p "Podaj hasło PostgreSQL [ChangeMe_Postgres_2026!]: " PG_PASS
        echo ""
        PG_PASS="${PG_PASS:-ChangeMe_Postgres_2026!}"
        read -r -p "Podaj e-mail do pgAdmin [pgadmin@security-center.local]: " PGA_EMAIL
        PGA_EMAIL="${PGA_EMAIL:-pgadmin@security-center.local}"
        read -r -s -p "Podaj hasło do pgAdmin [ChangeMe_PgAdmin_2026!]: " PGA_PASS
        echo ""
        PGA_PASS="${PGA_PASS:-ChangeMe_PgAdmin_2026!}"

        sed -i "s|^APP_ADMIN_USERNAME=.*|APP_ADMIN_USERNAME=${ADM_USER}|" "$DIR/.env"
        sed -i "s|^APP_ADMIN_PASSWORD=.*|APP_ADMIN_PASSWORD=${ADM_PASS}|" "$DIR/.env"
        sed -i "s|^POSTGRES_USER=.*|POSTGRES_USER=${PG_USER}|" "$DIR/.env"
        sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" "$DIR/.env"
        sed -i "s|^PGADMIN_DEFAULT_EMAIL=.*|PGADMIN_DEFAULT_EMAIL=${PGA_EMAIL}|" "$DIR/.env"
        sed -i "s|^PGADMIN_DEFAULT_PASSWORD=.*|PGADMIN_DEFAULT_PASSWORD=${PGA_PASS}|" "$DIR/.env"
    fi
fi

# 2. Nadaj uprawnienia do /dev/ttyUSB0 jeśli płytka NodeMCU jest wpięta
if [ -e /dev/ttyUSB0 ]; then
    sudo chmod 666 /dev/ttyUSB0 2>/dev/null || true
fi

# 3. Opcjonalna instalacja Tor + Privoxy (w zależności od systemu: Linux / macOS / Windows)
install_anonymizer_os() {
    OS_NAME="$(uname -s 2>/dev/null || echo Unknown)"
    echo "[*] Wykryty system operacyjny: $OS_NAME"
    case "$OS_NAME" in
        Linux*)
            if ! command -v tor >/dev/null 2>&1 || ! command -v privoxy >/dev/null 2>&1; then
                echo "[*] Instalacja Tor + Privoxy na Linuksie..."
                sudo apt-get update -qq && sudo apt-get install -y -qq tor privoxy 2>/dev/null || true
            fi
            ;;
        Darwin*)
            if command -v brew >/dev/null 2>&1; then
                brew list tor >/dev/null 2>&1 || brew install tor privoxy
            fi
            ;;
        MINGW*|MSYS*|CYGWIN*)
            echo "[*] Windows wykryty: pobieranie Tor Expert Bundle & Privoxy przez winget..."
            winget install -e --id TorProject.TorBrowser 2>/dev/null || true
            ;;
    esac
}

if [ "$MODE" = "--install-tor" ]; then
    install_anonymizer_os
    exit 0
fi

# 4. Instalacja pakietów Composer (Symfony 8.2 / PHP 8.5)
if command -v composer >/dev/null 2>&1; then
    echo "[*] Instalowanie zależności Symfony 8.2 & Symfony UX (Composer)..."
    composer install --no-interaction --optimize-autoloader
fi

# 5. Inicjalizacja bazy danych, konta Admina z .env, klucza _mcp i list Anti-Spyware
if command -v php >/dev/null 2>&1; then
    php bin/console app:setup:init --no-interaction
fi

# 6. Uruchomienie w wybranym trybie: DDEV, Docker Compose (Production) lub Standalone
if [ "$MODE" = "--ddev" ] || [ "$MODE" = "ddev" ]; then
    echo "[*] Uruchamianie środowiska DDEV (.ddev)..."
    ddev start
    ddev exec php bin/console app:setup:init --no-interaction
    echo "[+] Gotowe! Otwórz: https://nodemcu-wifi-inspector.ddev.site"
elif [ "$MODE" = "--docker" ] || [ "$MODE" = "docker" ]; then
    echo "[*] Uruchamianie pełnego stosu produkcyjnego Docker Compose (Nginx, PHP 8.5, Postgres 16, pgAdmin, Redis, Tor/Privoxy)..."
    docker compose up -d --build
    echo "[+] Gotowe! Security Center: http://localhost:5055 | pgAdmin: http://localhost:5059"
else
    echo "[+] Security Center gotowe! Uruchamianie serwera na http://localhost:5055 ..."
    exec php -S 0.0.0.0:5055 -t public public/index.php
fi
