#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if [ -e /dev/ttyUSB0 ]; then
    sudo chmod 666 /dev/ttyUSB0 2>/dev/null || true
fi

# Upewnij się, że kontener PostgreSQL 16 działa (jeśli Docker jest dostępny)
if command -v docker >/dev/null 2>&1; then
    if ! docker ps --format '{{.Names}}' | grep -q '^nodemcu-sec-postgres$'; then
        docker start nodemcu-sec-postgres 2>/dev/null || \
        docker run -d --name nodemcu-sec-postgres \
          -e POSTGRES_DB=nodemcu_security \
          -e POSTGRES_USER=inspector_admin \
          -e POSTGRES_PASSWORD='ChangeMe_Postgres_2026!' \
          -p 5439:5432 postgres:16-alpine >/dev/null 2>&1 || true
        sleep 1
    fi
fi

php bin/console app:setup:init --no-interaction

echo "======================================================================"
echo " 🛡️  NodeMCU & Host Security Center (Symfony 8.2 • PHP 8.5 • _mcp)   "
echo " 🌐 Dashboard UI: http://localhost:5055                               "
echo " 🤖 AI MCP Server: http://localhost:5055/_mcp                         "
echo "======================================================================"

exec php -S 0.0.0.0:5055 -t public public/index.php
