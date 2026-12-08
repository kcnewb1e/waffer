#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "  Waffer Agentic WAF - One-Click Master Installer "
echo "=================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker belum terpasang. Memasang Docker..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh
  else
    echo "[x] curl tidak tersedia. Silakan install Docker terlebih dahulu."
    exit 1
  fi
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "[x] Docker Compose v2 tidak ditemukan. Pastikan docker-compose-plugin terpasang."
  exit 1
fi

mkdir -p data

if [ ! -f .env ]; then
  SECRET=$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  DEFAULT_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")
  PORT="9090"

  echo "WAFFER_PORT=${PORT}" > .env
  echo "WAFFER_PUBLIC_URL=http://${DEFAULT_IP}:${PORT}" >> .env
  echo "WAFFER_SESSION_SECRET=${SECRET}" >> .env
  echo "WAFFER_ADMIN_PASS=" >> .env
  echo "[+] File .env dibuat otomatis (Public URL sementara: http://${DEFAULT_IP}:${PORT})"
fi

echo "[+] Membangun dan menjalankan Waffer Master Panel di Docker..."
docker compose up -d --build

source .env
echo ""
echo "=================================================="
echo "  Waffer Master Panel Aktif!"
echo "  Dashboard : ${WAFFER_PUBLIC_URL:-http://localhost:9090}"
echo "  Catatan   : Buka dashboard untuk Setup Awal Password & AI Key."
echo "=================================================="
