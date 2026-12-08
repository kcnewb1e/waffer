$ErrorActionPreference = "Stop"
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  Waffer Agentic WAF - One-Click Master Installer " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "[x] Docker Desktop belum terpasang. Silakan install Docker Desktop terlebih dahulu." -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path ".\data" | Out-Null

if (-not (Test-Path ".env")) {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""

    @"
WAFFER_PORT=9090
WAFFER_PUBLIC_URL=http://localhost:9090
WAFFER_SESSION_SECRET=$secret
WAFFER_ADMIN_PASS=
"@ | Set-Content -Path ".env" -Encoding UTF8
    Write-Host "[+] File .env dibuat otomatis."
}

Write-Host "[+] Menjalankan Waffer Master Panel via Docker Compose..."
docker compose up -d --build

Write-Host ""
Write-Host "[OK] Dashboard siap di http://localhost:9090" -ForegroundColor Green
