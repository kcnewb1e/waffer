package master

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/waffer/waffer/internal/shared"
)

// BuildLinuxInstaller creates a one-command bash installer scoped to a single unique Agent.
func BuildLinuxInstaller(masterURL string, agent *shared.AgentRecord, agentToken string) string {
	cfg := shared.AgentConfig{
		AgentID:           agent.ID,
		AgentToken:        agentToken,
		MasterURL:         strings.TrimRight(masterURL, "/"),
		Mode:              agent.Mode,
		ListenAddr:        agent.ListenAddr,
		UpstreamURL:       agent.UpstreamURL,
		WatchPaths:        agent.WatchPaths,
		EnableSensor:      agent.Mode == "auto" || agent.Mode == "monitor",
		EnableLogWatch:    agent.Mode == "auto" || agent.Mode == "monitor",
		EnableFirewallBan: false,
		ScanIntervalS:     300,
		MaxScanKB:         2048,
		ScanWorkers:       2,
	}
	cfgJSON, _ := json.MarshalIndent(cfg, "", "  ")

	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

OS=$(uname -s)
echo "=========================================="
echo " Waffer Agent Installer ($OS)"
echo " Agent : %s (%s)"
echo "=========================================="

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Jalankan dengan sudo atau user root."
  exit 1
fi

ARCH=$(uname -m)
case "$OS:$ARCH" in
  Linux:x86_64|Linux:amd64)   BIN_NAME="waffer-agent-linux-amd64" ;;
  Linux:aarch64|Linux:arm64)  BIN_NAME="waffer-agent-linux-arm64" ;;
  Darwin:x86_64|Darwin:amd64) BIN_NAME="waffer-agent-darwin-amd64" ;;
  Darwin:arm64|Darwin:aarch64) BIN_NAME="waffer-agent-darwin-arm64" ;;
  *) echo "[!] OS/Arsitektur tidak didukung: $OS $ARCH"; exit 1 ;;
esac

MASTER_URL="%s"
INSTALL_DIR="/usr/local/bin"
CONF_DIR="/etc/waffer"
BIN_PATH="$INSTALL_DIR/waffer-agent"

mkdir -p "$INSTALL_DIR" "$CONF_DIR" /var/log
echo "[1/4] Downloading $BIN_NAME..."
curl -fsSL "$MASTER_URL/downloads/$BIN_NAME" -o "$BIN_PATH.tmp"
chmod +x "$BIN_PATH.tmp"
mv "$BIN_PATH.tmp" "$BIN_PATH"

echo "[2/4] Writing unique agent config..."
cat > "$CONF_DIR/agent.json" <<'EOF_CFG'
%s
EOF_CFG
chmod 600 "$CONF_DIR/agent.json"

echo "[3/4] Configuring service..."
if [ "$OS" = "Darwin" ]; then
  PLIST="/Library/LaunchDaemons/com.waffer.agent.plist"
  cat > "$PLIST" <<'EOF_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.waffer.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/waffer-agent</string>
    <string>-config</string>
    <string>/etc/waffer/agent.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/waffer-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/waffer-agent.log</string>
</dict>
</plist>
EOF_PLIST
  chmod 644 "$PLIST"
  launchctl bootout system/com.waffer.agent >/dev/null 2>&1 || launchctl unload "$PLIST" >/dev/null 2>&1 || true
  launchctl bootstrap system "$PLIST" >/dev/null 2>&1 || launchctl load -w "$PLIST"
  echo "[4/4] Service com.waffer.agent aktif via macOS launchd (log: /var/log/waffer-agent.log)."
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/waffer-agent.service <<'EOF_SVC'
[Unit]
Description=Waffer Agentic WAF (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/waffer-agent -config /etc/waffer/agent.json
Restart=always
RestartSec=5
LimitNOFILE=65536
Nice=10

[Install]
WantedBy=multi-user.target
EOF_SVC
  systemctl daemon-reload
  systemctl enable waffer-agent
  systemctl restart waffer-agent
  echo "[4/4] Service waffer-agent aktif via systemd."
else
  pkill -f "waffer-agent -config" >/dev/null 2>&1 || true
  nohup "$BIN_PATH" -config "$CONF_DIR/agent.json" >/var/log/waffer-agent.log 2>&1 &
  echo "[4/4] Agent berjalan di background (log: /var/log/waffer-agent.log)."
fi

echo "[OK] Waffer Agent %s (%s) terhubung ke $MASTER_URL"
`, agent.Name, agent.ID, strings.TrimRight(masterURL, "/"), string(cfgJSON), agent.Name, agent.Name, agent.ID)
}

// BuildWindowsInstaller creates a one-line PowerShell installer scoped to a single unique Agent.
func BuildWindowsInstaller(masterURL string, agent *shared.AgentRecord, agentToken string) string {
	cfg := shared.AgentConfig{
		AgentID:           agent.ID,
		AgentToken:        agentToken,
		MasterURL:         strings.TrimRight(masterURL, "/"),
		Mode:              agent.Mode,
		ListenAddr:        agent.ListenAddr,
		UpstreamURL:       agent.UpstreamURL,
		WatchPaths:        agent.WatchPaths,
		EnableSensor:      agent.Mode == "auto" || agent.Mode == "monitor",
		EnableLogWatch:    agent.Mode == "auto" || agent.Mode == "monitor",
		EnableFirewallBan: false,
		ScanIntervalS:     300,
		MaxScanKB:         2048,
		ScanWorkers:       2,
	}
	cfgJSON, _ := json.MarshalIndent(cfg, "", "  ")

	return fmt.Sprintf(`$ErrorActionPreference = "Stop"
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " Waffer Agent Installer (Windows)" -ForegroundColor Cyan
Write-Host " Agent : %s (%s)" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

$MasterUrl = "%s"
$BaseDir = "$env:ProgramData\Waffer"
$BinPath = "$BaseDir\waffer-agent.exe"
$ConfigPath = "$BaseDir\agent.json"
$TaskName = "WafferAgent"

New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null

Write-Host "[1/4] Downloading waffer-agent-windows-amd64.exe..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -Uri "$MasterUrl/downloads/waffer-agent-windows-amd64.exe" -OutFile $BinPath -UseBasicParsing

Write-Host "[2/4] Writing unique agent config..."
$ConfigContent = @'
%s
'@
Set-Content -Path $ConfigPath -Value $ConfigContent -Encoding UTF8

Write-Host "[3/4] Registering auto-start background task..."
Get-Process -Name "waffer-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

$Action = New-ScheduledTaskAction -Execute $BinPath -Argument ('-config "' + $ConfigPath + '"') -WorkingDirectory $BaseDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null

Write-Host "[4/4] Starting Waffer Agent..."
Start-ScheduledTask -TaskName $TaskName
Write-Host "[OK] Waffer Agent %s (%s) terpasang dan aktif!" -ForegroundColor Green
`, agent.Name, agent.ID, strings.TrimRight(masterURL, "/"), string(cfgJSON), agent.Name, agent.ID)
}

// BuildWindowsBatchInstaller wraps the PowerShell installer in a double-clickable .bat file with UAC prompt.
func BuildWindowsBatchInstaller(masterURL string, installToken string) string {
	psURL := strings.TrimRight(masterURL, "/") + "/install/" + installToken + ".ps1"
	return fmt.Sprintf(`@echo off
net session >nul 2>&1
if %%errorlevel%% neq 0 (
    powershell -Command "Start-Process '%%~f0' -Verb RunAs"
    exit /b
)
echo Installing Waffer Agent...
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm '%s' | iex"
pause
`, psURL)
}
