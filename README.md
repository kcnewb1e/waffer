# Waffer - Lightweight Agentic WAF

> Simple, clean, and lightweight **Agentic Web Application Firewall (WAF)** with Malware & Gambling-Injection (Judol) Scanner, Server/API Enumeration, and AI-Powered Self-Hardening.

![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)
![Platform](https://img.shields.io/badge/Agent-Linux%20%7C%20Windows-10B981?style=flat-square)
![License](https://img.shields.io/badge/Architecture-Master--Agent-3B82F6?style=flat-square)

---

## Core Capabilities

- **Server & API Enumeration + Fast Malware/Judol Scanner**
  Maps webroots, tech stack, open local ports, and API routes. Scans files with throttled workers + real-time file watcher (`fsnotify`) to catch webshells, backdoors, heavy obfuscation, and online gambling (judol) SEO/cloaking injections, then pushes instant alerts to the web dashboard.
- **Low-Overhead Traffic WAF**
  Inline Reverse Proxy WAF evaluating SQLi, XSS, RCE, LFI, sensitive file probes, and webshell execution attempts in-memory.
- **AI Self-Hardening Loop (Auto-Immune)**
  Correlates bypassed attacks (response error/secret leaks or post-request file drops) and sends sanitized telemetry to your external AI API Key (Gemini, OpenAI, Anthropic, or OpenAI-compatible). Generates a scoped virtual-patch rule and pushes it directly to the Agent so the same exploit payload is blocked on the next attempt.
- **One-Click Master & Unique Per-Agent Installers**
  - **Master Panel:** Runs in Docker (`docker compose up -d --build`) with zero external DB setup (embedded SQLite + embedded UI).
  - **Agents:** Each target web/API gets its own unique `Agent ID` + `Token` with 1-line Linux (`curl | sudo bash`) and Windows (`irm | iex` / 1-click `.bat`) installers.
- **Clean Infographics & Real-Time Alerts**
  Live SSE web notifications + clean analytics breakdown by **Hour / Day / Month / Year**, by **Finding Category**, and **Per Agent**.

---

## Architecture

```text
  [ Visitors / Attackers ]
             |
             v
  +----------------------+       HTTPS (Heartbeat / Findings / Incidents)
  |  Waffer Agent (Go)   | ---------------------------------------------> +-------------------------+
  |  Linux & Windows     | <--------------------------------------------- |  Waffer Master (Docker) |
  |  - Reverse Proxy WAF |       Synced Rules & AI Virtual Patches        |  - SQLite + Clean UI    |
  |  - Malware/Judol Scan|                                                |  - External AI Engine   |
  |  - API Enumerator    |                                                |  - Unique Installers    |
  +----------------------+                                                +-------------------------+
             |
             v
  [ Web Server / API App ]
```

---

## Quick Start

### 1. Deploy Master Panel (Docker)

**Linux / macOS:**
```bash
git clone <YOUR_REPO_URL> waffer
cd waffer
chmod +x install-master.sh
./install-master.sh
```

**Windows (PowerShell):**
```powershell
.\install-master.ps1
```

Open `http://YOUR-SERVER-IP:9090` in your browser:
1. Create your admin password on **Initial Setup** (set `Public URL` if using a domain/HTTPS).
2. Go to **Settings & AI Key** to configure your External AI API Key and run **Test Koneksi AI**.

### 2. Install Agent on Target Web/API Servers

1. Click **+ Tambah Agent** in the Master Panel.
2. Enter your app name, protection mode (`proxy` or `monitor`), ports, and webroot paths.
3. Run the generated unique installer on the target server:
   - **Linux:** `curl -sSL https://your-master/install/<token>.sh | sudo bash`
   - **Windows:** `irm https://your-master/install/<token>.ps1 | iex` (or download the 1-click `.bat` installer)

---

## Local Development

```bash
# Run unit & integration tests
go test -v ./...

# Build Master + Linux & Windows Agent binaries into ./dist
make build-all

# Run Master locally
make run-master
```
