<div align="center">
  <img src="web/logo.png" alt="Waffer Logo" width="88" />
  <h1>Waffer - Lightweight Agentic WAF</h1>
  <p>
    <strong>Agentic Web Application Firewall (WAF)</strong> with Zero-Config Host Sensors, Auto-Port Reverse Proxy, Malware &amp; Gambling-Injection (Judol) Scanner, and Autonomous AI Self-Hardening.
  </p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
    <img src="https://img.shields.io/badge/Agent-Linux%20%7C%20macOS%20%7C%20Windows-10B981?style=flat-square" alt="Cross-Platform Agent" />
    <img src="https://img.shields.io/badge/Severity-Bugcrowd%20VRT-EF4444?style=flat-square" alt="Bugcrowd VRT" />
    <img src="https://img.shields.io/badge/Architecture-Master--Agent-3B82F6?style=flat-square" alt="Master-Agent Architecture" />
  </p>
</div>

---

## Architecture

![Waffer Architecture](docs/architecture.jpg)

---

## Key Capabilities

- **Multi-Mode Traffic Protection**
  - **Inline Reverse Proxy (`proxy`)**: Sits cleanly in front of any HTTP/API backend (PHP, Node.js, Python, Go, Docker). Supports dynamic free-port allocation (`auto` across `:8880`..`:8980` with automatic `EADDRINUSE` collision fallback) and 1-click detected local port selection.
  - **Zero-Config Auto (`auto`)**: Automatically discovers webroots, access logs, and PHP-FPM pools; deploys an `auto_prepend_file` **PHP Runtime Sensor** (`open_basedir`-aware), real-time **Access Log Watcher**, and **Malware/File Scanner**.
  - **Monitor Only (`monitor`)**: Audits requests, payload decoding, and anomalies without blocking live traffic.
- **In-Memory RE2 Core & Agentic Defense**
  Evaluates URL-decoded queries and `application/x-www-form-urlencoded` / JSON POST bodies (up to 64 KB) against 14 built-in core rules:
  - Injection & Exploitation: **SQLi**, **XSS** (script, event handlers, URI schemes, SVG/stored forms), **LFI / Path Traversal**, **OS RCE**, **SSTI**, **SSRF**, **XXE / XSLT / SSI**, **NoSQL**, **Prototype Pollution / Deserialization**, **CRLF / Log4Shell (JNDI) / LDAP**, and **Webshell Execution**.
  - Reconnaissance & Agentic Attacks: Automated scanner signatures (`sqlmap`, `nuclei`, `artex-*`), canary headers/probes, unsigned `alg=none` JWT probes, plus behavioral detectors for **User-Agent rotation bursts**, **route enumeration bursts**, and **4xx probe storms**.
- **AI Self-Hardening & Production Guardrails**
  Correlates bypassed anomalies (secret/error leaks, reflected XSS/CSTI, evasion suspects, and post-request file drops) and synthesizes scoped Go RE2 virtual patches using your external LLM key (Gemini, OpenAI, Anthropic, or OpenAI-compatible) or deterministic fallback. Every auto-rule passes **clean-corpus validation**, **Shadow Mode / 7-day TTL**, **per-IP rate & daily AI budget limits**, an **automatic Circuit Breaker**, and a **Kill Switch**, tracked in a tamper-evident **hash-chained Audit Log**.
- **Malware, Backdoor & Gambling-Injection (Judol) Scanner**
  Real-time `fsnotify` file watcher and throttled directory scanner detecting PHP/ASP.NET/Node webshells, reverse shells, obfuscated blobs, unauthorized scripts in upload directories, and Indonesian online gambling (judol) SEO/cloaking redirects, with optional AI verification & SHA-256 verdict caching.
- **Bugcrowd VRT Severity Calibration & Live Inspector**
  Standardized priority alignment (`critical`, `high`, `medium`, `low`), Elastic-style stacked HTTP Request/Response Inspector (full headers, body, and upstream response sample), real-time SSE toast/badge notifications, and interactive time-series infographics.

---

## Protection Modes at a Glance

| Mode | Best For | Blocking | Host Components Active |
| :--- | :--- | :--- | :--- |
| **`auto` (Zero-Config)** | Production VPS (Nginx / Apache + PHP-FPM) | Yes | PHP Runtime Sensor + Access Log Watcher + File Scanner |
| **`proxy` (Reverse Proxy)** | Node.js / Python / Go / Docker / Local Labs | Yes | Inline HTTP Reverse Proxy WAF (`auto` port + HTTP capture) |
| **`monitor` (Audit Only)** | Safe onboarding & dry-run tuning | No | Same host sensors as `auto`, telemetry/alerts only |

---

## Quick Start

### 1. Deploy Master Panel (Docker)

**Linux / macOS:**
```bash
git clone https://github.com/kcnewb1e/waffer.git
cd waffer
chmod +x install-master.sh
./install-master.sh
```

**Windows (PowerShell):**
```powershell
.\install-master.ps1
```

Open `http://YOUR-SERVER-IP:9090` in your browser:
1. Set your Admin Password and `Public URL` on **Initial Setup**.
2. Open **Settings** to configure your **Trusted IPs / CIDRs Allowlist** (kept empty by default so local tests are inspected) and optional **External AI Provider & Budget**.

### 2. Install Agent on Target Servers

1. Open **Agents** -> **+ Add New Agent** in the Master Panel.
2. Choose Protection Mode (`auto`, `monitor`, or `proxy`). In `proxy` mode, leave **WAF Listen Port** blank (`auto`) and fill **Upstream App URL** (e.g. `http://127.0.0.1:8080`).
3. Run the generated unique installer on the target machine:
   - **Linux / macOS:** `curl -sSL https://your-master/install/<token>.sh | sudo bash` (`systemd` on Linux, `launchd` on macOS)
   - **Windows:** `irm https://your-master/install/<token>.ps1 | iex` (or download the 1-click elevated `.bat` installer)

---

## Local Development

```bash
# Run all Go unit & integration tests
go test -count=1 -v ./...

# Cross-compile Master + Linux/macOS/Windows Agent binaries into ./dist
make build-all

# Run Master Panel locally
make run-master
```
