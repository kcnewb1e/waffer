<div align="center">
  <img src="web/logo.png" alt="Waffer Logo" width="88" />
  <h1>Waffer - Lightweight Agentic WAF</h1>
  <p>
    <strong>Agentic Web Application Firewall (WAF)</strong> with Trademark <strong>Zero-Config Auto</strong> Host Sensors, Malware &amp; Gambling-Injection (Judol) Scanner, and Autonomous AI Self-Hardening.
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

- **Zero-Config Auto Protection (Single Trademark Mode)**
  Install once and Waffer automatically discovers webroots, access logs, and PHP-FPM pools with zero port or reverse-proxy rewiring:
  - **PHP Runtime Sensor**: Deploys an `open_basedir`-aware `auto_prepend_file` sensor inspecting GET/POST, file uploads, and rendered responses via low-latency local IPC, blocking attacks inline with `403`.
  - **Access Log Watcher**: Tails Nginx/Apache access logs in real time for reconnaissance, scanners, and behavioral bursts across any web stack.
  - **Malware & File Scanner**: Real-time `fsnotify` watcher and scheduled deep directory scanner with hybrid Judol obfuscation classification.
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

## Zero-Config Auto Stack at a Glance

| Layer | Role | Action | Coverage |
| :--- | :--- | :--- | :--- |
| **PHP Runtime Sensor** | Inline pre/post request & response inspection | Active Block (`403`) | Nginx / Apache + PHP-FPM (`auto_prepend_file`) |
| **Access Log Watcher** | Real-time HTTP log & behavioral burst analysis | Alert & Self-Harden | Any HTTP stack writing access logs |
| **File & Judol Scanner** | Real-time upload & webroot integrity scanning | Finding + AI Triage | Webshells, backdoors & Judol injections |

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
2. Protection runs in **Zero-Config Auto** (`auto`) by default. Optionally specify **Webroot / API Paths** (or leave blank for automatic discovery).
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
