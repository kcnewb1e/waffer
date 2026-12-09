<div align="center">
  <img src="web/logo.png" alt="Waffer Logo" width="88" />
  <h1>Waffer - Lightweight Agentic WAF</h1>
  <p>
    <strong>Agentic Web Application Firewall (WAF)</strong> with <strong>Zero-Config Auto</strong> Host Sensors, Hybrid ML &amp; RE2 Gambling-Injection (Judol) Defense, Malware Scanner, and Autonomous AI Self-Hardening.
  </p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
    <img src="https://img.shields.io/badge/Agent-Linux%20%7C%20macOS%20%7C%20Windows-10B981?style=flat-square" alt="Cross-Platform Agent" />
    <img src="https://img.shields.io/badge/Severity-Bugcrowd%20VRT-EF4444?style=flat-square" alt="Bugcrowd VRT" />
    <img src="https://img.shields.io/badge/Architecture-Master--Agent-3B82F6?style=flat-square" alt="Master-Agent Architecture" />
  </p>

  <p>
    <a href="#installation">Installation</a> &bull;
    <a href="#architecture">Architecture</a> &bull;
    <a href="#key-capabilities">Capabilities</a> &bull;
    <a href="#core-protection-workflows">Workflows</a> &bull;
    <a href="#configuration--retention">Configuration</a> &bull;
    <a href="#local-development">Development</a>
  </p>
</div>

---

## Architecture

![Waffer Architecture](docs/architecture.jpg)

---

## Key Capabilities

- **Zero-Config Auto Protection (Single Unified Mode)**
  Install once and Waffer automatically discovers webroots, access logs, and PHP-FPM pools with zero port or reverse-proxy rewiring:
  - **PHP Runtime Sensor**: Deploys an `open_basedir`-aware `auto_prepend_file` sensor inspecting GET/POST, file uploads, and rendered responses via low-latency local IPC, blocking attacks inline with `403`.
  - **Access Log Watcher**: Tails Nginx/Apache/LiteSpeed access logs in real time (`offset` auto-resets on log rotation) for reconnaissance, scanners, and behavioral bursts across any web stack.
  - **Malware & File Scanner**: Real-time `fsnotify` watcher and mtime-cached scheduled directory scanner with hybrid Judol obfuscation classification.
- **In-Memory RE2 Core, Generalized Judol ML & Anti-Evasion**
  Evaluates normalized queries, `application/x-www-form-urlencoded`, and JSON POST bodies (up to 64 KB) against **15 built-in RE2 rules** plus a **Pure-Go Hybrid + Char/Word N-Gram & Structural Judol Classifier**:
  - **Injection & Exploitation**: SQLi (with `/*!50000...*/` & `/**/` comment unwrap), XSS (plain, fullwidth, HTML entity, UTF-7, double-encoded), LFI / Path Traversal, OS RCE, SSTI, SSRF, XXE / XSLT / SSI, NoSQL, Prototype Pollution / Deserialization, CRLF / Log4Shell (JNDI) / LDAP, and Webshell Execution.
  - **Obfuscated & Brand Gambling Spam (Judol)**: Combines deterministic keyword/deobfuscation heuristics with an offline-trained pure-Go `char_wb` (3-5) + `word` (1-2) + structural logistic classifier covering fancy Unicode (Math Alphanumeric, Small Caps, Canadian Syllabics, Cyrillic/Greek confusables, fullwidth), spaced-letter runs, leetspeak, `@mention` brands, and emoji-heavy patterns without runtime external API calls.
  - **Reconnaissance & Agentic Attacks**: Automated scanner signatures (`sqlmap`, `nuclei`, `artex-*`), canary headers/probes, unsigned `alg=none` JWT probes, plus behavioral detectors for **User-Agent rotation bursts**, **route enumeration bursts**, and **4xx probe storms**.
- **AI Self-Hardening & Production Guardrails**
  Correlates bypassed anomalies (secret/error leaks, reflected XSS/CSTI, evasion suspects, and post-request file drops) and synthesizes scoped Go RE2 virtual patches using your external LLM key (Gemini, OpenAI, Anthropic, or OpenAI-compatible) or deterministic fallback. Every auto-rule passes **clean-corpus validation**, **Shadow Mode / 7-day TTL**, **per-IP rate & daily AI budget limits**, an **automatic Circuit Breaker**, and a **Kill Switch**, tracked in a tamper-evident **hash-chained Audit Log**.
- **Malware, Backdoor & Gambling-Injection (Judol) Scanner**
  Real-time `fsnotify` file watcher and throttled directory scanner detecting PHP/ASP.NET/Node webshells, reverse shells, obfuscated blobs, unauthorized scripts in upload directories, and Indonesian online gambling (judol) SEO/cloaking redirects, with optional AI verification & SHA-256 verdict caching.
- **Bounded Disk Growth & Data Retention**
  Master SQLite runs automatic startup + hourly pruning across `traffic_events`, resolved/non-open `findings`, `bypass_incidents`, `notifications`, and `ai_usage` (with `WAL` truncation and automatic `VACUUM`), while preserving active `open` findings and the `audit_logs` hash chain.

---

## Zero-Config Auto Stack at a Glance

| Layer | Role | Action | Coverage |
| :--- | :--- | :--- | :--- |
| **PHP Runtime Sensor** | Inline pre/post request & response inspection | Active Block (`403`) | Nginx / Apache + PHP-FPM (`auto_prepend_file`) |
| **Access Log Watcher** | Real-time HTTP log & behavioral burst analysis | Alert & Self-Harden | Any HTTP stack writing access logs |
| **File & Judol Scanner** | Real-time upload & webroot integrity scanning | Finding + AI Triage | Webshells, backdoors & Judol injections |

---

## Installation

Deployment uses a two-part **Master-Agent** setup: run the **Master Panel** once in Docker, then install the lightweight **Agent** onto each web server you want to protect.

> [!IMPORTANT]
> Make sure TCP port `9090` (or your custom `WAFFER_PORT`) on the Master server is reachable from your target Agent servers (via firewall/reverse proxy) so Agents can sync rules and report events.

### Step 1 - Deploy the Master Panel (Control Plane)

Choose your host OS on the Master server:

<table>
<tr>
<th>Linux / macOS (Bash + Docker)</th>
<th>Windows (PowerShell + Docker Desktop)</th>
</tr>
<tr>
<td>

```bash
git clone https://github.com/kcnewb1e/waffer.git
cd waffer
chmod +x install-master.sh
./install-master.sh
```

</td>
<td>

```powershell
git clone https://github.com/kcnewb1e/waffer.git
cd waffer
.\install-master.ps1
```

</td>
</tr>
</table>

What the installer automates:
1. Checks Docker & Docker Compose v2 (auto-installs Docker on Linux if missing).
2. Generates `.env` with a cryptographically random `WAFFER_SESSION_SECRET` (see [`.env.example`](.env.example)).
3. Compiles `waffer-master` + cross-compiled agent binaries (`linux/darwin/windows`, `amd64/arm64`) inside Docker and starts the container on port `9090`.

<details>
<summary><strong>Manual Docker Compose Setup (Custom Port / Domain / HTTPS Reverse Proxy)</strong></summary>

```bash
git clone https://github.com/kcnewb1e/waffer.git
cd waffer
cp .env.example .env
# Edit .env: set WAFFER_PUBLIC_URL (e.g. https://waf.yourdomain.com) and WAFFER_SESSION_SECRET
mkdir -p data
docker compose up -d --build
```

</details>

### Step 2 - Initial Dashboard Setup

1. Open `http://YOUR-MASTER-IP:9090` (or your `WAFFER_PUBLIC_URL`) in a browser.
2. Complete **Initial Setup** by setting your Admin Password and confirming the **Public URL** (this URL is embedded into generated Agent installer commands).
3. Open **Settings** to configure:
   - **Trusted IPs / CIDRs Allowlist** (empty by default so security tests from external IPs are inspected).
   - **External AI Provider & Daily Call Budget** (optional, for AI Self-Hardening and finding triage).

### Step 3 - Install Agent on Protected Servers

1. In the Master Panel, go to **Agents** -> **+ Add New Agent**.
2. Leave **Mode** on **Zero-Config Auto** (`auto`). Optionally enter webroot paths, or leave blank for automatic host discovery.
3. Copy and run the generated one-line installer command on your target server:

| Target OS | One-Line Install Command | Service & Log Management |
| :--- | :--- | :--- |
| **Linux** (`systemd`) | `curl -sSL https://your-master/install/<token>.sh \| sudo bash` | Managed via `systemd` (`waffer-agent.service`) & `journald` |
| **Linux** (non-systemd) | `curl -sSL https://your-master/install/<token>.sh \| sudo bash` | Background daemon + `/etc/logrotate.d/waffer-agent` (`20M` cap) |
| **macOS** | `curl -sSL https://your-master/install/<token>.sh \| sudo bash` | Managed via `launchd` (`/Library/LaunchDaemons/com.waffer.agent.plist`) |
| **Windows** | `irm https://your-master/install/<token>.ps1 \| iex` | Windows Scheduled Task (`WafferAgent`) or elevated `.bat` |

> [!TIP]
> **Verify Agent Health on Linux:**
> ```bash
> systemctl status waffer-agent --no-pager
> journalctl -u waffer-agent -n 20 --no-pager
> ```
> You should see `[sensor] IPC listening on 127.0.0.1:19876`, `[logwatch] tailing ...`, and `[agent] synced ... WAF rules`.

### Upgrading Master & Agents

Because the Master container builds and serves all Agent binaries from `/downloads/*`:

```bash
# 1. On the Master server (rebuilds Master + all Agent binaries)
git pull origin main
docker compose up -d --build

# 2. On each target server, re-run your agent install command (or swap the binary atomically):
curl -fsSL https://your-master/downloads/waffer-agent-linux-amd64 -o /usr/local/bin/waffer-agent.tmp \
  && chmod +x /usr/local/bin/waffer-agent.tmp \
  && mv /usr/local/bin/waffer-agent.tmp /usr/local/bin/waffer-agent \
  && systemctl restart waffer-agent
```

---

## Core Protection Workflows

### 1. Request Inspection & Anti-Evasion Pipeline

![Waffer Request Inspection and Anti-Evasion Pipeline](docs/flow-defense-pipeline.jpg)

1. **Gate & Pre-Filter**: Checks trusted CIDR/path allowlists and deduplicates overlapping PHP Sensor and Nginx log events within a 2-second window.
2. **Multi-Layer Normalization**: Decodes double URL-encoding, JSON `\u00XX`, HTML entities (`&#60;`), and UTF-7 (`+ADw-`), strips zero-width / fullwidth obfuscations, unwraps MySQL conditional/inline comments (`/*!50000...*/`, `/**/`), and runs the Pure-Go Judol normalizer (spaced-letter collapse, Math/Small-Caps/Canadian-Syllabics/Cyrillic homoglyphs, leetspeak).
3. **Parallel Detection Engines**: Evaluates traffic simultaneously across the **15 in-memory RE2 rules**, the **Pure-Go Hybrid + N-Gram ML Judol Classifier** (heuristic multi-signal gate + offline-trained `char_wb`/`word`/structural logistic scorer), and the **Behavioral & Agentic Burst Detector**.
4. **Mitigation & Post-Response Scan**: Malicious payloads return a generic `403` JSON block (`{"blocked":true}`); clean traffic proceeds to the app and undergoes asynchronous post-response checks for leaks, 500 errors, reflected XSS, and stored Judol content.

### 2. AI Self-Hardening & Production Guardrails

![Waffer AI Self-Hardening and Production Guardrails](docs/flow-self-hardening.jpg)

1. **Bypass Anomaly Trigger**: Captures post-response secret/SQL leaks, `500` errors on suspicious inputs, reflected XSS/CSTI, evasion suspects, and post-request file drops.
2. **Throttling & Dedup Gate**: Absorbs burst repeats with a semantic incident cache (0 LLM calls), enforced alongside per-IP rate limits and a daily AI call budget cap.
3. **Virtual Patch Synthesis**: Generates a scoped Go RE2 virtual patch + path prefix via your configured AI provider (Gemini, OpenAI, Anthropic, or compatible) with deterministic fallback.
4. **Safety Validation & Guardrails**: Every synthesized rule must pass clean-corpus false-positive checks, receives a 7-day auto-expiry TTL, and is recorded in a tamper-evident hash-chained audit log.
5. **Auto-Arm & Circuit Breaker**: Immediately arms the rule on the agent engine; if blocks spike (`>= 25` hits in 60s), the circuit breaker automatically demotes the rule to `shadow` alongside an admin Kill Switch.

---

## Configuration & Retention

All Master settings can be tuned via environment variables (see [`.env.example`](.env.example)):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WAFFER_PORT` | `9090` | Host port exposed by `docker-compose.yml` |
| `WAFFER_PUBLIC_URL` | - | External base URL embedded in generated Agent installers |
| `WAFFER_SESSION_SECRET` | auto-generated | HMAC secret for admin session cookies |
| `WAFFER_ADMIN_PASS` | - | Optional initial admin password on first startup |
| `WAFFER_TRAFFIC_RETENTION_DAYS` | `14` | Auto-delete `traffic_events` older than N days |
| `WAFFER_TRAFFIC_MAX_ROWS` | `50000` | Maximum retained `traffic_events` rows (oldest pruned first) |
| `WAFFER_FINDINGS_RETENTION_DAYS` | `30` | Auto-delete resolved/non-`open` findings older than N days (`open` kept) |
| `WAFFER_FINDINGS_MAX_ROWS` | `20000` | Maximum retained `findings` rows (`open` prioritized over resolved) |

---

## Local Development

```bash
# Run all Go unit & integration tests
go test -count=1 -v ./...

# Cross-compile Master + Linux/macOS/Windows Agent binaries into ./dist
make build-all

# Run Master Panel locally
make run-master

# Optional: re-evaluate & regenerate internal/agent/judol_model.go from a local CSV dataset
python3 scripts/train_judol_model.py
```
