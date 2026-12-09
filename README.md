<div align="center">
  <img src="web/logo.png" alt="Waffer Logo" width="84" />
  <h1>Waffer</h1>
  <p><strong>Lightweight Agentic WAF &amp; Hybrid Anti-Judol Defense</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
    <img src="https://img.shields.io/badge/Agent-Linux%20%7C%20macOS%20%7C%20Windows-10B981?style=flat-square" alt="Cross-Platform Agent" />
    <img src="https://img.shields.io/badge/Severity-Bugcrowd%20VRT-EF4444?style=flat-square" alt="Bugcrowd VRT" />
    <img src="https://img.shields.io/badge/Mode-Zero--Config%20Auto-8B5CF6?style=flat-square" alt="Zero-Config Auto" />
  </p>

  <p>
    <a href="#-installation">Install</a> &bull;
    <a href="#-architecture">Architecture</a> &bull;
    <a href="#-detection-engine">Detection</a> &bull;
    <a href="#-protection-workflows">Workflows</a> &bull;
    <a href="#-configuration--dev">Config &amp; Dev</a>
  </p>
</div>

---

## ⚡ At a Glance

| Module | Icon | What It Does | Action |
| :--- | :---: | :--- | :--- |
| **PHP Runtime Sensor** | 🛡️ | Inline IPC check on GET/POST, uploads & responses (`open_basedir` safe) | `403` Block |
| **Access Log Watcher** | 📜 | Live `tail` on Nginx/Apache/LiteSpeed logs + burst detectors | Alert &amp; Harden |
| **Hybrid Judol ML** | 🤖 | `15` RE2 rules + Pure-Go `char_wb`/`word`/structural logistic classifier | `403` / Monitor |
| **Malware Scanner** | 🔍 | `fsnotify` + mtime-cached scan for webshells &amp; SEO cloaking | Finding + AI |
| **AI Self-Hardening** | 🧠 | Synthesizes RE2 virtual patches with Circuit Breaker &amp; 7d TTL | Shadow / Arm |
| **SQLite Retention** | 🗄️ | Auto-prunes old traffic/resolved findings + `WAL` truncate &amp; `VACUUM` | Bounded Disk |

---

## 📋 Minimum Requirements

**Target Web Server (Agent)**
- **OS**: Linux (Ubuntu, Debian, AlmaLinux, Alpine), macOS, or Windows (64-bit / ARM64)
- **CPU**: 1 vCPU
- **RAM**: 512 MB (agent uses ~15 MB at runtime)
- **Storage**: 20 MB free space (binary size ~7 MB)
- **Web Stack**: Nginx / Apache / OpenLiteSpeed + PHP-FPM (instant `403` blocking), or any web server with access logs

**Master Dashboard (Control Panel)**
- **OS**: Linux (Docker), macOS, or Windows (Docker Desktop)
- **CPU**: 1 vCPU
- **RAM**: 1 GB (for Docker build) or 512 MB (pre-built binary)
- **Storage**: 200 MB free space (with automatic SQLite cleanup)

---

## 🚀 Installation

![Waffer 3-Step Installation & Deployment Flow](docs/install-flow.jpg)

> [!IMPORTANT]
> Open TCP port `9090` (or `WAFFER_PORT`) on the Master host so Agents can sync rules and report events.

### 1️⃣ Deploy Master (`Docker`)

<table>
<tr>
<th>🐧 Linux / 🍎 macOS</th>
<th>🪟 Windows (PowerShell)</th>
</tr>
<tr>
<td>

```bash
git clone https://github.com/kcnewb1e/waffer.git && cd waffer
chmod +x install-master.sh && ./install-master.sh
```

</td>
<td>

```powershell
git clone https://github.com/kcnewb1e/waffer.git; cd waffer
.\install-master.ps1
```

</td>
</tr>
</table>

<details>
<summary>⚙️ Manual <code>.env</code> Setup (Custom Domain / HTTPS)</summary>

```bash
cp .env.example .env
# Edit WAFFER_PUBLIC_URL & WAFFER_SESSION_SECRET in .env
mkdir -p data && docker compose up -d --build
```

</details>

### 2️⃣ Setup Panel &amp; Create Agent

```text
🌐 http://YOUR-MASTER-IP:9090  ──▶  🔐 Set Admin Password + Public URL  ──▶  ➕ Agents ──▶ + Add New Agent
```

### 3️⃣ Install Agent on Target Server

| OS | One-Line Command | Runtime |
| :--- | :--- | :--- |
| 🐧 **Linux** | `curl -sSL https://your-master/install/<token>.sh \| sudo bash` | `systemd` + `journald` (or `logrotate`) |
| 🍎 **macOS** | `curl -sSL https://your-master/install/<token>.sh \| sudo bash` | `launchd` service |
| 🪟 **Windows** | `irm https://your-master/install/<token>.ps1 \| iex` | Task Scheduler (`WafferAgent`) |

### 4️⃣ Connect External AI (Optional)

```text
⚙️ Settings ──▶ 🤖 External AI Engine & Budget ──▶ 🔑 Paste API Key ──▶ ⚡ Test AI Connection
```

| Provider | Default Model | Notes |
| :--- | :--- | :--- |
| 🟢 **Google Gemini** | `gemini-2.5-flash` | Fast &amp; low-cost default |
| 🔵 **OpenAI** | `gpt-4o-mini` | Standard OpenAI Chat Completions |
| 🟣 **Anthropic Claude** | `claude-3-5-haiku-latest` | Anthropic Messages API |
| 🟠 **Custom OpenAI-Compatible** | Any model name | Set **Custom Base URL** (Ollama, OpenRouter, Groq, vLLM) |

> [!TIP]
> **API keys stay exclusively on the Master server** (never deployed to target web servers). Enable **autonomous AI self-hardening**, keep **Auto-enforce** unchecked at first to observe new rules safely in `Shadow` mode, and set your **Daily AI Call Budget** (`1-10000`, default `100`). Even without an API key, Waffer still runs its 15 RE2 rules, Pure-Go ML Judol classifier, and deterministic self-hardening locally.

<details>
<summary>🔄 Upgrade Master &amp; Agents / Health Check</summary>

```bash
# Master server
git pull origin main && docker compose up -d --build

# Target Linux agent (verify & swap binary atomically)
curl -fsSL https://your-master/downloads/waffer-agent-linux-amd64 -o /usr/local/bin/waffer-agent.tmp \
  && chmod +x /usr/local/bin/waffer-agent.tmp \
  && mv /usr/local/bin/waffer-agent.tmp /usr/local/bin/waffer-agent \
  && systemctl restart waffer-agent

systemctl status waffer-agent --no-pager
```

</details>

---

## 🏗️ Architecture

![Waffer Architecture](docs/architecture.jpg)

---

## 🎯 Detection Engine

![Waffer Hybrid Judol & Anti-Evasion Detection Engine](docs/judol-hybrid-engine.jpg)

| Threat Class | Normalization &amp; Coverage |
| :--- | :--- |
| 💉 **SQLi / XSS / LFI / RCE** | Double URL, JSON `\u00XX`, HTML entity, UTF-7, `/*!50000*/`, `/**/` unwrap |
| 🎰 **Judol &amp; Brand Spam** | Math/Small-Caps/Canadian-Syllabics/Cyrillic fold, spaced-run, leetspeak, Pure-Go ML |
| 🕵️ **Agentic &amp; Scanners** | `sqlmap` / `nuclei` / `artex-*`, `alg=none` JWT, UA-rotation &amp; 4xx bursts |
| 🐚 **Webshells &amp; Cloaking** | PHP/ASP.NET/Node upload traps + SHA-256 cached AI triage |

---

## 🔄 Protection Workflows

| Request Inspection &amp; Anti-Evasion | AI Self-Hardening &amp; Guardrails |
| :---: | :---: |
| ![Request Inspection Pipeline](docs/flow-defense-pipeline.jpg) | ![AI Self-Hardening Guardrails](docs/flow-self-hardening.jpg) |
| `Allowlist/Dedup` ➔ `Decode/Fold` ➔ `RE2 + ML` ➔ `403 / Monitor` | `Anomaly` ➔ `Dedup/Budget` ➔ `AI RE2 Patch` ➔ `7d TTL + Circuit Breaker` |

---

## ⚙️ Configuration &amp; Dev

<details>
<summary>🗄️ Environment Variables &amp; SQLite Auto-Retention</summary>

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WAFFER_PORT` | `9090` | Master HTTP port |
| `WAFFER_PUBLIC_URL` | - | Base URL embedded in Agent installers |
| `WAFFER_SESSION_SECRET` | `auto` | HMAC cookie secret |
| `WAFFER_ADMIN_PASS` | - | Optional initial password on first boot |
| `WAFFER_TRAFFIC_RETENTION_DAYS` | `14` | Max age of `traffic_events` |
| `WAFFER_TRAFFIC_MAX_ROWS` | `50000` | Row cap for `traffic_events` |
| `WAFFER_FINDINGS_RETENTION_DAYS` | `30` | Max age of non-`open` `findings` (`open` kept) |
| `WAFFER_FINDINGS_MAX_ROWS` | `20000` | Row cap for `findings` (`open` prioritized) |

</details>

<details>
<summary>🛠️ Local Development &amp; Offline Model Training</summary>

```bash
go test -count=1 -v ./...          # Run all Go unit & integration tests
make build-all                     # Build Master + Linux/macOS/Windows binaries
make run-master                    # Run Master locally
python3 scripts/train_judol_model.py  # Re-train & export Pure-Go Judol weights
```

</details>
