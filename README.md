<div align="center">
  <img src="web/logo.png" alt="Waffer Logo" width="80" />
  <h1>Waffer</h1>
  <p><strong>Lightweight Agentic WAF &amp; Anti-Judol Defense</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
    <img src="https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows-10B981?style=flat-square" alt="Cross-Platform" />
    <img src="https://img.shields.io/badge/Mode-Zero--Config%20Auto-8B5CF6?style=flat-square" alt="Zero-Config Auto" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-F59E0B?style=flat-square" alt="Apache License 2.0" /></a>
  </p>

  <p>
    <a href="#-minimum-specs">Specs</a> &bull;
    <a href="#-install">Install</a> &bull;
    <a href="#%EF%B8%8F-how-it-works">Architecture</a> &bull;
    <a href="#%EF%B8%8F-config--dev">Config &amp; Dev</a>
  </p>
</div>

---

<table>
<tr>
<td width="50%">🛡️ <strong>Inline 403 Block</strong><br/>Blocks SQLi, XSS, LFI, RCE &amp; disguised spam before PHP runs</td>
<td width="50%">🤖 <strong>Hybrid Anti-Judol ML</strong><br/>Catches brand, emoji, Unicode &amp; leetspeak spam offline in Go</td>
</tr>
<tr>
<td>🔍 <strong>Live Malware &amp; Log Watch</strong><br/>Scans webshells, SEO cloaking &amp; attacker bursts in real time</td>
<td>🧠 <strong>AI Self-Hardening</strong><br/>Auto-patches bypasses with Shadow mode, 7d TTL &amp; Circuit Breaker</td>
</tr>
</table>

---

## 📋 Minimum Specs

<table>
<tr>
<th width="50%">🖥️ Web Server (Agent)</th>
<th width="50%">🐳 Dashboard Server (Master)</th>
</tr>
<tr>
<td>

- **OS**: Linux, macOS, or Windows (64-bit / ARM64)
- **CPU**: `1 vCPU`
- **RAM**: `512 MB` (uses `~15 MB` at runtime)
- **Disk**: `20 MB` free (`~7 MB` binary)
- **Stack**: Nginx / Apache / LiteSpeed + PHP-FPM (`403` block), or any access log stack

</td>
<td>

- **OS**: Linux (Docker), macOS, or Windows
- **CPU**: `1 vCPU`
- **RAM**: `1 GB` (Docker build) / `512 MB` (binary)
- **Disk**: `200 MB` free (auto-prunes old logs)
- **Port**: Open TCP `9090` for Agent sync

</td>
</tr>
</table>

---

## 🚀 Install

![Waffer 3-Step Install Flow](docs/install-flow.jpg)

**1️⃣ Master (`Docker`)**

```bash
# 🐧 Linux / 🍎 macOS                              # 🪟 Windows (PowerShell)
git clone https://github.com/kcnewb1e/waffer.git    git clone https://github.com/kcnewb1e/waffer.git
cd waffer && chmod +x install-master.sh             cd waffer; .\install-master.ps1
./install-master.sh
```

**2️⃣ Dashboard**

`🌐 http://YOUR-MASTER-IP:9090` ➔ `🔐 Set Admin Password` ➔ `➕ Agents ➔ + Add New Agent`

**3️⃣ Agent (on Target Web Server)**

```bash
# 🐧 Linux / 🍎 macOS
curl -sSL https://your-master/install/<token>.sh | sudo bash

# 🪟 Windows (PowerShell)
irm https://your-master/install/<token>.ps1 | iex
```

**4️⃣ External AI (Optional)**

`⚙️ Settings` ➔ `🤖 External AI Engine` ➔ `🔑 Paste Key` ➔ `⚡ Test AI Connection`

| 🟢 Gemini | 🔵 OpenAI | 🟣 Claude | 🟠 Custom OpenAI-Compatible |
| :--- | :--- | :--- | :--- |
| `gemini-2.5-flash` | `gpt-4o-mini` | `claude-3-5-haiku-latest` | Ollama, OpenRouter, Groq, vLLM (`Custom Base URL`) |

> 🔑 API keys stay only on **Master**. Without a key, Waffer still runs `15` RE2 rules &amp; the Pure-Go ML Judol engine locally.

---

## 🏗️ How It Works

![Waffer Architecture](docs/architecture.jpg)

![Waffer Detection Engine](docs/judol-hybrid-engine.jpg)

<p align="center">
  💉 <strong>SQLi / XSS / LFI / RCE</strong> &nbsp;&bull;&nbsp;
  🎰 <strong>Brand &amp; Unicode Judol</strong> &nbsp;&bull;&nbsp;
  🐚 <strong>Webshells &amp; Cloaking</strong> &nbsp;&bull;&nbsp;
  🕵️ <strong>Scanners &amp; Agentic Probes</strong>
</p>

| 🛡️ Request Pipeline | 🧠 AI Self-Hardening |
| :---: | :---: |
| ![Request Pipeline](docs/flow-defense-pipeline.jpg) | ![AI Self-Hardening](docs/flow-self-hardening.jpg) |

---

## ⚙️ Config &amp; Dev

<details>
<summary>🔧 <strong>Env Vars, Auto-Retention, Upgrades &amp; Local Build</strong></summary>

**Environment Variables ([`.env.example`](.env.example))**

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WAFFER_PORT` | `9090` | Master HTTP port |
| `WAFFER_PUBLIC_URL` | - | Public URL for generated Agent installers |
| `WAFFER_TRAFFIC_RETENTION_DAYS` / `MAX_ROWS` | `14` / `50000` | Auto-prune old `traffic_events` |
| `WAFFER_FINDINGS_RETENTION_DAYS` / `MAX_ROWS` | `30` / `20000` | Auto-prune non-`open` `findings` (`open` kept) |

**Upgrade Master &amp; Linux Agent**
```bash
# Master
git pull origin main && docker compose up -d --build

# Agent (or re-run your Step 3 one-liner)
curl -fsSL https://your-master/downloads/waffer-agent-linux-amd64 -o /usr/local/bin/waffer-agent.tmp \
  && chmod +x /usr/local/bin/waffer-agent.tmp \
  && mv /usr/local/bin/waffer-agent.tmp /usr/local/bin/waffer-agent \
  && systemctl restart waffer-agent
```

**Local Development**
```bash
go test -count=1 -v ./...             # Run tests
make build-all                        # Cross-compile Master + Agents
python3 scripts/train_judol_model.py  # Re-train Pure-Go Judol weights
```

</details>

---

## 📄 License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 kcnewb1e.
