# Mini SOAR Automation (n8n + Docker + VirusTotal + AbuseIPDB + Telegram)

![SOAR](https://img.shields.io/badge/SOAR-n8n%20%7C%20Python%20Runner-ff6d5a)
![ThreatIntel](https://img.shields.io/badge/Threat%20Intel-VirusTotal%20v3%20%7C%20AbuseIPDB%20v2-0d6efd)
![Alerting](https://img.shields.io/badge/Alerting-Telegram%20Bot%20API-26a5e4)

An end-to-end **Mini SOAR** alert enrichment and automated escalation pipeline. Receives SIEM webhook alerts, extracts public IOCs (IPv4, Domain, SHA-256) while filtering private RFC1918 assets, enriches them via **VirusTotal v3** & **AbuseIPDB v2**, computes a composite risk score, and dispatches actionable summaries + containment recommendations to **Telegram** when the score exceeds the configured threshold (`>= 50`).

Includes **both**:
1. An importable **n8n visual workflow** (`workflows/siem_ioc_enrichment_telegram.json`) + `docker-compose.yml`
2. A zero-dependency **Python Mini-SOAR runner** (`src/mini_soar_runner.py`) with `--mock` offline mode and local Webhook server (`--serve`) so anyone can test the full pipeline without Docker or live API keys.

---

## Workflow Architecture

```mermaid
flowchart LR
    SIEM["SIEM Alert<br/>(Webhook POST JSON)"] --> EXT["Extract Public IOCs<br/>IP / Domain / SHA-256<br/>(Filter RFC1918)"]
    EXT --> VT["VirusTotal v3 API<br/>(Malicious Engines)"]
    EXT --> AB["AbuseIPDB v2 API<br/>(Confidence Score)"]
    VT & AB --> AGG["Composite Risk Scorer<br/>0 - 100 + Verdict"]
    AGG --> COND{"Risk Score >= 50?"}
    COND -- Yes --> TG["Telegram SOC Bot<br/>Summary + Block Advice"]
    COND -- No --> LOG["Log Only<br/>(Suppress Alert Noise)"]
```

---

## Quick Start

### Option A — Run Offline Demo Immediately (Python, No Docker / API Keys)
```bash
# Run unit tests (4/4 PASS)
python -m unittest discover -s tests -v

# Simulate a malicious SIEM webhook alert (triggers Telegram escalation)
python src/mini_soar_runner.py --payload samples/siem_alert_payload.json --mock

# Simulate a benign alert (suppressed below threshold)
python src/mini_soar_runner.py --payload samples/benign_alert_payload.json --mock

# Or start local HTTP webhook server on port 8088
python src/mini_soar_runner.py --serve --port 8088 --mock
```

### Option B — Run n8n Visually via Docker Compose
1. Copy `.env.example` to `.env` and fill in `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
2. Start n8n:
   ```bash
   docker compose up -d
   ```
3. Open `http://localhost:5678` → **Import from File** → select `workflows/siem_ioc_enrichment_telegram.json` → Activate workflow.
4. Send a test SIEM alert to `http://localhost:5678/webhook/siem-alert`:
   ```bash
   curl -X POST http://localhost:5678/webhook/siem-alert \
     -H "Content-Type: application/json" \
     -d @samples/siem_alert_payload.json
   ```

---

## Repository Structure
```text
mini-soar-automation/
├── docker-compose.yml                         # n8n container definition
├── .env.example                               # API key template (no secrets)
├── workflows/
│   └── siem_ioc_enrichment_telegram.json      # Importable n8n SOAR workflow
├── src/
│   └── mini_soar_runner.py                    # Zero-dependency Python SOAR engine & webhook server
├── samples/
│   ├── siem_alert_payload.json                # Malicious NemesIIS + C2 + Hash sample
│   └── benign_alert_payload.json              # Benign CDN sample (below threshold)
└── tests/
    └── test_soar.py                           # Automated unit tests
```
