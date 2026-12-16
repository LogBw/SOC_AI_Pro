# SOC Read-Only Auto-Tracer (SIEM & SOAR Triage Engine)

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(stdlib%20only)-brightgreen)
![Safety](https://img.shields.io/badge/SIEM%20Access-2--Layer%20Read--Only-red)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

An automated, **strictly read-only** SOC Tier 1/2 incident triage and deep investigation engine built in pure Python (zero third-party dependencies). Designed for **MaxPatrol 10 SIEM** (PDQL) and in-house **SOAR** platforms, it automates multi-hop context gathering, process lineage reconstruction, threat intelligence enrichment, and structured triage reporting — **without ever modifying incidents, rules, or assets on the SIEM**.

---

## Key Capabilities

- **2-Layer Read-Only Safety Guard:**
  - *Layer 1 (RBAC):* Uses read-only SIEM/SOAR credentials (or PAM session cookie).
  - *Layer 2 (Code-level Endpoint Whitelist):* Every HTTP request is validated against `ALLOWED_ENDPOINTS` (`mp_readonly.py`) and strict method/parameter allowlists (`soar_readonly.py`). `PUT`, `PATCH`, `DELETE`, and any write/close/assign endpoint raise `ReadOnlyViolation` before leaving the host.
- **2-Level Process Lineage Reconstruction (7-Day Lookback):**
  - Traces `Child ➔ Parent ➔ Grandparent` PIDs directly from correlation events, automatically expanding the PDQL search window up to **7 days** to resolve long-running daemons (`k3s`, `containerd`, `sshd`, `cron`).
- **Multi-Hop Jump Host Attribution (`recv_ipv4`):**
  - Automatically attributes shared/service account activity (`ops_admin`, `root`) back to the real human operator by chaining SSH/RDP `src.ip` ➔ Jump/Terminal Server (`recv_ipv4`) ➔ Interactive RDP/Unlock logon (`EventID 4624/1149`, 8-hour window).
- **Specialized Threat Analyzers:**
  - **Web Attack & NemesIIS (`CVE-2026-142748`) Detector:** Analyzes HTTP status distributions, detects NemesIIS pre-auth RCE signatures (`/.../`, `/(X(`, Unicode delimiters `%E2%80%A8`/`U+2028`, `WinSxS`) even on **HTTP 500** responses, and checks `w3wp.exe` post-exploitation child processes.
  - **Falco Runtime & Kubernetes Audit (73 Rules):** Maps container escape (`T1611`), fileless `memfd_create` (`T1620`), and K8s RBAC/Secret abuse against `config/falco_k8s_rules.json`.
  - **IOC & VirusTotal v3 Enrichment:** Separates Inbound vs. Outbound flows, filters infrastructure whitelists (`config/ioc_whitelist.json`), and queries VirusTotal v3 with a built-in **1-hour TTL cache** to respect free-tier rate limits.
- **Privacy-Preserving AI Analysis (`DataMasker`):**
  - Optional `--ai gemini` / `--ai ollama` triage with `--mask` to anonymize hostnames, usernames, and internal IPs using word-boundary tokens (`HOST_1`, `USER_1`, `IP_1`) before sending data to external LLMs, then unmasking locally.
- **5-Condition SOC Closure Checklist & Templates:**
  - Evaluates Remote Login (4h), Privilege Escalation, Malicious/C2/Credential indicators, Persistence, and Lateral Movement, generating ready-to-paste ticket notes and IT/Security escalation notices.

---

## Architecture

```mermaid
flowchart LR
    SIEM["MaxPatrol 10 SIEM<br/>(Read-Only API / PDQL)"]
    SOAR["In-House SOAR<br/>(GET-Only Whitelist)"]
    VT["VirusTotal v3<br/>(Public IOCs + 1h Cache)"]
    LLM["Optional AI Engine<br/>(Gemini / Local Ollama)"]

    subgraph Guard["2-Layer Read-Only Guard"]
        MP["src/mp_readonly.py<br/>ALLOWED_ENDPOINTS"]
        SR["src/soar_readonly.py<br/>SAFE_VALUE + Method Lock"]
    end

    subgraph Engine["src/trace_incident.py — Deep Auto-Tracer"]
        CTX["Context Extractor<br/>Host / IP / User / TS"]
        PROC["2-Level Process Lineage<br/>Parent -> Grandparent (7d)"]
        JUMP["Multi-Hop Jump Attribution<br/>src.ip -> recv_ipv4 -> RDP"]
        SPEC["Analyzers<br/>NemesIIS | Falco/K8s | IOC"]
        MASK["DataMasker<br/>Mask -> LLM -> Unmask"]
        EVAL["5-Condition Evaluator<br/>Risk Score & Verdict"]
    end

    OUT["Outputs<br/>Colored CLI | Markdown | JSON"]

    SIEM <--> MP
    SOAR <--> SR
    MP --> CTX
    CTX --> PROC & JUMP & SPEC
    SPEC <--> VT
    PROC & JUMP & SPEC --> EVAL
    EVAL <--> MASK
    MASK <--> LLM
    EVAL --> OUT
```

---

## Quick Start (Offline Demo — No SIEM Required)

Requires **Python 3.10+** (no `pip install` needed). Run any of the 3 built-in mock scenarios immediately:

### 1. Linux SSH + Multi-Hop Jump Host Attribution
```bash
python src/trace_incident.py --mock --mock-scenario linux --note
```
Demonstrates attributing `ops_admin` on `app-web-01` back through Jump Server `jump-term-01` (`10.0.10.23`) to real user `alice.nguyen` (`10.0.5.42`).

### 2. NemesIIS (`CVE-2026-142748`) IIS/ASP.NET Pre-Auth RCE
```bash
python src/trace_incident.py --mock --mock-scenario nemesiis --note
```
Demonstrates detecting NemesIIS payload indicators (`/(X(A))/.../`, `%E2%80%A8`, `WinSxS`) across HTTP `500`/`200` responses plus `w3wp.exe -> powershell.exe -enc` post-exploitation (`CRITICAL 100/100`).

### 3. Falco Runtime Critical — Container Escape (`T1611`)
```bash
python src/trace_incident.py --mock --mock-scenario falco --note
```
Demonstrates mapping a Falco `release_agent` container escape event against the 73-rule Falco/K8s catalog (`CRITICAL`).

---

## Connecting to a Live SIEM (Optional)

1. Copy `.env.example` to `.env` and fill in your **read-only** credentials (never commit `.env`):
   ```bash
   cp .env.example .env
   ```
2. Common commands:
   ```bash
   # List latest incidents
   python src/trace_incident.py --list --lookback-hours 24 --limit 10

   # Trace specific incidents with VirusTotal enrichment
   python src/trace_incident.py INC-100042 INC-100043 --vt --note

   # Continuous read-only watch mode (scans New incidents every 60s)
   python src/trace_incident.py --latest 5 --status New --vt --watch 60

   # Trace with anonymized AI summary
   python src/trace_incident.py INC-100042 --ai gemini --mask
   ```

---

## Repository Structure

```text
soc-readonly-tracer/
├── src/
│   ├── mp_readonly.py         # MaxPatrol 10 read-only client (ALLOWED_ENDPOINTS guard)
│   ├── soar_readonly.py       # In-house SOAR read-only client (method & path guard)
│   ├── trace_incident.py      # Deep Auto-Tracer, Jump attribution, NemesIIS/Falco/VT engine
│   └── triage_report.py       # Heuristic quick-scoring report generator
├── config/
│   ├── falco_k8s_rules.json   # 25 Falco Runtime + 48 Kubernetes Audit rules (MITRE mapped)
│   ├── ioc_whitelist.json     # Example infrastructure IP roles & whitelist
│   └── soar_endpoints.json    # Declarative read-only SOAR operation allowlist
├── docs/
│   └── pdql_reference.md      # 26 production PDQL filters (Linux, Windows/Sysmon, WAF, FW, K8s)
├── tests/
│   └── test_tracer.py         # Automated unit & security regression tests
├── .env.example               # Environment variable template (no secrets)
├── .gitignore
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Tests verify:
- Read-only endpoint & HTTP method enforcement (`ReadOnlyViolation` on writes/path traversal)
- False-positive regressions (`>> /var/log` append, normal `root as root` daemons, Jump Host exclusion from Lateral Movement, container runtime domains excluded from VT)
- NemesIIS (`CVE-2026-142748`) HTTP 500, `w3wp.exe` RCE, and WAF 403 scenarios
- `DataMasker` word-boundary masking & lossless unmasking
- All 3 offline `--mock` scenarios
