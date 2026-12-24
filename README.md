# Blue Team & SOC Analyst Portfolio (`SOC_AI_Pro`)

![Role](https://img.shields.io/badge/Focus-SOC%20Analyst%20%7C%20Blue%20Team%20%7C%20Detection%20Engineering-0b5ed7)
![SIEM](https://img.shields.io/badge/SIEM-QRadar%20%7C%20Splunk%20%7C%20MaxPatrol%2010%20%7C%20Elastic-198754)
![EDR](https://img.shields.io/badge/EDR%2FContainer-Cortex%20XDR%20%7C%20Falco%20%7C%20Kubernetes-6f42c1)
![Automation](https://img.shields.io/badge/Automation-Python%20%7C%20PowerShell%20%7C%20Bash%20%7C%20SOAR-fd7e14)

A curated portfolio of hands-on **Blue Team**, **SOC Automation**, **Detection Engineering**, and **Incident Investigation** projects built from real-world SOC L1/L2 operations.

> **Security & Privacy Note:** Every project in this repository uses sanitized schemas, synthetic/lab telemetry, and offline mock datasets. No real credentials, internal IP addresses, or production customer data are included.

---

## Projects Overview

| # | Project | Focus Area | Tech Stack | Status |
|---|---|---|---|---|
| **1** | **[SOC Read-Only Auto-Tracer](./soc-readonly-tracer/)** | Automated SIEM/SOAR Triage & Deep Lineage Tracing | Python (stdlib), MaxPatrol PDQL, VirusTotal v3, Falco/K8s, NemesIIS (`CVE-2026-142748`) | **Completed** |
| **2** | **[Home Lab Detection Engineering](./detection-engineering-lab/)** | Threat Simulation, Sigma/SPL/KQL/PDQL Rules & FP Tuning | Sysmon, Splunk, Elastic, MaxPatrol 10, Atomic Red Team, Sigma, MITRE ATT&CK | **Completed** |
| **3** | **[Mini SOAR Automation](./mini-soar-automation/)** | Alert Enrichment & Automated SOC Notification Pipeline | Docker, n8n, Python, VirusTotal v3, AbuseIPDB v2, Telegram | **Completed** |
| **4** | **[SOC Case Investigation Write-ups](./soc-case-writeups/)** | End-to-End IR Reports (Timeline ➔ Root Cause ➔ IOC ➔ MITRE) | IIS/NemesIIS, Phishing/LSASS, Linux Jump Attribution, Kerberoasting, K8s/Falco | **Completed** |
| **5** | **[AI-SOC Pro · Fast Trace 0.6](./detection-engineering-lab/soc-triage/)** | Process, login and firewall triage with draft tickets | Python, unittest, synthetic events | **81 tests passed** |

[Run the offline demo](./detection-engineering-lab/soc-triage/#try-it-in-one-minute) to investigate three alerts and see which evidence still needs verification.

---

## Featured Project: [1. SOC Read-Only Auto-Tracer](./soc-readonly-tracer/README.md)

An automated, **strictly read-only** SOC triage engine built in zero-dependency Python:
- **2-Layer Read-Only Guard:** Combines RBAC read-only credentials with code-level endpoint & HTTP method allowlists (`ReadOnlyViolation` blocks all writes/closes/mutations).
- **2-Level Process Lineage (7-Day Lookback):** Reconstructs `Child ➔ Parent ➔ Grandparent` execution chains across long-running daemons.
- **Multi-Hop Jump Host Attribution:** Chains SSH/RDP `src.ip` ➔ `recv_ipv4` ➔ RDP EventID `4624/1149` to identify the real human operator behind shared accounts.
- **Specialized Threat Detectors:** Built-in **NemesIIS (`CVE-2026-142748`)** detection (including HTTP 500 & `w3wp.exe` child-process checks), **73 Falco Runtime & K8s Audit rules**, VirusTotal v3 with 1-hour TTL cache, and `DataMasker` for privacy-preserving AI summaries.
- **Verified Offline:** Includes 3 `--mock` scenarios (`linux`, `nemesiis`, `falco`) and an automated `unittest` suite (`9/9 PASS`).

```bash
cd soc-readonly-tracer
python -m unittest discover -s tests -v
python src/trace_incident.py --mock --mock-scenario nemesiis --note
```

---

## Core Blue Team Skills Demonstrated

- **SIEM & Log Analysis:** IBM QRadar, Splunk (SPL), RSA NetWitness, MaxPatrol 10 (PDQL), Elastic Security / Kibana (KQL)
- **Endpoint, Cloud & Container:** Palo Alto Cortex XDR, Windows Event Logs (`4624`, `4688`, `4104`, Sysmon), Linux (`auditd`, `syslog`, `sshd`, `sudo`), Falco Runtime, Kubernetes Audit
- **Network & Web Security:** IIS, F5 WAF, CheckPoint, FortiGate, Palo Alto Firewall, DNS & PCAP analysis
- **Security Automation:** Python REST API & Read-Only Tooling, PowerShell, Bash, Threat Intel Enrichment (VirusTotal / AbuseIPDB)
