# [CASE-XX] Incident Title

| Field | Value |
|---|---|
| **Case ID** | `CASE-XX` |
| **Severity / Verdict** | `CRITICAL / HIGH / MEDIUM` — `True Positive` |
| **Affected Asset(s)** | `<hostname> (<lab-ip>)` |
| **Attack Vector** | `<Initial Access Vector>` |
| **Log Sources Analyzed** | `<SIEM, Sysmon, IIS, auditd, PCAP, Falco...>` |

---

## 1. Executive Summary
*(2–3 sentences summarizing what happened, business impact, and containment outcome.)*

## 2. Attack Timeline (UTC)
| Time (UTC) | Source | Event / Command / Artifact | Stage |
|---|---|---|---|
| `HH:MM:SS` | `<LogSource>` | `<Observed Evidence>` | `<MITRE Tactic>` |

## 3. Root Cause Analysis
*(Technical explanation of the vulnerability, misconfiguration, or user action that enabled initial access and escalation.)*

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `IPv4` | `198.51.100.x` | Attacker source / C2 |
| `SHA-256` | `<hash>` | Dropped payload |

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Initial Access | `Txxxx` | `<Name>` | `<Evidence>` |

## 6. Containment, Eradication & Remediation
- **Containment (Immediate):** ...
- **Eradication:** ...
- **Remediation & Detection Hardening:** ...
