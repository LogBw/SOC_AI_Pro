# Home Lab Detection Engineering (Sysmon + Atomic Red Team + Sigma / SPL / KQL / PDQL)

![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)
![Rules](https://img.shields.io/badge/Sigma%20Rules-6%20Techniques-blue)
![SIEM](https://img.shields.io/badge/Queries-SPL%20%7C%20KQL%20%7C%20PDQL-brightgreen)
![Validation](https://img.shields.io/badge/Precision%20%26%20Recall-100%25%20(12%2F12%20Cases)-success)

A Detection-as-Code Blue Team engineering lab covering **6 high-priority MITRE ATT&CK techniques** (including **NemesIIS / `CVE-2026-142748`**). Each detection ships with a **Sigma rule**, translated queries for **Splunk (SPL)**, **Elastic (KQL)**, and **MaxPatrol 10 (PDQL)**, documented **False Positive tuning**, and an automated Python validation harness replaying labeled attack & benign telemetry.

---

## Detection Engineering Pipeline

```mermaid
flowchart LR
    ART["Atomic Red Team<br/>Attack Simulation"] --> WIN["Windows VM<br/>Sysmon + 4688/4104/4769/IIS"]
    WIN --> SIEM["SIEM Ingestion<br/>Splunk / Elastic / MaxPatrol"]
    SIEM --> SIGMA["Sigma Rules<br/>rules/sigma/*.yml"]
    SIGMA --> QUERIES["SIEM Queries<br/>SPL | KQL | PDQL"]
    QUERIES --> TUNE["FP Tuning<br/>docs/tuning_methodology.md"]
    TUNE --> CI["Automated Validator<br/>scripts/validate_detections.py"]
```

---

## MITRE ATT&CK Coverage Matrix

| MITRE ID | Technique | Severity | Sigma Rule | Primary Log Source |
|---|---|---|---|---|
| `T1059.001` | PowerShell Encoded Command | High | [t1059_001_powershell_encoded.yml](./rules/sigma/t1059_001_powershell_encoded.yml) | Sysmon EID 1 / Security 4688 / PS 4104 |
| `T1003.001` | LSASS Memory Credential Dump | Critical | [t1003_001_lsass_dump.yml](./rules/sigma/t1003_001_lsass_dump.yml) | Sysmon EID 10 (`ProcessAccess`) |
| `T1053.005` | Scheduled Task Persistence | High | [t1053_005_schtask_persistence.yml](./rules/sigma/t1053_005_schtask_persistence.yml) | Sysmon EID 1 / Security 4698 |
| `T1558.003` | Kerberoasting (RC4 TGS `0x17`) | High | [t1558_003_kerberoasting_4769.yml](./rules/sigma/t1558_003_kerberoasting_4769.yml) | Windows Security EID 4769 |
| `T1110.001` | Brute-Force Logon Failure Burst | Medium | [t1110_001_brute_force_4625.yml](./rules/sigma/t1110_001_brute_force_4625.yml) | Windows Security EID 4625 |
| `T1190` | **NemesIIS (`CVE-2026-142748`) IIS RCE** | Critical | [t1190_nemesiis_cve_2026_142748.yml](./rules/sigma/t1190_nemesiis_cve_2026_142748.yml) | IIS W3C Logs + Sysmon EID 1 (`w3wp.exe`) |

Multi-SIEM translated queries:
- [Splunk SPL Queries](./rules/queries/splunk_spl.md)
- [Elastic Security KQL Queries](./rules/queries/elastic_kql.md)
- [MaxPatrol 10 PDQL Queries](./rules/queries/maxpatrol_pdql.md)

---

## Quick Verification (Detection-as-Code Harness)

Run the zero-dependency validator to check Sigma metadata and replay all 12 labeled **True Positive (Attack)** and **False Positive (Benign Enterprise Noise)** telemetry events:

```bash
python scripts/validate_detections.py
```

---

## Documentation
- [Lab Setup & Atomic Red Team Commands](./docs/lab_setup.md)
- [False Positive Tuning Methodology](./docs/tuning_methodology.md)
