# [CASE-04] Ransomware Pre-Encryption Chain: Kerberoasting ➔ PsExec ➔ Shadow Copy Deletion

| Field | Value |
|---|---|
| **Case ID** | `CASE-04` (Simulated Lab Scenario) |
| **Severity / Verdict** | `CRITICAL` — `True Positive (Ransomware Disrupted Pre-Encryption)` |
| **Affected Asset(s)** | `dc-lab-01` (`10.0.10.10`), `file-srv-01` (`10.0.20.50`) |
| **Attack Vector** | Compromised domain user ➔ Kerberoasting ➔ SMB/PsExec Lateral Movement |
| **Log Sources Analyzed** | Windows Security (`4769`, `4624`, `7045`), Sysmon (EID 1, 3) |

---

## 1. Executive Summary
Early detection of an RC4 Kerberoasting burst (`Event ID 4769`, encryption `0x17`) alerted the SOC before full domain encryption occurred. Investigation revealed the attacker cracked a weak SQL service account password (`svc_sql_legacy`), pivoted to `file-srv-01` via PsExec (`Event ID 7045`), and attempted to delete Volume Shadow Copies (`vssadmin delete shadows /all /quiet`), at which point EDR containment halted encryption.

---

## 2. Attack Timeline (UTC)
| Time (UTC) | Source | Event / Command / Artifact | Stage |
|---|---|---|---|
| `21:12:04` | DC Security `4769` | `wkstn-dev-09` requested 7 RC4 (`0x17`) TGS tickets including `svc_sql_legacy` within 4 seconds | Credential Access (`T1558.003`) |
| `21:48:19` | `file-srv-01` `4624` | `svc_sql_legacy` network logon (`LogonType 3`) from `10.0.15.29` | Lateral Movement |
| `21:48:24` | `file-srv-01` `7045` | Service installed: `PSEXESVC` (`%SystemRoot%\PSEXESVC.exe`) | Lateral Movement (`T1021.002`) |
| `21:48:31` | Sysmon EID 1 | `PSEXESVC.exe` ➔ `cmd.exe /c vssadmin.exe delete shadows /all /quiet` | Impact (`T1490`) |

---

## 3. Root Cause Analysis
1. Legacy service account `svc_sql_legacy` was still configured with RC4 Kerberos encryption (`msDS-SupportedEncryptionTypes` missing AES-256) and had a weak 9-character password.
2. `svc_sql_legacy` had excessive local Administrator privileges on `file-srv-01` (violating Tiering / Least Privilege).

---

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `Account` | `svc_sql_legacy` | Kerberoasted & abused service account |
| `Service` | `PSEXESVC` | PsExec remote execution artifact |
| `Command` | `vssadmin.exe delete shadows /all /quiet` | Pre-ransomware backup inhibition |

---

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Credential Access | `T1558.003` | Kerberoasting | Burst of `Event ID 4769` with `TicketEncryptionType: 0x17` |
| Lateral Movement | `T1021.002` | SMB/Windows Admin Shares | `PSEXESVC` installation (`Event ID 7045`) |
| Impact | `T1490` | Inhibit System Recovery | `vssadmin delete shadows /all /quiet` |

---

## 6. Containment, Eradication & Remediation
- **Containment:** Isolate `wkstn-dev-09` and `file-srv-01`; disable `svc_sql_legacy` and reset KRBTGT twice if Domain Admin exposure is suspected.
- **Eradication:** Remove `PSEXESVC` service and staging binaries; verify offline/immutable backups are intact.
- **Remediation:** Migrate service accounts to **gMSA** (240-byte auto-rotated passwords) and enforce **AES-256** Kerberos; deploy Sigma rule `t1558_003_kerberoasting_4769.yml`.
