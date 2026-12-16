# [CASE-01] IIS / ASP.NET Pre-Auth RCE via NemesIIS (CVE-2026-142748)

| Field | Value |
|---|---|
| **Case ID** | `CASE-01` (Simulated Lab Scenario) |
| **Severity / Verdict** | `CRITICAL` — `True Positive (Exploited)` |
| **Affected Asset(s)** | `web-iis-01` (`10.0.20.30`, Windows Server 2022 + IIS 10 + .NET Framework 4.8) |
| **Attack Vector** | Unauthenticated ASP.NET Dynamic Compilation Code Injection (`CVE-2026-142748`) |
| **Log Sources Analyzed** | IIS W3C Logs, HTTPERR Logs, Sysmon (EID 1, 3, 11), Perimeter WAF |

---

## 1. Executive Summary
An external threat actor (`198.51.100.77`) exploited an unpatched IIS/ASP.NET server (`web-iis-01`) using **NemesIIS (`CVE-2026-142748`)**. Despite the initial exploit probe returning **HTTP 500**, ASP.NET compiled and executed the attacker's inline payload under `w3wp.exe`, spawning an encoded PowerShell process that staged a `.aspx` webshell and initiated outbound C2 beaconing.

---

## 2. Attack Timeline (UTC)
| Time (UTC) | Source | Event / Command / Artifact | Stage |
|---|---|---|---|
| `08:15:18` | IIS W3C | `GET /(X(A))/.../Windows/WinSxS/default.aspx?x=%E2%80%A8#if` from `198.51.100.77` ➔ `HTTP 500` | Initial Access (`T1190`) |
| `08:15:21` | Sysmon EID 1 | `w3wp.exe` ➔ `csc.exe` compiling dynamic assembly in `Temporary ASP.NET Files` | Execution |
| `08:15:24` | Sysmon EID 1 | `w3wp.exe` ➔ `powershell.exe -NoP -NonI -W Hidden -enc SQBFAFgA...` | Execution (`T1059.001`) |
| `08:15:29` | Sysmon EID 11 | File created: `C:\inetpub\wwwroot\portal\App_Themes\health.aspx` | Persistence (`T1505.003`) |
| `08:15:35` | Sysmon EID 3 | `powershell.exe` ➔ `198.51.100.77:443` (`evil-c2-stage.xyz`) | Command & Control (`T1071.001`) |

---

## 3. Root Cause Analysis
1. `web-iis-01` had not installed Microsoft's **December 2026 .NET Framework security update** patching `CVE-2026-142748`.
2. Combining legacy multi-dot path traversal (`/.../`), cookieless session smuggling (`/(X(A))/`), and Unicode line separators (`%E2%80%A8`) desynchronized IIS and `aspnet_filter.dll`, triggering on-the-fly compilation inside `w3wp.exe`.
3. **Key SOC Lesson:** Initial triage must **never** dismiss HTTP 500 responses on NemesIIS payloads as "failed attempts" — dynamic compilation executes before the exception returns HTTP 500.

---

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `IPv4` | `198.51.100.77` | Exploit source & C2 listener (RFC 5737 lab IP) |
| `Domain` | `evil-c2-stage.xyz` | Outbound PowerShell C2 destination |
| `URI Pattern` | `/(X(A))/.../Windows/WinSxS/default.aspx?x=%E2%80%A8#if` | NemesIIS exploit string |
| `File Path` | `C:\inetpub\wwwroot\portal\App_Themes\health.aspx` | Dropped ASPX webshell |

---

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Initial Access | `T1190` | Exploit Public-Facing Application | NemesIIS (`CVE-2026-142748`) HTTP request |
| Execution | `T1059.001` | PowerShell | `w3wp.exe` spawned encoded `powershell.exe` |
| Persistence | `T1505.003` | Web Shell | Dropped `health.aspx` in `wwwroot` |
| Command & Control | `T1071.001` | Web Protocols | Outbound HTTPS callback to `198.51.100.77:443` |

---

## 6. Containment, Eradication & Remediation
- **Containment:** Isolate `web-iis-01` via EDR; block `198.51.100.77` and `evil-c2-stage.xyz` on perimeter WAF/Firewall.
- **Eradication:** Remove `health.aspx`, clear `Temporary ASP.NET Files`, audit local admin accounts & scheduled tasks.
- **Remediation:** Apply December 2026 .NET Framework patch + **reboot**; **rotate ASP.NET `machineKey`** in `web.config`; deploy Sigma rule `t1190_nemesiis_cve_2026_142748.yml` and `w3wp.exe` child-process alerting.
