# SOC Case Investigation Write-ups (Incident Response Portfolio)

![Format](https://img.shields.io/badge/Structure-Timeline%20%7C%20Root%20Cause%20%7C%20IOC%20%7C%20MITRE%20%7C%20Remediation-198754)
![Cases](https://img.shields.io/badge/Write--ups-5%20End--to--End%20Cases-0b5ed7)

A structured collection of **SOC Tier 2 Incident Investigation Write-ups** covering Web/IIS RCE, Phishing/Credential Theft, Linux Jump-Host Attribution, Ransomware Pre-Encryption, and Kubernetes Container Escape. Every report follows a standardized IR structure: **Executive Summary ➔ Timeline (UTC) ➔ Root Cause ➔ IOCs ➔ MITRE ATT&CK Mapping ➔ Containment, Eradication & Remediation**.

---

## Case Index

| Case | Title | Domain | Key MITRE Techniques | Verdict |
|---|---|---|---|---|
| **[CASE-01](./cases/01-web-attack-nemesiis-rce.md)** | IIS / ASP.NET Pre-Auth RCE via NemesIIS (`CVE-2026-142748`) | Web / IIS / EDR | `T1190`, `T1059.001`, `T1505.003`, `T1071.001` | CRITICAL — Exploited |
| **[CASE-02](./cases/02-phishing-macro-credential-theft.md)** | Spear-Phishing Macro ➔ Encoded PowerShell ➔ LSASS Dump | Phishing / Endpoint | `T1566.001`, `T1059.001`, `T1105`, `T1003.001` | CRITICAL — True Positive |
| **[CASE-03](./cases/03-linux-compromise-jump-host-attribution.md)** | Linux Compromise, Cron Persistence & Multi-Hop Jump Attribution | Linux / AD / PAM | `T1078`, `T1021.004`, `T1059.004`, `T1053.003` | HIGH — True Positive |
| **[CASE-04](./cases/04-ransomware-lateral-movement-kerberoasting.md)** | Ransomware Pre-Encryption: Kerberoasting ➔ PsExec ➔ Shadow Copies | Active Directory / IR | `T1558.003`, `T1021.002`, `T1490` | CRITICAL — Disrupted |
| **[CASE-05](./cases/05-k8s-container-escape-falco.md)** | Kubernetes Pod Compromise & `release_agent` Container Escape | Cloud / K8s / Falco | `T1059.004`, `T1552.007`, `T1611` | CRITICAL — Escape Attempt |

---

## Reusable Template
- [SOC IR Write-up Template](./templates/soc_writeup_template.md) — Ready for adding new CyberDefenders / LetsDefend / BTLO lab write-ups.
