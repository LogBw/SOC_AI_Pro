# Home Lab Setup & Atomic Red Team Simulation Guide

## 1. Lab Topology (2 Virtual Machines)
- **VM 1 — Windows Victim (`10.0.20.15`):** Windows 10 / Windows Server 2022
  - Sysmon v15+ with SwiftOnSecurity (or Olaf Hartong `sysmon-modular`) config
  - PowerShell ScriptBlock Logging (`Event ID 4104`) & Module Logging enabled
  - Windows Security Auditing (`4624`, `4625`, `4688` with command line, `4698`, `4769`)
  - Log shipper: Splunk Universal Forwarder or Elastic Winlogbeat
- **VM 2 — Linux SIEM (`10.0.20.10`):** Ubuntu 22.04 LTS
  - Splunk Enterprise Free **or** Elastic Security / Wazuh All-in-One

---

## 2. Install Sysmon & Enable Enhanced Logging (Windows VM)
```powershell
# Download Sysmon + SwiftOnSecurity configuration
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile C:\Temp\Sysmon.zip
Expand-Archive C:\Temp\Sysmon.zip -DestinationPath C:\Temp\Sysmon -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile C:\Temp\Sysmon\sysmonconfig.xml

# Install Sysmon
C:\Temp\Sysmon\Sysmon64.exe -accepteula -i C:\Temp\Sysmon\sysmonconfig.xml

# Enable PowerShell ScriptBlock Logging (Event ID 4104)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
```

---

## 3. Atomic Red Team Simulation Commands (Run ONLY in Isolated Lab VM)

Install `invoke-atomicredteam`:
```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing);
Install-AtomicRedTeam -getAtomics -Force
```

| Technique | Simulation Command | Expected Telemetry |
|---|---|---|
| **T1059.001** (PowerShell Encoded) | `Invoke-AtomicTest T1059.001 -TestNumbers 20` | Sysmon EID 1, Security EID 4688, PowerShell EID 4104 |
| **T1003.001** (LSASS Dump) | `Invoke-AtomicTest T1003.001 -TestNumbers 1,2` | Sysmon EID 10 (`TargetImage: lsass.exe`) |
| **T1053.005** (Scheduled Task) | `Invoke-AtomicTest T1053.005 -TestNumbers 1,2` | Sysmon EID 1 (`schtasks.exe /create`), Security EID 4698 |
| **T1558.003** (Kerberoasting) | `Invoke-AtomicTest T1558.003 -TestNumbers 1` | Security EID 4769 (`TicketEncryptionType: 0x17`) |
| **T1110.001** (Brute Force) | `Invoke-AtomicTest T1110.001 -TestNumbers 1` | Security EID 4625 (`LogonType 3/10`, `0xC000006A`) |
| **T1190** (NemesIIS HTTP Test) | Synthetic lab HTTP request against local test IIS listener | IIS W3C `cs-uri-stem`/`cs-uri-query`, Sysmon EID 1 (`ParentImage: w3wp.exe`) |

Cleanup after every test:
```powershell
Invoke-AtomicTest T1053.005 -Cleanup
```
