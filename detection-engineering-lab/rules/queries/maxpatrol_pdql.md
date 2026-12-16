# MaxPatrol 10 PDQL Detection Queries (6 MITRE ATT&CK Techniques)

## 1. PowerShell Encoded Command (`T1059.001`)
```sql
msgid in ["1", "4688"] and object.process.name in ["powershell.exe", "pwsh.exe"]
and object.process.cmdline matches ".*(-enc|-EncodedCommand|-ec)\\s+.*"
and object.process.cmdline matches ".*(-NoP|-W Hidden|Bypass|FromBase64String|IEX).*"
and not (object.process.parent.name in ["CcmExec.exe", "MonitoringHost.exe"] and subject.account.name = "system")
| select(time, event_src.host, subject.account.name, object.process.parent.name, object.process.cmdline)
| sort(time desc)
```

## 2. LSASS Memory Credential Dump (`T1003.001`)
```sql
msgid = "10" and object.process.name = "lsass.exe"
and datafield1 in ["0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff"]
and not subject.process.name in ["MsMpEng.exe", "cyserver.exe", "csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "Taskmgr.exe"]
| select(time, event_src.host, subject.account.name, subject.process.fullpath, object.process.name, datafield1)
| sort(time desc)
```

## 3. Scheduled Task Persistence (`T1053.005`)
```sql
(msgid = "4698" or (msgid = "1" and object.process.name = "schtasks.exe" and object.process.cmdline matches ".*/create.*"))
and object.process.cmdline matches ".*(powershell|cmd\\.exe /c|mshta|Users\\\\Public|\\\\Temp\\\\|ProgramData).*"
| select(time, event_src.host, subject.account.name, object.process.parent.cmdline, object.process.cmdline)
| sort(time desc)
```

## 4. Kerberoasting — RC4 TGS Request (`T1558.003`)
```sql
msgid = "4769" and status = "success" and datafield2 = "0x17"
and not object.name matches ".*\\$$" and object.name != "krbtgt"
| select(time, event_src.host, src.ip, subject.account.name, object.name, status)
| sort(time desc)
```

## 5. Brute-Force Authentication (`T1110.001`)
```sql
msgid = "4625" and logon_type in ["3", "10"]
and not src.ip in ["10.0.50.20", "127.0.0.1"]
| select(time, event_src.host, src.ip, logon_type, object.account.name, status)
| sort(time desc)
```

## 6. NemesIIS (`CVE-2026-142748`) IIS RCE & `w3wp.exe` Post-Exploitation (`T1190`)
```sql
(object.path matches ".*/\\.\\.\\./.*" or object.query matches ".*/\\.\\.\\./.*")
and (object.path matches ".*/\\([XS]\\(.*" or object.query matches ".*(%E2%80%(8B|9C|9D|A8)|WinSxS|#if).*")
| select(time, event_src.host, src.ip, datafield15, datafield17, object.path, object.query)
| sort(time desc)
```
```sql
/* Post-Exploitation: w3wp.exe spawning shell */
msgid in ["1", "4688"] and object.process.parent.name = "w3wp.exe"
and object.process.name in ["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "ipconfig.exe", "net.exe", "net1.exe", "certutil.exe"]
| select(time, event_src.host, subject.account.name, object.process.parent.name, object.process.cmdline)
| sort(time desc)
```
