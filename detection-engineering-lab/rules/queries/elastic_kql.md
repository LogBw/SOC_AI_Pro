# Elastic Security KQL Detection Queries (6 MITRE ATT&CK Techniques)

## 1. PowerShell Encoded Command (`T1059.001`)
```kql
event.code: ("1" or "4688") and process.name: ("powershell.exe" or "pwsh.exe")
and process.command_line: (*-enc* or *-EncodedCommand* or *-ec*)
and process.command_line: (*-NoP* or *-W Hidden* or *Bypass* or *FromBase64String* or *IEX*)
and not (process.parent.name: ("CcmExec.exe" or "MonitoringHost.exe") and user.name: "SYSTEM")
```

## 2. LSASS Memory Credential Dump (`T1003.001`)
```kql
event.code: "10" and winlog.event_data.TargetImage: *\\lsass.exe
and winlog.event_data.GrantedAccess: ("0x1010" or "0x1410" or "0x1438" or "0x143a" or "0x1fffff")
and not winlog.event_data.SourceImage: (*\\MsMpEng.exe or *\\cyserver.exe or *\\csrss.exe or *\\wininit.exe or *\\services.exe or *\\svchost.exe or *\\Taskmgr.exe)
```

## 3. Scheduled Task Persistence (`T1053.005`)
```kql
event.code: "1" and process.name: "schtasks.exe" and process.command_line: */create*
and process.command_line: (*powershell* or *cmd.exe /c* or *mshta* or *Users\\Public* or *\\Temp\\* or *ProgramData*)
and not process.command_line: (*MicrosoftEdgeUpdate* or *GoogleUpdateTaskMachine* or *OneDrive Standalone Update*)
```

## 4. Kerberoasting — RC4 TGS Request (`T1558.003`)
```kql
event.code: "4769" and winlog.event_data.TicketEncryptionType: "0x17" and winlog.event_data.Status: "0x0"
and not winlog.event_data.ServiceName: (*$ or "krbtgt")
and not winlog.event_data.TargetUserName: *$
```

## 5. Brute-Force Authentication (`T1110.001`)
```kql
event.code: "4625" and winlog.logon.type: ("Network" or "RemoteInteractive")
and winlog.event_data.SubStatus: ("0xc000006a" or "0xc000006d")
and not source.ip: ("10.0.50.20" or "127.0.0.1")
```

## 6. NemesIIS (`CVE-2026-142748`) IIS RCE & `w3wp.exe` Post-Exploitation (`T1190`)
```kql
(url.path: */.../* and (url.path: (*/\(X\(* or */\(S\(* or *WinSxS*) or url.query: (*%E2%80%A8* or *%E2%80%9C* or *#if*)))
```
```kql
/* Post-Exploitation: w3wp.exe spawning shell */
event.code: "1" and process.parent.name: "w3wp.exe"
and process.name: ("cmd.exe" or "powershell.exe" or "pwsh.exe" or "whoami.exe" or "ipconfig.exe" or "net.exe" or "certutil.exe")
```
