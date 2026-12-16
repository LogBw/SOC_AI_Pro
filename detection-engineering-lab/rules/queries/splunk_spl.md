# Splunk SPL Detection Queries (6 MITRE ATT&CK Techniques)

## 1. PowerShell Encoded Command (`T1059.001`)
```spl
index=windows (EventCode=1 OR EventCode=4688)
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*-enc *" OR CommandLine="*-EncodedCommand *" OR CommandLine="*-e *")
(CommandLine="*-NoP*" OR CommandLine="*-W Hidden*" OR CommandLine="*Bypass*" OR CommandLine="*FromBase64String*" OR CommandLine="*IEX*")
NOT (ParentImage IN ("*\\CcmExec.exe", "*\\MonitoringHost.exe") AND User="NT AUTHORITY\\SYSTEM")
| table _time, host, User, ParentImage, Image, CommandLine
```

## 2. LSASS Memory Credential Dump (`T1003.001`)
```spl
index=windows EventCode=10 TargetImage="*\\lsass.exe"
GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")
NOT SourceImage IN ("*\\MsMpEng.exe", "*\\cyserver.exe", "*\\csrss.exe", "*\\wininit.exe", "*\\services.exe", "*\\svchost.exe", "*\\Taskmgr.exe")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(GrantedAccess) as access by host, SourceImage, TargetImage
```

## 3. Scheduled Task Persistence (`T1053.005`)
```spl
index=windows EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
(CommandLine="*powershell*" OR CommandLine="*cmd.exe /c*" OR CommandLine="*mshta*" OR CommandLine="*\\Users\\Public\\*" OR CommandLine="*\\Temp\\*" OR CommandLine="*ProgramData*")
NOT CommandLine IN ("*MicrosoftEdgeUpdate*", "*GoogleUpdateTaskMachine*", "*OneDrive Standalone Update*")
| table _time, host, User, ParentImage, CommandLine
```

## 4. Kerberoasting — RC4 TGS Request (`T1558.003`)
```spl
index=windows EventCode=4769 Ticket_Encryption_Type=0x17 Failure_Code=0x0
Service_Name!="*$" Service_Name!="krbtgt" Account_Name!="*$"
| bucket _time span=5m
| stats dc(Service_Name) as unique_spns values(Service_Name) as spns count by _time, Account_Name, Client_Address
| where unique_spns >= 3 OR count >= 5
```

## 5. Brute-Force Authentication (`T1110.001`)
```spl
index=windows EventCode=4625 Logon_Type IN (3, 10) Sub_Status IN ("0xc000006a", "0xc000006d")
NOT Source_Network_Address IN ("10.0.50.20", "127.0.0.1")
| bucket _time span=5m
| stats count as failed_attempts dc(Account_Name) as target_users values(Account_Name) as users by _time, Source_Network_Address, host
| where failed_attempts >= 10
```

## 6. NemesIIS (`CVE-2026-142748`) IIS RCE & `w3wp.exe` Post-Exploitation (`T1190`)
```spl
index=iis (cs_uri_stem="*/.../*" AND (cs_uri_stem="*/(X(*" OR cs_uri_stem="*/(S(*" OR cs_uri_stem="*WinSxS*" OR cs_uri_query="*%E2%80%A8*" OR cs_uri_query="*#if*"))
| table _time, host, c_ip, cs_method, sc_status, cs_uri_stem, cs_uri_query
```
```spl
/* Post-Exploitation: w3wp.exe spawning shell */
index=windows EventCode=1 ParentImage="*\\w3wp.exe"
Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe", "*\\whoami.exe", "*\\ipconfig.exe", "*\\net.exe", "*\\certutil.exe", "*\\bitsadmin.exe")
| table _time, host, User, ParentImage, Image, CommandLine
```
