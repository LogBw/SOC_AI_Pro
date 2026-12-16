# MaxPatrol 10 SIEM — PDQL Filter Reference

## UNIX_PROCESS_EXECVE
`select(time, recv_time, event_src.host, subject.account.session_id, subject.account.name, object.account.name, datafield4, object.process.cmdline, object.process.id, object.process.parent.id, object.account.group, object.process.cwd) | sort(time desc)`

## UNIX_NETWORK_CONNECT
`select(time, event_src.host, msgid, subject.account.name, object.process.name, object.process.id, src.ip, dst.ip, dst.port) | sort(time desc)`

## UNIX_FILE_ACCESS
`select(time, event_src.host, msgid, subject.account.name, object.process.name, object.path, object.fullpath, status) | sort(time desc)`

## UNIX_login
`select(time, recv_time, src.ip, event_src.host, recv_ipv4, subject.account.id, subject.account.name, subject.account.session_id, msgid, action, status) | sort(time desc)`

## UNIX_SYSLOG (sshd, sudo, cron, systemd, envoy-access, bankgw, hostd…)
`select(time, event_src.host, event_src.title, msgid, subject.account.name, src.ip, dst.ip, action, status, text) | sort(time desc)`

## WINDOWS_LOGIN_4624_4625
`select(time, event_src.host, src.ip, recv_ipv4, msgid, logon_type, subject.account.name, object.account.name, datafield7, logon_service, action, status) | sort(time desc)`

## WINDOWS_KERBEROS_NTLM_4768_4769_4771_4776
`select(time, event_src.host, src.ip, src.host, msgid, subject.account.name, object.account.name, object.name, status) | sort(time desc)`

## WINDOWS_ACCOUNT_4720_4726_4728_4732_4740
`select(time, event_src.host, msgid, subject.account.name, object.account.name, object.name, src.host, action, status) | sort(time desc)`

## WINDOWS_PROCESS (Sysmon 1 / 4688)
`select(time, event_src.host, msgid, subject.account.name, object.process.name, object.process.fullpath, object.process.cmdline, object.process.id, object.process.parent.name, object.process.parent.cmdline, object.process.parent.id) | sort(time desc)`

## WINDOWS_NETWORK (Sysmon 3)
`select(time, event_src.host, subject.account.name, object.process.name, src.ip, src.port, dst.ip, dst.host, dst.port) | sort(time desc)`

## WINDOWS_DNS (Sysmon 22)
`select(time, event_src.host, subject.account.name, object.process.name, object.query) | sort(time desc)`

## WINDOWS_PROCESS_ACCESS (Sysmon 8_10, lsass)
`select(time, event_src.host, msgid, subject.account.name, subject.process.name, subject.process.fullpath, object.process.name, object.name, datafield1, datafield2) | sort(time desc)`

## WINDOWS_FILE_CREATE
`select(time, recv_time, recv_ipv4, msgid, subject.account.name, subject.process.fullpath, subject.process.id, object.name, object.fullpath, object.storage.fullpath) | sort(time desc)`

## WINDOWS_SERVICE_4697_7045
`select(time, recv_time, recv_ipv4, msgid, subject.account.name, action, object.type, object.process.name, object.process.cmdline, object.fullpath, datafield1, object.process.parent.cmdline, subject.process.id, subject.process.parent.id, object.value) | sort(time desc)`

## WINDOWS_SCHEDULE_4698_4702
`select(time, recv_time, recv_ipv4, msgid, subject.account.name, action, object.type, object.process.name, object.process.cmdline, object.fullpath, datafield1, object.process.parent.cmdline, subject.process.id, subject.process.parent.id, object.value) | sort(time desc)`

## WINDOWS_ACESS_SHARE_5140_5145
`select(time, recv_ipv4, src.ip, msgid, subject.account.name, object, object.name, object.fullpath, object.storage.fullpath) | sort(time desc)`

## WINDOWS_POWERSHELL
`select(time, recv_time, recv_ipv4, msgid, object.account.name, object.fullpath, object.process.cmdline as commandline, object.process.id as pid, chain_id) | sort(time desc)`

## WINDOWS_REGISTRY
`select(time, event_src.host, recv_ipv4, subject.account.name, action, status, subject.process.name, subject.process.fullpath, object.new_value, object.fullpath, subject.process.id, msgid) | sort(time desc)`

## WAF_F5
`select(time, recv_time, event_src.host, src.ip, datafield15, datafield17, object.query, src.host, object.application.name, dst.port, object.state, datafield5 as xff, datafield4 as attack_type, datafield3 as fullrequest) | sort(time desc)`

## DNS_SERVER
`select(time, event_src.host, src.ip, object.query, action, status) | sort(time desc)`

## CHECKPOINT_SMARTDEFENSE
`select(time, event_src.host, src.ip, datafield11 as proxy_src_ip, dst.ip, dst.host, dst.port, action, status, datafield6 as protection_name)`

## FORTI_FW
`select(time, event_src.host, src.ip, dst.ip, dst.host, src.port, dst.port, action, status, importance, datafield9, datafield3) | sort(time desc)`

## FORTI_VPN
`select(time, event_src.host, subject.account.name, src.ip, dst.ip, action, status, reason) | sort(time desc)`

## PALOALTO_FW
`select(time, event_src.host, src.ip, dst.ip, dst.host, src.port, dst.port, object.name, action, status, importance, datafield9, datafield3, datafield2) | sort(time desc)`

## CORTEX_XDR
`select(time, src.host, subject.account.name, datafield1 as incident, datafield5, datafield6, reason, object.process.parent.name, object.process.parent.cmdline, object.process.cmdline) | sort(time desc)`

## FALCO_K8S
`select(time, event_src.host, msgid, subject.account.name, object.process.name, object.process.cmdline, object.path, reason, text) | sort(time desc)`
