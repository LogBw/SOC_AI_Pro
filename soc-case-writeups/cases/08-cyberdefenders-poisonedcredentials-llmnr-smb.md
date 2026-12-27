# [CASE-08] Internal LLMNR/NBT-NS Poisoning, NTLM Credential Compromise & SMB Lateral Access (`PoisonedCredentials`)

| Field | Value |
|---|---|
| **Case ID** | `CASE-08` (CyberDefenders — `PoisonedCredentials` PCAP Investigation) |
| **Severity / Verdict** | `HIGH` — `True Positive (Credential Capture & SMB Lateral Movement)` |
| **Affected Asset(s)** | `192.168.232.162`, `192.168.232.176`, `AccountingPC` |
| **Attack Vector** | LLMNR / NBT-NS Name Resolution Poisoning ➔ NTLMv2 Capture ➔ SMB Lateral Access |
| **Log Sources Analyzed** | Internal Network Packet Capture (Wireshark: `llmnr`, `nbns`, `ntlmssp`, `smb2`) |

---

## 1. Executive Summary
Network forensics investigation of `PoisonedCredentials` identified an internal Adversary-in-the-Middle attack initiated by rogue host `192.168.232.215`. By responding with poisoned LLMNR/NBT-NS name resolution replies to mistyped broadcast queries (`fileshaare` from `192.168.232.162` and queries from `192.168.232.176`), the attacker captured and compromised credentials for account `janesmith`, then used them to access `AccountingPC` over SMB.

---

## 2. Attack Sequence
| Phase | Source / Target | Observed Network Activity | MITRE Stage |
|---|---|---|---|
| **1. Mistyped Name Query** | `192.168.232.162` ➔ Multicast/Broadcast | Legitimate host queried non-existent share name `fileshaare` via fallback name resolution (LLMNR/NBT-NS) | Trigger |
| **2. Poisoned Responses** | `192.168.232.215` ➔ `192.168.232.162`, `192.168.232.176` | Rogue host spoofed authoritative name responses pointing victims to itself (`192.168.232.215`) | Credential Access (`T1557.001`) |
| **3. Credential Compromise** | Victim ➔ `192.168.232.215` | Victims attempted SMB authentication to the rogue host, exposing Net-NTLMv2 challenge/response for `janesmith` | Credential Access |
| **4. SMB Lateral Access** | `192.168.232.215` ➔ `AccountingPC` | Attacker authenticated via SMB using compromised `janesmith` credentials to access `AccountingPC` | Lateral Movement (`T1021.002`) |

---

## 3. Technical Investigation & Root Cause Analysis
1. **Detecting Spoofed Name Resolution:**
   Filtered `llmnr` and `nbns` traffic in Wireshark to isolate broadcast/multicast lookup failures (`fileshaare` from `192.168.232.162`) and traced all unsolicited response packets back to a single rogue MAC/IP (`192.168.232.215`), confirming a second targeted victim (`192.168.232.176`).
2. **Identifying Compromised Credentials & SMB Pivot:**
   Inspected `ntlmssp` and `smb2` session setup packets (`NTLMSSP_AUTH`) to confirm account `janesmith` and correlated subsequent authenticated SMB connections targeting `AccountingPC`.
3. **Root Cause:**
   - **LLMNR** and **NetBIOS Name Service (NBT-NS)** fallback protocols were enabled on internal Windows endpoints.
   - **SMB Signing** was not enforced across all hosts, and `janesmith` used a crackable password with access permissions on `AccountingPC`.

---

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `IPv4` | `192.168.232.215` | Rogue host performing LLMNR/NBT-NS poisoning & SMB access |
| `IPv4` | `192.168.232.162`, `192.168.232.176` | Victim workstations receiving poisoned responses |
| `Query` | `fileshaare` | Mistyped share name triggering fallback broadcast resolution |
| `Account` | `janesmith` | Compromised domain/local user account |
| `Hostname` | `AccountingPC` | Target system accessed via SMB |

---

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Credential Access | `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | Rogue `192.168.232.215` poisoned `192.168.232.162` & `192.168.232.176` |
| Lateral Movement | `T1021.002` | Remote Services: SMB/Windows Admin Shares | Authenticated SMB access to `AccountingPC` as `janesmith` |

---

## 6. Containment, Eradication & Remediation
- **Containment:** Isolate rogue machine `192.168.232.215` from the network immediately; disable and force password reset for `janesmith`; review all SMB/WinRM/RDP logons on `AccountingPC` (Event ID `4624`, `5140`, `5145`).
- **Eradication:** Inspect `192.168.232.215` for Responder/Inveigh tooling or unauthorized dual-homed/VM interfaces and audit `AccountingPC` for persistence.
- **Remediation & Detection Hardening:**
  - Disable **LLMNR** via GPO (`Turn off multicast name resolution`) and disable **NetBIOS over TCP/IP** on all endpoints.
  - Enforce **SMB Signing** (`RequireSecuritySignature = 1`) and **Protected Users** group membership for sensitive accounts.
  - Deploy IDS/Zeek/SIEM alerts for anomalous spikes in internal LLMNR/NBT-NS responses from non-server workstations.
