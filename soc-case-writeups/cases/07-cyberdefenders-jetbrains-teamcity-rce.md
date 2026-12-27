# [CASE-07] JetBrains TeamCity Auth Bypass (`CVE-2024-27198`), Plugin Webshell & Docker Escape (`JetBrains`)

| Field | Value |
|---|---|
| **Case ID** | `CASE-07` (CyberDefenders — `JetBrains` PCAP Investigation) |
| **Severity / Verdict** | `CRITICAL` — `True Positive (Full CI/CD Compromise & Host Escape Attempt)` |
| **Affected Asset(s)** | TeamCity `2023.11.3 (build 147512)` in Docker (`172.17.0.2:8111`) on EC2 host (`172.31.25.119`, public `3.71.79.4:8111`) |
| **Attack Vector** | Unauthenticated Auth Bypass (`CVE-2024-27198`) ➔ Rogue Admin + Bearer Token ➔ Malicious Plugin JSP Webshell |
| **Log Sources Analyzed** | Packet Capture (`Capture.pcap` via Wireshark & `tshark` CLI) |

---

## 1. Executive Summary
Forensic analysis of `Capture.pcap` revealed a full compromise of an internet-exposed **JetBrains TeamCity `2023.11.3`** server running inside Docker on AWS EC2. An external attacker (`23.158.56.196`) exploited **`CVE-2024-27198`** to create a rogue `SYSTEM_ADMIN` account and API token without authentication, uploaded a malicious `.zip` plugin containing a `.jsp` webshell, tampered with `/tmp/Creds.txt` (`T1565.001`), and attempted Docker container escape (`T1611`) alongside EC2 IMDSv2 metadata token retrieval (`169.254.169.254`).

---

## 2. Attack Timeline (UTC)
| Time (UTC) | Source | Event / Command / Artifact | Stage |
|---|---|---|---|
| `2024-06-30 07:50:49` | `35.227.62.178` | `Discordbot/2.0` probed `3.71.79.4:8111` (`401 Unauthorized`, `WWW-Authenticate: Basic/Bearer`) | External Exposure |
| `2024-06-30 08:02:49` | `23.158.56.196` | `POST /hax?jsp=/app/rest/users;.jsp` created `SYSTEM_ADMIN` user `c91oyemw` (`CVE-2024-27198`) | Initial Access (`T1190`) / Persistence (`T1136.001`) |
| `2024-06-30 08:02:49+` | `23.158.56.196` | `POST /hax?jsp=/app/rest/users/id:2/tokens/mD5r0yemB0;.jsp` generated `Bearer` JWT token | Privilege Escalation (`T1098`) |
| `2024-06-30 08:02:51` | `23.158.56.196` | `POST /authenticationTest.html?csrf` authenticated with `Bearer` token to obtain CSRF token | Execution Prep |
| `2024-06-30 08:03:06–08:03:08` | `23.158.56.196` | `POST /admin/pluginUpload.html` (`application/zip`) ➔ `POST /admin/plugins.html` enabled plugin | Persistence (`T1505.003`) |
| `2024-06-30 08:03:57–08:19:49` | `23.158.56.196` | Executed OS commands via `POST /plugins/NSt8bHTg/NSt8bHTg.jsp` (`whoami`, `pwd`, `ls /opt/teamcity`, `cat /tmp/Creds.txt`) | Execution & Discovery |
| `2024-06-30` *(Frame `31124`)* | Webshell `NSt8bHTg.jsp` | `bash -c 'echo "username:a1l4m,password:youarecompromised" > /tmp/Creds.txt'` | Impact (`T1565.001`) |
| `2024-06-30` *(Frames `32003`–`32138`)* | Webshell `NSt8bHTg.jsp` | Executed `docker run --rm -it --privileged ubuntu`, `docker run --rm -it -v /:/host ubuntu chroot /host`, and `docker.sock` mount | Privilege Escalation (`T1611`) |
| `2024-06-30 08:05:52` | `172.31.25.119` | `PUT /latest/api/token` to `169.254.169.254` (AWS EC2 IMDSv2 token request) | Cloud Credential Discovery |

---

## 3. Technical Investigation & Root Cause Analysis
1. **Service Version & Exposure Verification:**
   Followed HTTP streams on port `8111` to extract `<server version="2023.11.3 (build 147512)">` from TeamCity's `/app/rest/server` XML response — a release directly vulnerable to `CVE-2024-27198` (patched in `2023.11.4`).
2. **Reconstructing the Auth Bypass & Token Abuse:**
   Used `tshark` to deduplicate all `http.authorization` headers (`Bearer eyJ0eXAiOiAiVENWMiJ9...`) and inspect `POST` bodies (`http.file_data` decoded from hex), confirming `c91oyemw` (`SYSTEM_ADMIN`) creation via the `/hax?jsp=/app/rest/users;.jsp` alternative-path bypass.
3. **Decoding Webshell Command History (`tshark` + Python):**
   Because packets were captured on both the host (`172.31.25.119`) and Docker bridge (`172.17.0.2`), filtered strictly on `ip.dst == 172.17.0.2 and http.request.uri contains "NSt8bHTg.jsp"` and URL-decoded `http.file_data` to reveal `/tmp/Creds.txt` tampering and three Docker escape commands (`--privileged`, `-v /:/host ... chroot /host`, `/var/run/docker.sock`).
4. **Root Cause:**
   - Unpatched TeamCity `2023.11.3` administrative port (`8111`) exposed directly to the public Internet (`3.71.79.4`).
   - Excessive host/Docker privileges available from the container context and unrestricted IMDS access.

---

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `IPv4` | `23.158.56.196` | Primary attacker exploiting `CVE-2024-27198` and invoking webshell |
| `URI Pattern` | `/hax?jsp=/app/rest/users;.jsp` | TeamCity authentication bypass path |
| `Account` | `c91oyemw` (`SYSTEM_ADMIN`) / `a1l4m` | Rogue admin account & tampered `Creds.txt` account |
| `Webshell` | `/plugins/NSt8bHTg/NSt8bHTg.jsp` | Deployed malicious TeamCity plugin webshell |
| `Container Escape` | `docker run --rm -it -v /:/host ubuntu chroot /host` | Host filesystem mount + `chroot` escape command |

---

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Initial Access | `T1190` | Exploit Public-Facing Application | `CVE-2024-27198` via `/hax?jsp=/app/rest/users;.jsp` |
| Persistence | `T1136.001` | Create Account: Local Account | Created rogue TeamCity `SYSTEM_ADMIN` (`c91oyemw`) |
| Persistence | `T1505.003` | Server Software Component: Web Shell | Uploaded & enabled `NSt8bHTg.jsp` plugin |
| Impact | `T1565.001` | Stored Data Manipulation | Overwrote `/tmp/Creds.txt` with false credentials |
| Privilege Escalation | `T1611` | Escape to Host | `docker run --rm -it -v /:/host ubuntu chroot /host` |

---

## 6. Containment, Eradication & Remediation
- **Containment:** Isolate EC2 host `172.31.25.119`, block `23.158.56.196`, revoke all TeamCity REST API tokens, and rotate IAM Role credentials associated with the EC2 instance profile (due to IMDS `169.254.169.254` access).
- **Eradication:** Terminate and rebuild the TeamCity container from a clean image; remove rogue admin accounts (`c91oyemw`) and plugin `NSt8bHTg`; audit host filesystem for backdoors introduced via `chroot /host`.
- **Remediation & Detection Hardening:**
  - Upgrade TeamCity On-Premises to `2023.11.4` or later; restrict port `8111` behind VPN / IP allowlist.
  - Never expose `/var/run/docker.sock` or `--privileged` / host `/` mounts to application containers; enable **Falco Runtime** rules (`Create Sensitive Mount Pod`, `Drop and execute new binary in container`).
  - Alert in SIEM/WAF on `?jsp=` path-bypass patterns against TeamCity and unexpected `169.254.169.254` IMDS requests.
