# [CASE-05] Kubernetes Pod Compromise & `release_agent` Container Escape (Falco Runtime)

| Field | Value |
|---|---|
| **Case ID** | `CASE-05` (Simulated Lab Scenario) |
| **Severity / Verdict** | `CRITICAL` — `True Positive (Container Escape Attempt)` |
| **Affected Asset(s)** | `k8s-worker-02` (`10.0.30.12`), Pod `billing-api-7d9f8c` (`namespace: prod-app`) |
| **Attack Vector** | Exploited web app inside over-privileged container (`privileged: true`) |
| **Log Sources Analyzed** | Falco Runtime Alerts, Kubernetes Audit Logs, Node `auditd` |

---

## 1. Executive Summary
Falco Runtime triggered a **Critical** alert (`Detect release_agent File Container Escapes`) on Kubernetes worker node `k8s-worker-02`. Investigation showed a vulnerable Java microservice inside a misconfigured `privileged: true` pod spawned `/bin/sh` (`Run shell untrusted`) and attempted to mount cgroups and write a host-level escape script into `release_agent`.

---

## 2. Attack Timeline (UTC)
| Time (UTC) | Source | Event / Command / Artifact | Stage |
|---|---|---|---|
| `09:08:42` | Falco (`Notice`) | `Run shell untrusted`: `java` ➔ `/bin/sh` inside pod `billing-api-7d9f8c` | Execution (`T1059.004`) |
| `09:09:15` | Falco (`Warning`) | `Read sensitive file untrusted`: `cat /var/run/secrets/kubernetes.io/serviceaccount/token` | Credential Access (`T1552.007`) |
| `09:10:00` | Falco (`Critical`) | `Detect release_agent File Container Escapes`: `/bin/sh -c echo /tmp/escape.sh > /tmp/cgrp/release_agent` | Privilege Escalation (`T1611`) |
| `09:10:04` | K8s Audit (`Warning`) | `K8s Secret Get Unsuccessfully Tried` by `system:serviceaccount:prod-app:default` | Discovery |

---

## 3. Root Cause Analysis
1. Deployment manifest for `billing-api` erroneously enabled `securityContext.privileged: true`, granting full `CAP_SYS_ADMIN` capabilities inside the container.
2. No Pod Security Admission (`restricted` profile) or admission controller (OPA Gatekeeper / Kyverno) blocked privileged deployments in `prod-app`.

---

## 4. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
|---|---|---|
| `Pod` | `prod-app/billing-api-7d9f8c` | Compromised workload |
| `Command` | `echo /tmp/escape.sh > /tmp/cgrp/release_agent` | cgroup `release_agent` escape technique |
| `Falco Rule` | `Detect release_agent File Container Escapes` | Critical runtime detection (`T1611`) |

---

## 5. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Evidence |
|---|---|---|---|
| Execution | `T1059.004` | Unix Shell | Java app spawned `/bin/sh` (`Run shell untrusted`) |
| Credential Access | `T1552.007` | Container API / SA Token | Read ServiceAccount JWT token |
| Privilege Escalation | `T1611` | Escape to Host | Writing payload to cgroup `release_agent` |

---

## 6. Containment, Eradication & Remediation
- **Containment:** Cordon node `k8s-worker-02`; apply deny-all `NetworkPolicy` to `billing-api-7d9f8c`; capture forensic snapshot before terminating pod.
- **Eradication:** Delete compromised pod, inspect host `/tmp/` and systemd units on `k8s-worker-02`, rotate `prod-app` Secrets and ServiceAccount tokens.
- **Remediation:** Remove `privileged: true`, set `allowPrivilegeEscalation: false` & `readOnlyRootFilesystem: true`, enforce Kubernetes Pod Security Standards (`restricted`) via Admission Controller.
