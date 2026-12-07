# Incident Response Plan

**Owner:** David Lunceford · **Version:** 3.0 (Dec 2026) · **Framework:** NIST SP 800-61 Rev. 3 / NIST CSF 2.0
**Scope:** systems I own or am authorized to test: a WSL 2 Ubuntu lab server and a container "cloud" lab (stands in for AWS).

## 1. Purpose

Detect incidents quickly, contain them without destroying evidence, recover to a state that is *safer than before*, and turn every incident into a lasting fix.

## 2. Lifecycle

| CSF 2.0 function | Classic phase (800-61 Rev. 2) | What it means here |
|---|---|---|
| Govern, Identify, Protect | Preparation | This plan, playbooks, logging turned on, hardened baseline (`harden.sh`) |
| Detect | Detection & analysis | Logs and alerts: `auth.log`, audit trail, DNS/flow logs, detector findings, `admin-watch` |
| Respond | Containment, eradication | Lock or isolate first, collect evidence, then remove the attacker's footholds |
| Recover | Recovery | Patch, harden, verify, return to service |
| Identify / Protect (again) | Post-incident activity | Incident report and lessons learned, with every lesson becoming a change |

## 3. Roles (one-person lab, shown as a real team would split them)

| Role | Responsibility | In this lab |
|---|---|---|
| Incident lead | Declares the incident, sets severity, makes decisions | David |
| Analyst / responder | Collects evidence, contains, eradicates | David (or the automated responder in the cloud lab) |
| Forensic examiner | Images and analyzes disks, keeps chain of custody | David |
| Technical advisor | Reviews the response | Nathan Lunceford (Linux), Brother Hamilton (cloud architecture) |
| Management / legal | Approves shutdowns, legal holds and outside reporting | Brother Godfrey (course instructor) |

## 4. Severity levels

| Level | Example | Response time | Action |
|---|---|---|---|
| **SEV-1 Critical** | Confirmed admin/root compromise, active persistence, data at risk | Immediately | Contain now, notify the lead, start the evidence log |
| **SEV-2 High** | Stolen credentials used, malware calling home (C2) | Within 1 hour | Contain the account or host, preserve evidence |
| **SEV-3 Medium** | Brute-force attempts with no success, recon blocked by permissions | Same day | Investigate, block the source, watch for escalation |
| **SEV-4 Low** | Single failed login, policy question | Next business day | Log and review |

**Event vs. alert vs. incident:** one failed login is an *event*. A burst of failures is an *alert*. A successful break-in is an *incident*.

## 5. Communication

- Open a case ID (`IR-###`) and a working log with the first timestamp in **UTC**.
- SEV-1/2: tell the incident lead and management right away. Use a channel the attacker can't read (phone, not the compromised system).
- No public statements and no contact with the attacker.
- Close with a written incident report within 5 days.

## 6. Evidence handling

1. **Order of volatility (RFC 3227):** memory and running processes first, then network state, then disk, then logs and backups.
2. **Record everything:** `script` (terminal recording) or automated JSON logs.
3. **Integrity:** SHA-256 hash every item when it's collected and again before analysis. Matching hashes mean it is unchanged.
4. **Work on copies,** never originals. Originals are read-only or on legal hold.
5. **Chain of custody:** who collected what, when, how, where it is stored, and every handoff.
6. **Store evidence off the affected system** (external media or a separate account). In the lab it is a separate folder, which is noted as a limitation.

## 7. Containment rules

- **Contain before eradicating** (close the fire doors, then fight the fire).
- **Disable, don't delete:** lock accounts and deactivate keys. Deleting destroys evidence.
- **Isolate, don't power off:** quarantining keeps memory evidence. Pulling the plug loses it.
- **Automated response** acts only on high-severity findings (7.0 or higher) and only on resources labeled as lab workloads. An approval mode exists for cases where a false alarm would be costly.

## 8. Recovery standard (from Brother Hamilton's feedback)

A system does not return to service until known vulnerabilities are closed: security updates installed, attacker access removed, hardening applied, and the fix verified. Recovery is automated (`harden.sh`) so it is the same every time.

## 9. Playbooks

| ID | Scenario | File |
|---|---|---|
| PB-01 | Compromised Linux host (brute force, backdoor account, cron persistence) | [`playbooks/PB-01-compromised-linux-host.md`](../playbooks/PB-01-compromised-linux-host.md) |
| PB-02 | Compromised cloud credentials and infected cloud workload | [`playbooks/PB-02-compromised-cloud-credentials-and-workload.md`](../playbooks/PB-02-compromised-cloud-credentials-and-workload.md) |
| PB-03 | Disk forensics and hardened recovery | [`playbooks/PB-03-disk-forensics-and-recovery.md`](../playbooks/PB-03-disk-forensics-and-recovery.md) |

## 10. Ethics and authorization

Testing is done only on systems I own or am authorized to use. All attacks are simulated, stay inside the lab, and use fake credentials.

## Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | Nov 25, 2026 | First plan and PB-01 (Interview 1) |
| 2.0 | Dec 2, 2026 | Added cloud response, PB-02, automation and least privilege; Nathan's key-only SSH (Interview 2) |
| 3.0 | Dec 2026 | Added forensics (PB-03), recovery standard and automated hardening; Brother Hamilton's feedback (Interview 3) |
