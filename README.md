# Cybersecurity Portfolio: Incident Response & Forensics

**David Lunceford** · Cloud Computing, BYU-Idaho · CYBER 201 final project (Fall 2026)
**Target role:** Cloud Security / SOC Analyst (incident response)

I built and tested an incident response capability across a Linux server and a simulated cloud. I responded to a server compromise by hand, automated the response to cloud attacks, then examined the compromised server's disk forensically and automated a hardened recovery. Everything follows **NIST SP 800-61 Rev. 3 / CSF 2.0** and is mapped to **MITRE ATT&CK**.

## The three incidents

| | Incident | What I did | Reviewer |
|---|---|---|---|
| **1** | [Linux server: brute force, backdoor admin, cron beacon](interview-1-linux-ir/) | Live response: volatile evidence first, `auth.log` analysis, SHA-256 hashes, chain of custody, contain, eradicate, key-only SSH | Nathan Lunceford |
| **2** | [Cloud: stolen access key, malware calling home](interview-2-cloud-ir/) | Automated detection and response: key disabled and server quarantined in seconds, legal hold, evidence snapshot, least privilege | Brother Hamilton |
| **3** | [Forensics on the Interview 1 server](interview-3-forensics/) | Hash-verified disk copy, Autopsy analysis of what survived the cleanup, one-command hardened recovery (`harden.sh`) | Brother Godfrey |

## Documents

| Document | Purpose |
|---|---|
| [IR Plan](docs/IR-PLAN.md) | Roles, severity levels, communication, evidence handling, containment and recovery rules |
| [PB-01: Compromised Linux host](playbooks/PB-01-compromised-linux-host.md) | Step-by-step commands |
| [PB-02: Compromised cloud key / workload](playbooks/PB-02-compromised-cloud-credentials-and-workload.md) | Automated cloud response |
| [PB-03: Disk forensics and recovery](playbooks/PB-03-disk-forensics-and-recovery.md) | Acquire, verify, analyze, harden |
| [IR-001](interview-1-linux-ir/INCIDENT-REPORT-IR-001.md) · [IR-002](interview-2-cloud-ir/INCIDENT-REPORT-IR-002.md) · [IR-001-F](interview-3-forensics/FORENSIC-REPORT-IR-001-F.md) | Incident and forensic reports |
| [Lessons learned](docs/LESSONS-LEARNED.md) | Every incident → a concrete change |
| [Project plan](docs/PROJECT-PLAN.md) | Goals, changes from the original plan, feedback applied, time |

## Skills shown

Linux live response (`ps`, `ss`, `w`, `grep`/`awk` log analysis) · evidence integrity (SHA-256, chain of custody, order of volatility) · automated cloud IR design (GuardDuty → EventBridge → Lambda pattern, least privilege, legal hold) · infrastructure as code (Docker Compose) · disk forensics (Autopsy) · hardening automation (Bash, SSH, fail2ban, unattended upgrades) · PowerShell.

## Repository layout

```
docs/                    IR plan, project plan, lessons learned
playbooks/               PB-01, PB-02, PB-03
interview-1-linux-ir/    incident report + evidence/ (hashed)
interview-2-cloud-ir/    incident report + lab/ (runnable in GitHub Codespaces)
interview-3-forensics/   forensic report + scripts/ (acquire, verify, preflight, harden)
```

## Ethics

All testing was on systems I own or am authorized to use. Attacks were simulated and self-contained. Credentials in this repo are fake lab values.
