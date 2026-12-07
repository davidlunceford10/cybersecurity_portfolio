# CYBER 201 Final Project Plan: Incident Response & Forensics (final version)

**Student:** David Lunceford · **Course:** CYBER 201, BYU-Idaho, Fall 2026
**Target role:** Cloud Security / SOC Analyst with an incident response focus
**Focus area:** *Incident Response and Forensics: how to learn about it and from it if/when something goes wrong.*
**Framework:** NIST SP 800-61 Rev. 3 / NIST CSF 2.0 (Detect → Respond → Recover, with lessons fed back into Identify and Protect)

## Interviews

| # | Reviewer | Goal | Delivered |
|---|---|---|---|
| 1 | Nathan Lunceford (Coopdiggity) | Respond to a compromised Linux host by hand | Brute force + backdoor + cron persistence detected, evidence hashed, chain of custody, contained, eradicated, key-only SSH. [IR-001](../interview-1-linux-ir/INCIDENT-REPORT-IR-001.md) |
| 2 | Brother Hamilton (cloud architecture) | Extend IR to the cloud and automate it | Container "cloud" lab: detector → event bus → responder disables a stolen key and quarantines an infected server automatically, with least privilege and legal hold. [IR-002](../interview-2-cloud-ir/INCIDENT-REPORT-IR-002.md) |
| 3 | Brother Godfrey (CYBER 201) | Mock job interview: portfolio, forensics, fixes, Q&A | Disk image of the Interview 1 server, SHA-256 verified, analyzed in Autopsy; automated hardened recovery (`harden.sh`); portfolio walkthrough; IR interview questions. [IR-001-F](../interview-3-forensics/FORENSIC-REPORT-IR-001-F.md) |

## Changes from the original plan (and why)

| Original | Final | Reason |
|---|---|---|
| Course VMware VM | WSL 2 Ubuntu | Real Linux kernel in a lightweight VM on my laptop; same IR process |
| AWS (CloudTrail, GuardDuty, EventBridge, Lambda, Terraform) | Docker containers in GitHub Codespaces, each standing in for one AWS service | Personal AWS account not activated in time; AWS Academy credits ran out. Same architecture, $0 |
| `dd`/`dc3dd` raw image | Hash-verified copy of the WSL virtual disk (`ext4.vhdx`), opened directly by Autopsy | The WSL disk *is* a single file; a raw `dd` of its virtual size (often 1 TB) would be huge, while the `.vhdx` file only holds the space actually used |
| Memory capture (AVML/LiME) | Skipped | Time; listed as a known limitation |
| Hardening changes listed | Hardening automated in `harden.sh` | Brother Hamilton: close known vulnerabilities and automate recovery |

## Feedback applied

| From | Feedback | Applied in |
|---|---|---|
| Nathan | Use SSH keys, not passwords | Interview 1 fix; Interview 2 server; `harden.sh` |
| Nathan | Always document evidence | Hashes, chain of custody, session recording in every interview |
| Nathan | Lock out password guessing | fail2ban in `harden.sh` |
| Brother Hamilton | Close known vulnerabilities while recovering | Security updates and automatic updates in `harden.sh`; IR plan §8 |
| Brother Hamilton | Automate response and recovery | Interview 2 responder; `harden.sh` |

## Time

| Part | Estimate | Actual |
|---|---|---|
| Interview 1 | 6 h | 4 h |
| Interview 2 | 7 h | 4 h 41 min |
| Interview 3 | 7 h | ____ |
| **Total** | **20 h** | ____ |

Tracked in Toggl.

## Ethics

All testing was on systems I own or am authorized to use. Attacks were simulated and self-contained, and all credentials are fake.
