# Incident Report IR-002: Stolen Cloud Key and Infected Web Server

| | |
|---|---|
| **Date** | Dec 2, 2026 (live demo, recorded) |
| **System** | Container "cloud" lab in GitHub Codespaces (stands in for AWS) |
| **Severity** | SEV-2 (two incidents: credential misuse, C2 malware) |
| **Status** | Closed: contained and preserved automatically, then lab destroyed |
| **Responder** | Automated responder (Playbook #2) · **Owner:** David Lunceford · **Reviewer:** Brother Hamilton |
| **Playbook** | [PB-02](../playbooks/PB-02-compromised-cloud-credentials-and-workload.md) |

## Summary

**Incident A:** an attacker used a leaked access key (`LABKIRDEMOSTOLEN0001`) to run discovery calls. Only `sts:GetCallerIdentity` ("who am I?", which AWS always allows) worked. The key had no other permissions, so the next three calls were denied. Three denials tripped the detector, and the responder deactivated the key in about a second.
**Incident B:** simulated malware on the web server (`ir-demo-victim`) called home to `update-check.evil-c2.example` every 3 seconds. The detector matched the domain against threat intelligence. Within seconds, the responder moved the server to a network with no way in or out, placed a legal hold, captured running processes, snapshotted and hashed the disk, and wrote a case file. No human clicked anything. *(Simulated, self-contained lab with fake keys.)*

## Timeline (relative; exact times are in the recording and `./timeline.sh` output)

| T+ | Event |
|---|---|
| 0 s | **A:** `./attacker.sh` runs `sts:GetCallerIdentity`, `iam:ListUsers`, `ec2:DescribeInstances`, `s3:ListBuckets` with the stolen key |
| ~1 s | Audit trail logs each call: 1 allowed (`GetCallerIdentity`), 3 `AccessDenied`, all with the attacker's source IP |
| ~1–2 s | Detector: `Recon:IAMUser/AccessDeniedBurst`, severity 7.5, sent to the event bus |
| ~2–3 s | Responder: key set to **Inactive** (CONTAINED, DOCUMENTED) |
| later | A second attack attempt gets `InvalidClientTokenId`: the key is dead |
| 0 s | **B:** `./infect.sh` starts `malware.py`, which beacons every 3 s |
| ~3 s | Flow/DNS log records contact with the C2 domain |
| ~4 s | Detector: `Backdoor:Container/C&CActivity.B!DNS`, severity 8.0 |
| ~5 s | Responder: CONTAINED (quarantine network), PRESERVED (legal hold, `volatile.txt`, `inspect.json`, snapshot, `filesystem.tar` + SHA-256), DOCUMENTED (`case.json`, chain of custody) |
| after | Website returns 502 (cut off), beacons stopped, server still running for evidence |
| end | `./cleanup.sh` refused until `--release-hold`: evidence can't be deleted by accident |

## Findings and ATT&CK mapping

| Finding | Evidence | ATT&CK |
|---|---|---|
| Use of a leaked cloud key | Audit trail entries with key ID and source IP | T1078.004 Cloud Accounts |
| Discovery of users, servers and buckets | Denied calls listed in the finding | T1087.004, T1580, T1619 |
| Command-and-control beaconing | Flow log hits to `update-check.evil-c2.example`; `volatile.txt` shows `malware.py` running | T1071 Application Layer Protocol |

## Root cause

A long-lived access key leaked (scenario: committed to a public GitHub repo). The web server was infected (scenario: an unpatched application). Least privilege limited the damage: the leaked key could do nothing.

## What worked

- Detection to containment in seconds, with no human in the loop.
- Evidence was preserved before cleanup: quarantine, not deletion. Volatile data was captured first.
- Least privilege on the responder: it is refused on the admin key (`./least-privilege.sh`).
- Key-only SSH on the server (Nathan's Interview 1 feedback): password login refused (`./ssh-login.sh`).

## Reviewer feedback (Brother Hamilton)

- The architecture is sound; he wouldn't change it.
- **Close known vulnerabilities while recovering** before a system goes back into service.
- Automating both the threat response and the recovery is the right direction.

## Lessons learned → changes

| Lesson | Change |
|---|---|
| Recovery must remove known vulnerabilities, not just attacker access | Recovery standard in IR plan §8; `harden.sh` installs security updates and turns on automatic updates |
| Automate recovery as well as response | `harden.sh`: one repeatable command |
| A false alarm could take down production | Severity threshold (7.0 or higher) and approval mode |
| Long-lived keys leak | Production: short-lived credentials (roles), secret scanning on repos |
