# Forensic Report IR-001-F: Disk Examination of the IR-001 Server

| | |
|---|---|
| **Case** | IR-001-F (follows incident [IR-001](../interview-1-linux-ir/INCIDENT-REPORT-IR-001.md)) |
| **Examiner** | David Lunceford · **Reviewer:** Brother Godfrey |
| **Evidence** | `IR-001-F_wsl-disk.vhdx`: copy of the WSL 2 Ubuntu disk (`ext4.vhdx`) of host `horse` |
| **Authority** | Examiner owns the system; CYBER 201 coursework |
| **Tools** | PowerShell `Get-FileHash` (SHA-256), Autopsy `____` (version), `harden.sh` |
| **Playbook** | [PB-03](../playbooks/PB-03-disk-forensics-and-recovery.md) |

> Fill in the blanks (`____`) from your own acquisition and Autopsy results. Remove any row you didn't find. Don't claim findings you can't show.

## 1. Question

After the IR-001 cleanup, what can the disk itself still prove about the attack?

## 2. Acquisition and integrity

| Step | Time (UTC) | SHA-256 |
|---|---|---|
| WSL shut down; original hashed | ____ | `____` |
| Copy hashed, set read-only | ____ | `____` |
| Re-verified before analysis (`verify-image.ps1`) | ____ | `____` |
| Autopsy Data Source Integrity check | ____ | Verified / Failed |

Result: original and copy **match**. All analysis was done on the read-only copy. Full log: `chain_of_custody.txt`.
Note if Plan B was used: ____ (yes/no; if yes, date and reason)

## 3. Findings

| # | Artifact (path in image) | What it shows | Time | ATT&CK |
|---|---|---|---|---|
| 1 | `/var/log/auth.log____` | 6 `Failed password for testuser` from 127.0.0.1 | ____ | T1110 |
| 2 | same | `Accepted password for testuser` | ____ | T1078 |
| 3 | same | `sudo ... useradd ... sysbackup`, `usermod -aG sudo sysbackup` | ____ | T1136, T1098 |
| 4 | same | `sudo ... tee /etc/cron.d/sysupdate` | ____ | T1053.003 |
| 5 | `/etc/passwd-`, `/etc/group-` | `sysbackup` remains in the backup copies after deletion | ____ | T1136 |
| 6 | `/var/log/syslog____` | `CRON` ran the beacon command as root every minute | ____ | T1053.003 |
| 7 | `/etc/cron.d/` deleted entries | ____ (found / not recoverable) | ____ | T1053.003 |
| 8 | `/evidence/IR-001/` | Responder's live-response footprint (expected) | ____ | n/a |
| 9 | `/etc/ssh/sshd_config.d/00-hardening.conf` | Key-only SSH fix in place | ____ | Mitigation |

Screenshots: `screenshots/I3-__.png` (one per finding).

## 4. Timeline (rebuilt from the disk)

| Time (MST) | Event | Artifact |
|---|---|---|
| ____ | Brute force begins | #1 |
| ____ | Break-in | #2 |
| ____ | Backdoor admin created | #3 |
| ____ | Cron persistence installed | #4 |
| ____ | First beacon | #6 |
| ____ | Response and cleanup | #8, auth.log |
| ____ | Hardening applied | #9 |

Matches the live-response timeline in IR-001: ____ (yes / differences)

## 5. Limitations

- Copying the VHDX shows the allocated file system plus what ext4 keeps of deleted files. Deleted file contents are often unrecoverable on ext4.
- Live response (Interview 1) changed the system before imaging. Those changes are documented in the session log.
- No memory image (out of scope). Memory-only malware would be missed.

## 6. Conclusion

Even after the attacker's account and cron job were deleted, the disk still proves the brute force, the break-in, the backdoor account and the persistence, with timestamps. The analysis was done on a verified copy, and nothing changed the evidence.

## 7. Recovery (hardening applied after imaging)

`harden.sh --check` before: ____ [FIX] lines · after: all [OK]. Proven by: SSH password refused, fail2ban jail active, `admin-watch` alert on a test admin.
