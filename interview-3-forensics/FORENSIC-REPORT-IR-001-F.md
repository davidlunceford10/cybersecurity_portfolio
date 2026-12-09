# Forensic Report IR-001-F: Disk Examination of the IR-001 Server

|                     |                                                                                             |
| ------------------- | ------------------------------------------------------------------------------------------- |
| **Case**      | IR-001-F (follows incident[IR-001](../interview-1-linux-ir/INCIDENT-REPORT-IR-001.md))         |
| **Examiner**  | David Lunceford ·**Reviewer:** Brother Godfrey                                       |
| **Evidence**  | `IR-001-F_wsl-disk.vhdx`: copy of the WSL 2 Ubuntu disk (`ext4.vhdx`) of host `horse` |
| **Authority** | Examiner owns the system; CYBER 201 coursework                                              |
| **Tools**     | PowerShell `Get-FileHash` (SHA-256), Autopsy 4.23.1, `harden.sh`                        |
| **Playbook**  | [PB-03](../playbooks/PB-03-disk-forensics-and-recovery.md)                                     |


## 1. Question

After the IR-001 cleanup, what can the disk itself still prove about the attack?

## 2. Acquisition and integrity

| Step                                               | Time (UTC)                | SHA-256                                                                                                      |
| -------------------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------ |
| WSL shut down; original hashed                     | 2026-12-09 06:15:26       | `1efa759c4fce8f0004d115185f499c114dccae1f27577d76d7958ac392538111`                                         |
| Copy hashed, set read-only                         | 2026-12-09 06:15:42       | `1efa759c4fce8f0004d115185f499c114dccae1f27577d76d7958ac392538111`                                         |
| Re-verified before analysis (`verify-image.ps1`) | 2026-12-09 06:16:01       | `1efa759c4fce8f0004d115185f499c114dccae1f27577d76d7958ac392538111`                                         |
| Autopsy Data Source Integrity check                | 2026-12-09, during ingest | Failed (expected, see note): calculated `b6d0167bbad314d7d019b2fe3ac5e723655674428a9aea9b09d2bf80359054d8` |
| Re-verified after analysis (`verify-image.ps1`)  | 2026-12-09 16:29:30       | `1efa759c4fce8f0004d115185f499c114dccae1f27577d76d7958ac392538111`                                         |

Result: original and copy **match**. All analysis was done on the read-only copy. Full log: `chain_of_custody.txt`.

Why Autopsy reported a failure: `Get-FileHash` hashes the `.vhdx` file itself (the container, including its VHDX headers and block tables). Autopsy reads through the container and hashes the virtual disk inside it, so its value (`b6d0…54d8`) is a hash of different data than the stored file hash (`1efa…8111`) and could never match it. The evidence file was re-hashed after Autopsy finished (16:29:30 UTC) and still matched the acquisition hash. It was still read-only, with a last write time of 06:15:25 UTC (the copy itself). Lesson: for container formats, record the hash the tool will actually compute, or verify the file hash outside the tool.

Custody note: the custody log gives the copy as 1,888,485,376 bytes. That size was read from the original *before* `wsl --shutdown`. The evidence file is 1,887,436,800 bytes (exactly 1 MiB smaller, most likely because the disk file shrank when WSL shut down). Both hashes were taken after shutdown and match, so the copy is exact; only the size label in the log is off. The log is append-only and was not edited. The 16:29:30 entry reads "before analysis" because that wording is fixed in the script; it was run after analysis.

Note if Plan B was used: no. The preflight found 8 of 9 artifacts, so the disk was imaged as it was. The IR-001 lab itself was run twice on 2026-11-25: the first attempt in the afternoon (the one documented in the IR-001 report), and a redo at about 23:03 MST because I thought the first attempt had gone wrong. Most artifacts on this disk come from the redo (see section 4).

## 3. Findings

| # | Artifact (path in image)                     | What it shows                                                      | Time | ATT&CK       |
| - | -------------------------------------------- | ------------------------------------------------------------------ | ---- | ------------ |
| 1 | `/var/log/auth.log`                        | 6 `Failed password for testuser` from 127.0.0.1 over two SSH connections (ports 38776 and 45840) | 2026-11-25 23:03:58–23:04:32 MST | T1110        |
| 2 | same                                         | `Accepted password for testuser` from 127.0.0.1 port 54482       | 2026-11-25 23:04:51 MST | T1078        |
| 3 | same                                         | `testuser` via sudo: `COMMAND=/usr/sbin/useradd -m -s /bin/bash sysbackup` (UID 1002), `chpasswd` (password set for `sysbackup`), `COMMAND=/usr/sbin/usermod -aG sudo sysbackup` | 2026-11-25 23:05:31, 23:05:40, 23:05:47 MST | T1136, T1098 |
| 4 | same                                         | `testuser` via sudo: `COMMAND=/usr/bin/tee /etc/cron.d/sysupdate` | 2026-11-25 23:05:52 MST | T1053.003    |
| 5 | `/etc/group-`                              | `sysbackup` remains in the backup copy after deletion: `sudo:x:27:davidlunceford10,testuser,sysbackup` and `sysbackup:x:1002:`. Current `/etc/group` (23:10:28) no longer has it. `/etc/passwd-` checked: already rolled over, no `sysbackup` | 2026-11-25 23:05:47 MST (`group-` modified) | T1136, T1098 |
| 6 | `/var/log/syslog`                          | `CRON ... (root) CMD (echo "beacon $(date)" >> /tmp/.beacon)` every minute as root (first lab attempt). At 15:16:48, `user@1001.service` (`testuser`) ended with `status=9/KILL`: the attacker's session was killed | 2026-11-25 14:52:01 (first) to 15:16:01 MST (last) | T1053.003    |
| 8 | `/evidence/IR-001/`                        | Responder's live-response footprint (expected): `auth.log` records `davidlunceford10` running `mkdir -p /evidence/IR-001`; folder holds `01_processes.txt` … `07_bad_cron.txt` and `hashes.sha256` (23:09:14) | 2026-11-25 23:06:09 MST (created) | n/a          |
| 9 | `/etc/ssh/sshd_config.d/00-hardening.conf` | Key-only SSH fix in place (26 bytes, owned by root)                | 2026-11-25 23:13:16 MST (created) | Mitigation   |

Screenshots (in `screenshots/`):
- One per finding: `I3-01.png`, `I3-02.png`, `I3-03.png`, `I3-04.png`, `I3-05a.png`, `I3-05b.png`, `I3-06.png`, `I3-06b.png` (first beacon 14:52:01), `I3-06c.png` (last beacon 15:16:01, session killed 15:16:48), `I3-08.png`, `I3-09.png`
- Integrity: `I3-10.png` (chain of custody), `I3-11.png` (Autopsy verification result)
- Recovery: `I3-12.png` (`harden.sh --check` after)

## 4. Timeline (rebuilt from the disk)

All times 2026-11-25. This is the 23:03 redo of the lab.

| Time (MST) | Event                      | Artifact     |
| ---------- | -------------------------- | ------------ |
| 23:03:58–23:04:32 | Brute force: 6 failed passwords for `testuser` | #1 |
| 23:04:51   | Break-in                   | #2           |
| 23:05:31–23:05:47 | Backdoor admin created (`useradd`, `chpasswd`, `usermod -aG sudo`) | #3 |
| 23:05:52   | Cron persistence installed | #4           |
| 23:06:01 (not confirmed) | First beacon: not confirmed in `syslog` for the redo. `auth.log` shows a root `CRON` session opening at 23:06:01, 9 s after `sysupdate` was written. The first attempt's first beacon was 14:52:01 | auth.log, #6 |
| 23:06:09–23:10:28 | Response and cleanup: `/evidence/IR-001` created 23:06:09, evidence hashed 23:09:14, `/etc/cron.d` modified 23:10:23 (consistent with `sysupdate` removal), `/etc/group` rewritten without `sysbackup` 23:10:28 | #8, #5, auth.log |
| 23:13:16   | Hardening applied          | #9           |

Matches the live-response timeline in IR-001: same sequence of events, about 8 h 15 min later. The IR-001 report documents the first attempt (brute force 14:48, break-in 14:49:53). This disk's `auth.log` and `/evidence/IR-001` come from the 23:03 redo. The first attempt is still visible in `syslog` (#6): the first beacon at 14:52:01 matches IR-001 to the second. Beacons then ran every minute until 15:16:01, and `testuser`'s session was killed at 15:16:48 (IR-001: "after 15:16 ... session killed"). IR-001 lists 15:14:01 as the last beacon *captured* in `08_beacon.txt`. The disk shows two more ran (15:15:01 and 15:16:01) before the cleanup stopped it.

## 5. Limitations

- Copying the VHDX shows the allocated file system plus what ext4 keeps of deleted files. Deleted file contents are often unrecoverable on ext4.
- Live response (Interview 1) changed the system before imaging. Those changes are documented in the session log.
- No memory image (out of scope). Memory-only malware would be missed.

## 6. Conclusion

Even after the attacker's account and cron job were deleted, the disk still proves the brute force, the break-in, the backdoor account and the persistence, with timestamps. The analysis was done on a verified copy, and nothing changed the evidence.

## 7. Recovery (hardening applied after imaging)

`harden.sh --check` before: 5 [FIX] lines · after: all [OK]. Proven by: SSH password refused (`testuser@127.0.0.1: Permission denied (publickey).`), fail2ban jail active (`Status for the jail: sshd`), `admin-watch` alert on a test admin (`2026-12-09T01:12:01-07:00 admin-watch: ALERT change detected - NOW: admins: davidlunceford10,testuser,eviltest`; test account then removed).
