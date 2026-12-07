# Incident Report IR-001: Compromised Linux Server

| | |
|---|---|
| **Date** | Nov 25, 2026 (times MST, UTC-7) |
| **System** | `horse`: WSL 2 Ubuntu lab server, owned by David Lunceford |
| **Severity** | SEV-1 (admin account compromised, persistence installed) |
| **Status** | Closed: contained, eradicated, recovered, hardened |
| **Responder** | David Lunceford · **Reviewer:** Nathan Lunceford |
| **Playbook** | [PB-01](../playbooks/PB-01-compromised-linux-host.md) |

## Summary

An attacker guessed the weak password of the admin account `testuser` over SSH after six failed attempts. They then created a hidden backdoor admin (`sysbackup`) and a root cron job (`/etc/cron.d/sysupdate`) that "beaconed" every minute. The responder collected volatile evidence, confirmed the break-in from `auth.log`, found both footholds, hashed the evidence, locked the accounts, killed the session, removed the backdoors, and switched SSH to key-only. *(Simulated attack in my own lab.)*

## Timeline (from `evidence/05_auth.log`, `08_beacon.txt`, `IR-001_session.log`)

| Time | Event | Source |
|---|---|---|
| 14:46:11 | Lab setup: `testuser` created as an admin with a weak password | auth.log |
| 14:48:48–14:49:42 | **6 failed passwords** for `testuser` from 127.0.0.1 (two SSH connections) | auth.log |
| 14:49:53 | **Accepted password** for `testuser`: attacker is in | auth.log |
| 14:51:48 | Attacker (via sudo) creates `sysbackup`, sets its password, adds it to `sudo` | auth.log |
| 14:51:49 | Attacker writes `/etc/cron.d/sysupdate` | auth.log |
| 14:52:01 | First beacon written to `/tmp/.beacon` (then every minute) | 08_beacon.txt |
| 14:57:25 | Response begins: case folder created, `script` recording started | session log |
| 15:00:26 | Volatile evidence collected; attacker's session seen live on port 22 | 01–04 |
| 15:02:28 | `auth.log` copied for analysis | auth.log |
| 15:14:01 | Last beacon captured | 08_beacon.txt |
| 15:16:00 | Evidence hashed; chain of custody opened (22:16 UTC) | chain_of_custody.txt |
| after 15:16 | Accounts locked, session killed, backdoors removed, password reset, beacon verified dead | session log |
| 15:25:23 | Session recording closed | session log |
| after | `PasswordAuthentication no`: the same attack is now refused | Interview 1 video |

**Dwell time** (break-in to response): about 7 minutes. **Time to containment:** about 27 minutes.

## Findings and ATT&CK mapping

| Finding | Evidence | ATT&CK |
|---|---|---|
| Password guessing | 6 × `Failed password for testuser` | T1110 Brute Force |
| Successful login with a real account | `Accepted password for testuser` | T1078 Valid Accounts |
| Backdoor admin account | `useradd ... sysbackup`, `usermod -aG sudo sysbackup`; `06_sudo_group.txt` | T1136 Create Account, T1098 Account Manipulation |
| Root cron job beaconing | `07_malicious_cron.txt`, 23 lines in `08_beacon.txt`, syslog CRON entries | T1053.003 Cron |
| No planted SSH keys | `ls -la /home/*/.ssh/` empty | n/a (checked) |

## Root cause

1. Admin account protected by a guessable password (`Summer2026`).
2. SSH accepted password logins from anywhere.
3. Nothing stopped or alerted on repeated failed logins.
4. Nothing alerted when an admin account or cron job was created.

## Response actions

Contain: `usermod -L` on both accounts, `pkill -KILL -u testuser`. Eradicate: removed `sysupdate`, `userdel -r sysbackup`. Recover: new strong password, unlocked the legitimate admin, verified the beacon stopped and the admin group was clean. Harden: key-only SSH.

## Evidence

Eight files in [`evidence/`](evidence/), each SHA-256 hashed in `hashes.sha256`. Re-verification passes (`sha256sum -c hashes.sha256` gives 8 × OK). Explained in [`README.md`](README.md).

## Lessons learned → changes

| Lesson | Change | Where |
|---|---|---|
| Passwords can be guessed | Key-only SSH (Nathan) | Interview 1, `harden.sh` |
| Guessing went unanswered | fail2ban lockout (Nathan: password lockout) | `harden.sh` |
| Backdoor creation went unnoticed | `admin-watch` alert | `harden.sh` |
| Evidence stored on the same disk | Use external storage in production | IR plan §6 |
| No memory capture | Accepted gap for this project (out of scope) | IR plan |
| Manual response is slow | Automated response | Interview 2 |
