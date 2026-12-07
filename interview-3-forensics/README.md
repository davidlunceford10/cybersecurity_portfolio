# Interview 3: Forensics, Hardened Recovery, Mock Job Interview (by Dec 9, 2026)

**Reviewer:** Brother Godfrey · **Playbook:** [PB-03](../playbooks/PB-03-disk-forensics-and-recovery.md) · **Report:** [FORENSIC-REPORT-IR-001-F.md](FORENSIC-REPORT-IR-001-F.md)

I go back to the Interview 1 server, take a verified copy of its disk, and use Autopsy to prove what the attacker did, even after the cleanup. Then I return the server to service patched and hardened with one command.

## Scripts (`scripts/`)

| Script | Runs in | What it does |
|---|---|---|
| `preflight-check.sh` | WSL | Read-only: are the IR-001 traces still on the disk? |
| `acquire-wsl-disk.ps1` | PowerShell | Shuts WSL down, hashes the original disk, copies it, hashes the copy, sets it read-only, writes the chain of custody |
| `verify-image.ps1` | PowerShell | Re-hashes the copy and compares it with the recorded hash (any time before analysis) |
| `harden.sh` | WSL (sudo) | Automated recovery: security updates and automatic updates, key-only SSH, fail2ban, `admin-watch` alerts; `--check` reports only |

## Why each fix exists

| Fix | Came from |
|---|---|
| Key-only SSH, no root login, 3 tries | Nathan (Interview 1) |
| fail2ban lockout | Nathan: lock out password guessing |
| Security updates and automatic updates | Brother Hamilton: close known vulnerabilities during recovery |
| One-command, repeatable recovery | Brother Hamilton: automate recovery, not just response |
| `admin-watch` alert on new admins and cron jobs | IR-001: the backdoor account and cron job raised no alarm |

`harden.sh` was tested on a clean Ubuntu 24.04 system: 7/7 checks pass, password SSH is refused, and adding a test admin writes `ALERT change detected` to `auth.log`.
