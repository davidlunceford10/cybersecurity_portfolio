# Interview 1: Linux Incident Response (Nov 25, 2026)

**Reviewer:** Nathan Lunceford · **System:** WSL 2 Ubuntu (`horse`) · **Report:** [INCIDENT-REPORT-IR-001.md](INCIDENT-REPORT-IR-001.md) · **Playbook:** [PB-01](../playbooks/PB-01-compromised-linux-host.md)

I played both sides. As the **red team**, I brute-forced an SSH password and installed a backdoor admin account and a cron job. As the **blue team**, I detected, collected evidence, contained, eradicated and recovered, recording every command.

## Evidence files (`evidence/`)

Numbered in the order collected. Volatile evidence came first (01–04), then logs and persistence (05–08).

| File | Command | What it shows |
|---|---|---|
| `01_processes.txt` | `ps auxf` | Every running program as a tree. Shows the attacker's `ssh testuser@127.0.0.1` (PID 1612), `cron`, `sshd`, and my own `script` recording. |
| `02_connections.txt` | `sudo ss -tanp` | Network sockets. `LISTEN ... :22` = SSH waiting for logins. `ESTAB 127.0.0.1:48834 ↔ 127.0.0.1:22` = the attacker's live session (matches the `port 48834` login in auth.log). |
| `03_logged_in.txt` | `w` | Who is logged in: `testuser` on `pts/3` from 127.0.0.1 since 14:49 (the attacker), and me. |
| `04_network.txt` | `ip a` | This machine's addresses (`127.0.0.1` loopback, `172.31.17.234` WSL network) for the report. |
| `05_auth.log` | `sudo cp /var/log/auth.log` | The security sign-in book: logins, failures, and every `sudo` command. Proves the brute force, the break-in and the attacker's commands. |
| `06_sudo_group.txt` | `getent group sudo` | Admin group: `davidlunceford10,testuser,sysbackup`. `sysbackup` should not be there. |
| `07_malicious_cron.txt` | `cp /etc/cron.d/sysupdate` | The persistence: `* * * * * root echo "beacon $(date)" >> /tmp/.beacon` (every minute, as root). |
| `08_beacon.txt` | `cp /tmp/.beacon` | 23 check-ins, 14:52 to 15:14, one per minute. Proof the backdoor was running. |
| `hashes.sha256` | `sha256sum` | SHA-256 fingerprint of files 01–08. `sha256sum -c hashes.sha256` must say OK for all 8. |
| `chain_of_custody.txt` | heredoc + `date -u` | Case, system owner, collector, method, storage, transfer log. Opened 22:16 UTC. |
| `IR-001_session.log` | `script -a` | Recording of every command I typed and its output (my "body cam"). Contains terminal color codes; view it with `cat` in a terminal or `less -R`. |

**Verify integrity yourself:** `cd evidence && sha256sum -c hashes.sha256`

## Key auth.log lines

```
14:48:50 sshd-session[1581]: Failed password for testuser from 127.0.0.1 port 44700 ssh2    (x6 total)
14:49:53 sshd-session[1613]: Accepted password for testuser from 127.0.0.1 port 48834 ssh2
14:51:48 sudo: testuser : ... COMMAND=/usr/sbin/useradd -m -s /bin/bash sysbackup
14:51:48 sudo: testuser : ... COMMAND=/usr/sbin/usermod -aG sudo sysbackup
14:51:49 sudo: testuser : ... COMMAND=/usr/bin/tee /etc/cron.d/sysupdate
```

## Feedback (Nathan)

1. Use SSH keys, not passwords. **Done:** key-only SSH.
2. Always document evidence about attacks. **Done:** hashing, chain of custody, `script`.
3. If passwords are used, lock out repeated guessing. **Done in Interview 3:** fail2ban via `harden.sh`.

**Time:** estimated 6 h, actual 4 h.
