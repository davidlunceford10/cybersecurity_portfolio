# Lessons Learned

Format for each incident: **What happened → How we detected it → What we did → What we changed.** A lesson only counts once something changed.

## IR-001: Compromised Linux server (Interview 1)

- **What happened:** six guesses cracked a weak admin password over SSH. The attacker added a backdoor admin and a root cron job.
- **How we detected it:** by hand, in `auth.log` (failures, then a successful login, then sudo commands), `getent group sudo`, and `/etc/cron.d/`.
- **What we did:** volatile evidence first, hashes and chain of custody, lock and kill, remove footholds, reset the password, verify.
- **What we changed:**

| Gap | Before | After | Proof |
|---|---|---|---|
| Password logins over SSH | `passwordauthentication yes` | `no`; key-only (plus no root login, 3 tries) | `ssh testuser@127.0.0.1` → `Permission denied (publickey)` |
| Unlimited guessing | 6 failures, no response | fail2ban: 3 failures in 10 min = 1 hour ban | `fail2ban-client status sshd` |
| Silent persistence | New admin and cron job raised no alarm | `admin-watch` logs an ALERT within 1 minute | `grep admin-watch /var/log/auth.log` |
| Unpatched software | Updates installed by hand, if at all | Security updates now and automatically every day | `harden.sh --check` |

## IR-002: Stolen cloud key and infected server (Interview 2)

- **What happened:** a leaked key was used for discovery; malware called home to a C2 domain.
- **How we detected it:** automatically, from audit-trail and flow-log rules (GuardDuty-style findings).
- **What we did:** automatically disabled the key and quarantined the server, kept evidence (legal hold, volatile data, snapshot with hash), and wrote a case file.
- **What we changed:**

| Gap | Change |
|---|---|
| Manual response is slow | Detection to containment in seconds, no human needed |
| A false alarm could cause an outage | Acts automatically only at severity 7.0 or higher; approval mode available |
| Responder is powerful | Least privilege: only lab users' keys and only labeled workloads |
| Recovery restored service but not safety | Recovery standard and `harden.sh` (Brother Hamilton) |

## IR-001-F: Disk forensics (Interview 3)

- **What I learned:** cleanup removes the attacker's tools but not the record. Logs and backup files (`/etc/passwd-`) still prove what happened, which is why you image before you wipe and you never trust a "cleaned" system without evidence.
- **What changed:** the playbooks now include a forensic phase (PB-03) and an automated, verified recovery.

## What I'd do in a real environment

- Send logs off the server as they are written (SIEM / CloudWatch), so an attacker with root can't erase them.
- Store evidence on separate, write-protected media or a locked-down evidence account.
- Capture memory before imaging the disk.
- Use short-lived cloud credentials (roles) instead of long-lived keys, and scan repos for leaked secrets.
- Rebuild infected servers from a hardened image instead of cleaning them.
