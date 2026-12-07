# PB-03: Disk Forensics and Hardened Recovery

**Case:** IR-001-F (forensic examination of incident IR-001) · **System:** WSL 2 Ubuntu lab server
**Goal:** prove what the attacker did from a verified copy of the disk, then return the server to service patched and hardened.
**Tools:** PowerShell, SHA-256, Autopsy 4.22.1 or later (opens `.vhdx` directly), `harden.sh`.

> Rules: never analyze the original, only a hash-verified copy. Log every step in the chain of custody. Stop the disk from changing before you copy it.

## Phase 0: One-time setup (Windows)

1. Install **Autopsy 4.22.1 or later** (sleuthkit.org/autopsy, Windows 64-bit `.msi`). Older versions can't open `.vhdx`.
2. Clone this repo to Windows, for example `C:\Users\<you>\cybersecurity_portfolio` (use GitHub Desktop, `git clone`, or Code → Download ZIP).
3. Free disk space must be larger than the WSL disk (the script checks this).

## Phase 1: Preflight (WSL Ubuntu, read-only)

Do the attacker's traces still exist?

```bash
cd /mnt/c/Users/<you>/cybersecurity_portfolio/interview-3-forensics/scripts
bash preflight-check.sh
```

- **5 or more FOUND:** go to Phase 2.
- **Fewer:** run **Plan B** (bottom of this page), then run this check again.

## Phase 2: Acquire the disk (Windows PowerShell)

Close every Ubuntu window first.

```powershell
cd C:\Users\<you>\cybersecurity_portfolio\interview-3-forensics\scripts
wsl --list --verbose                                   # shows your distro's name (e.g. Ubuntu)
powershell -ExecutionPolicy Bypass -File .\acquire-wsl-disk.ps1                        # distro "Ubuntu"
powershell -ExecutionPolicy Bypass -File .\acquire-wsl-disk.ps1 -Distro Ubuntu-24.04   # if named differently
```

The script shuts WSL down (like powering off a server), hashes the original `ext4.vhdx`, copies it, hashes the copy, marks the copy read-only, and writes the chain of custody.
**Pass:** `MATCH - the copy is bit-for-bit identical to the original`.

Output folder: `%USERPROFILE%\Forensics\IR-001-F\`

| File | What it is |
|---|---|
| `IR-001-F_wsl-disk.vhdx` | Evidence copy (read-only) |
| `IR-001-F_wsl-disk.vhdx.sha256` | Hash recorded at acquisition |
| `chain_of_custody.txt` | Every action, with UTC time and hash |

## Phase 3: Verify before analysis

```powershell
powershell -ExecutionPolicy Bypass -File .\verify-image.ps1
```

**Pass:** `MATCH - the evidence is unchanged since acquisition`. The check is appended to the chain of custody.

## Phase 4: Analyze in Autopsy

**Set the time zone:** Tools → Options → View → time zone **America/Denver** (so times match the logs).

**Create the case:** New Case → name `IR-001-F`, base folder `%USERPROFILE%\Forensics\IR-001-F\autopsy` → case number `IR-001-F`, examiner `David Lunceford`.

**Add the data source:**
1. Host: *Generate new host based on data source name*.
2. Type: **Disk Image or VM File** → browse to `IR-001-F_wsl-disk.vhdx`.
3. Time zone: America/Denver. Paste the SHA-256 from the `.sha256` file into the **SHA-256** box.
4. Ingest modules (uncheck the rest): **Data Source Integrity** (re-checks the hash), **File Type Identification**, **Embedded File Extractor** (opens rotated `.gz` logs), **Keyword Search** (check the default lists).
5. Finish and wait. Ingest takes 10–40 minutes, so do this **before** the interview.

**Examine** (left tree: Data Sources → the image → file system). Click a file to see its text and metadata (created/modified times) at the bottom.

| Look at | What it proves | ATT&CK |
|---|---|---|
| `var/log/auth.log` (or `auth.log.1`, `auth.log.2.gz`) | 6 `Failed password for testuser`, then `Accepted password` | T1110, T1078 |
| same log: `COMMAND=/usr/sbin/useradd ... sysbackup`, `usermod -aG sudo sysbackup`, `tee /etc/cron.d/sysupdate` | The attacker's own admin commands, with timestamps | T1136, T1098, T1053.003 |
| `etc/passwd-` and `etc/group-` (backup copies) | `sysbackup` still listed, though the account was deleted | T1136 |
| `etc/cron.d/` (deleted entries show a red X) | Traces of `sysupdate`, if recoverable | T1053.003 |
| `var/log/syslog*` | `CRON ... beacon` running every minute as root | T1053.003 |
| `evidence/IR-001/` | My own live response (I leave footprints too) | n/a |
| `etc/ssh/sshd_config.d/00-hardening.conf` | The fix and when it was applied (created time) | Mitigation |

**Keyword search** (top-right box, **Exact Match**): `sysbackup`, `sysupdate`, `Failed password`, `Accepted password`, `.beacon`.

**Timeline:** Tools → Timeline → set the range to **Nov 25, 2026, 14:40–15:30**, then zoom in on 14:48–14:52.

**Tag and report:** right-click each finding → Add File Tag → *Notable Item*. Generate a report (HTML) and fill in [`FORENSIC-REPORT-IR-001-F.md`](../interview-3-forensics/FORENSIC-REPORT-IR-001-F.md).

## Phase 5: Recover (WSL Ubuntu)

Starting WSL again changes only the original. The evidence copy stays untouched.

```bash
cd /mnt/c/Users/<you>/cybersecurity_portfolio/interview-3-forensics/scripts
sudo bash harden.sh --check        # BEFORE: lists what's still open ([FIX] lines)
sudo bash harden.sh                # patch, key-only SSH, fail2ban, admin-watch (2-5 min)
sudo bash harden.sh --check        # AFTER: every line [OK]
```

**Prove each fix:**

```bash
ssh testuser@127.0.0.1                      # Permission denied (publickey): passwords refused
sudo fail2ban-client status sshd            # jail active: 3 failures in 10 min = 1 hour ban
sudo useradd -m eviltest && sudo usermod -aG sudo eviltest    # simulate the IR-001 backdoor
sleep 65; sudo grep admin-watch /var/log/auth.log | tail -n 4 # ALERT change detected ... eviltest
sudo userdel -r eviltest                    # clean up (this also raises an alert, as it should)
```

## Phase 6: Close

- Chain of custody complete (acquisition, verification, analysis).
- Forensic report filled in. Lessons learned updated.
- Keep the evidence copy until the course is graded, then delete it and log the deletion.

---

## Plan B: re-stage IR-001 (only if preflight finds too little)

Write in the chain of custody: *"Artifacts re-staged on <date> because the original logs had been reset or rotated."* Being honest about this is part of being trustworthy.

**Tab B (responder): reset the lab so passwords work again**

```bash
sudo service rsyslog start; sudo service cron start; sudo service ssh start
sudo mv /etc/ssh/sshd_config.d/00-hardening.conf /root/00-hardening.conf.off 2>/dev/null
sudo service ssh restart
id testuser || { sudo useradd -m -s /bin/bash testuser; sudo usermod -aG sudo testuser; }
echo 'testuser:Summer2026' | sudo chpasswd && sudo usermod -U testuser
```

**Tab A (attacker):** run `ssh testuser@127.0.0.1` twice with 3 wrong passwords each, then log in with `Summer2026`, then:

```bash
sudo useradd -m -s /bin/bash sysbackup
echo 'sysbackup:Backd00r!' | sudo chpasswd
sudo usermod -aG sudo sysbackup
echo '* * * * * root echo "beacon $(date)" >> /tmp/.beacon' | sudo tee /etc/cron.d/sysupdate
```

**Tab B:** wait 2 minutes (so cron runs), then clean up exactly as in IR-001:

```bash
sudo usermod -L testuser; sudo pkill -KILL -u testuser
sudo rm /etc/cron.d/sysupdate; sudo userdel -r sysbackup
sudo usermod -U testuser
bash preflight-check.sh            # should now say GOOD TO IMAGE
```

Then continue with Phase 2. Phase 5 (`harden.sh`) puts the hardening back.
