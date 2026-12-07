# PB-01: Compromised Linux Host

**Triggers:** a burst of `Failed password` entries, an unexpected `Accepted password`, a new admin account, an unknown cron job.
**Severity:** SEV-1 if an admin account is compromised. **Used in:** [IR-001](../interview-1-linux-ir/INCIDENT-REPORT-IR-001.md).
**ATT&CK:** T1110 Brute Force · T1078 Valid Accounts · T1136 Create Account · T1098 Account Manipulation · T1053.003 Cron.

> Rules: don't reboot (that wipes the volatile evidence). Collect evidence before you change anything. Record every command.

## 1. Prepare: open the case and start recording

```bash
sudo mkdir -p /evidence/IR-001 && sudo chown -R $USER /evidence
script -a /evidence/IR-001_session.log      # records every command and its output
cd /evidence/IR-001
date -u; hostname; whoami                    # start time in UTC, which system, who is responding
```

## 2. Collect volatile evidence first

```bash
ps auxf          > 01_processes.txt          # running programs (process tree)
sudo ss -tanp    > 02_connections.txt        # network connections and which program owns them
w                > 03_logged_in.txt          # who is logged in right now, and from where
ip a             > 04_network.txt            # this machine's network addresses
grep ":22" 02_connections.txt                # any live SSH sessions?
```

## 3. Detect and scope

```bash
sudo cp /var/log/auth.log 05_auth.log && sudo chown $USER 05_auth.log   # work on a copy
grep "Failed password" 05_auth.log                                     # guessing attempts
grep "Failed password" 05_auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr   # count per IP
grep "Accepted" 05_auth.log                                            # did anyone get in?
grep "COMMAND" 05_auth.log                                             # every sudo command run
grep -E "useradd|usermod" 05_auth.log                                  # accounts created or changed
```

## 4. Hunt for persistence (ways back in)

```bash
getent group sudo                       # unexpected admins?
sudo ls -la /home/*/.ssh/ 2>/dev/null   # planted SSH keys (these survive a password reset)
ls -la /etc/cron.d/ ; sudo crontab -l   # scheduled tasks
cat /etc/cron.d/<suspicious-file>
grep CRON /var/log/syslog | tail -n 5   # proof the task is running
```

Save what you find:

```bash
getent group sudo > 06_sudo_group.txt
cp /etc/cron.d/<suspicious-file> 07_malicious_cron.txt
cp /tmp/.beacon 08_beacon.txt
```

## 5. Protect integrity: hash and document

```bash
sha256sum 0*.txt 05_auth.log > hashes.sha256
sha256sum -c hashes.sha256              # every line must say OK
```

Then fill in `chain_of_custody.txt` (case, system, collector, method, items and hashes, storage location, and a transfer log).

## 6. Contain

```bash
sudo usermod -L <compromised-user>      # lock the password (reversible)
sudo usermod -L <backdoor-user>
sudo pkill -KILL -u <compromised-user>  # end the attacker's live session
w                                        # confirm they're gone
```

## 7. Eradicate

```bash
sudo rm /etc/cron.d/<suspicious-file>
sudo userdel -r <backdoor-user>
sudo rm -f /home/*/.ssh/<planted-key-lines>   # if any were found
```

## 8. Recover and verify

```bash
sudo passwd <compromised-user> && sudo usermod -U <compromised-user>   # strong new password, unlock
ls -la /tmp/.beacon; sleep 65; ls -la /tmp/.beacon                     # same size = beacon stopped
getent group sudo                                                      # admin group back to normal
sudo bash interview-3-forensics/scripts/harden.sh                     # patch and harden (see PB-03)
exit                                                                   # stop the script recording
```

## 9. Close

- Write the incident report (timeline, impact, root cause, ATT&CK mapping, fixes).
- Re-hash the evidence before it's handed off, and log every transfer.
- If a full disk analysis is needed, go to **PB-03**.
