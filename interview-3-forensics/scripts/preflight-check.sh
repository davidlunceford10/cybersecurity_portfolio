#!/usr/bin/env bash
# preflight-check.sh - READ-ONLY check, run inside WSL Ubuntu BEFORE imaging the disk.
# Answers one question: are the IR-001 attacker traces still on this disk for Autopsy to find?
# It changes nothing. If too much is missing, use "Plan B" in playbooks/PB-03.
#
# Usage:  bash preflight-check.sh
set -u

found=0; missing=0
check() {                       # check "<what we're looking for>" <command that succeeds if found>
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then
    printf '  [FOUND]   %s\n' "$label"; found=$((found + 1))
  else
    printf '  [MISSING] %s\n' "$label"; missing=$((missing + 1))
  fi
}

echo "IR-001 artifact preflight on $(hostname) at $(date -u +%Y-%m-%dT%H:%M:%SZ) (read-only)"
sudo -v || { echo "sudo is needed to read /var/log/auth.log"; exit 1; }

echo
echo "Logs (what the attacker did):"
check "auth.log: 'Failed password for testuser'  (brute force, T1110)"           sudo zgrep -q "Failed password for testuser"   /var/log/auth.log*
check "auth.log: 'Accepted password for testuser' (break-in, T1078)"             sudo zgrep -q "Accepted password for testuser" /var/log/auth.log*
check "auth.log: useradd ... sysbackup           (backdoor account, T1136)"      sudo zgrep -q "name=sysbackup"                 /var/log/auth.log*
check "auth.log: tee /etc/cron.d/sysupdate       (cron persistence, T1053.003)"  sudo zgrep -q "/etc/cron.d/sysupdate"          /var/log/auth.log*
check "syslog:   CRON ran the beacon command      (beaconing)"                   sudo zgrep -q "beacon"                         /var/log/syslog*

echo
echo "Files (what the attacker left behind, even after clean-up):"
check "/etc/passwd- (backup copy) still lists sysbackup"  sudo grep -q '^sysbackup:' /etc/passwd-
check "/etc/group-  (backup copy) still lists sysbackup"  sudo grep -q 'sysbackup'   /etc/group-
check "/evidence/IR-001 live-response case folder exists" test -d /evidence/IR-001

echo
echo "Fixes already in place:"
check "/etc/ssh/sshd_config.d/00-hardening.conf exists (key-only SSH)" test -f /etc/ssh/sshd_config.d/00-hardening.conf

echo
echo "Result: $found found, $missing missing."
if [ "$found" -ge 5 ]; then
  echo "GOOD TO IMAGE. Close this window, then run acquire-wsl-disk.ps1 in Windows PowerShell."
else
  echo "Too many traces are gone (logs may have been reset or rotated away)."
  echo "Use Plan B in playbooks/PB-03-disk-forensics-and-recovery.md to re-stage the IR-001 attack, then re-run this check."
fi
