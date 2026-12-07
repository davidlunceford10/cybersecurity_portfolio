#!/usr/bin/env bash
# harden.sh - automated, repeatable RECOVERY hardening for the IR-001 Linux lab (WSL 2 Ubuntu).
#
# Why this exists (lessons learned):
#   Nathan (Interview 1):        use SSH keys, not passwords; lock out password guessing.
#   Brother Hamilton (Interview 2): close known vulnerabilities before the system goes back
#                                into service, and automate recovery, not just response.
#
# What it does (each step is safe to run again):
#   1. Starts the logging, scheduling and SSH services.
#   2. Installs security updates and turns on automatic security updates.
#   3. SSH: key-only login, no root login, 3 tries per connection.
#   4. fail2ban: bans an IP address for 1 hour after 3 failed logins in 10 minutes.
#   5. admin-watch: writes an ALERT to auth.log within a minute if an admin account,
#      a user account or a system cron job is added or removed (the IR-001 attacker did all three).
#   6. Prints a before/after report and logs everything to /var/log/harden.log.
#
# Usage:  sudo bash harden.sh           apply the fixes
#         sudo bash harden.sh --check   report only, change nothing
set -uo pipefail

LOG=/var/log/harden.log
SSH_CONF=/etc/ssh/sshd_config.d/00-hardening.conf
F2B_CONF=/etc/fail2ban/jail.d/ir-001-sshd.local
WATCH_BIN=/usr/local/sbin/admin-watch
WATCH_CRON=/etc/cron.d/admin-watch
WATCH_STATE=/var/lib/admin-watch

if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo: sudo bash $0 ${1:-}"; exit 1; fi

ok()   { printf '  [OK]   %s\n' "$1"; }
bad()  { printf '  [FIX]  %s\n' "$1"; }
step() { printf '\n==> %s\n' "$1"; }

has_systemd() { [ "$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; }
start_service() {              # start a service now and at every boot
  if has_systemd; then systemctl enable --now "$1" >/dev/null 2>&1 || systemctl restart "$1"
  else service "$1" start >/dev/null 2>&1 || service "$1" restart >/dev/null 2>&1; fi
}
restart_service() {
  if has_systemd; then systemctl restart "$1"; else service "$1" restart >/dev/null 2>&1; fi
}

# ------------------------------------------------------------------ report (used before and after)
report() {
  local n v
  n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst' || true)
  [ "$n" -eq 0 ] && ok "No pending package updates" || bad "$n package updates waiting (known vulnerabilities stay open)"

  if grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then ok "Automatic security updates on"
  else bad "Automatic security updates off"; fi

  v=$(sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}')
  [ "$v" = "no" ] && ok "SSH password login refused (key-only)" || bad "SSH password login allowed (passwordauthentication=${v:-unknown})"
  v=$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2}')
  [ "$v" = "no" ] && ok "SSH root login refused" || bad "SSH root login: ${v:-unknown}"
  v=$(sshd -T 2>/dev/null | awk '/^maxauthtries /{print $2}')
  [ -n "$v" ] && [ "$v" -le 3 ] && ok "SSH allows $v tries per connection" || bad "SSH allows ${v:-?} tries per connection"

  if command -v fail2ban-client >/dev/null && fail2ban-client status sshd >/dev/null 2>&1; then
    ok "fail2ban is guarding SSH (3 failures in 10 min = 1 hour ban)"
  else bad "fail2ban is not guarding SSH"; fi

  if [ -x "$WATCH_BIN" ] && [ -f "$WATCH_CRON" ]; then ok "admin-watch alerts on new admins, users and cron jobs"
  else bad "No alert when an admin account or cron job is added"; fi

  echo "  [INFO] Admin (sudo) group members: $(getent group sudo | cut -d: -f4)"
}

if [ "${1:-}" = "--check" ]; then
  echo "harden.sh --check on $(hostname) at $(date -u +%Y-%m-%dT%H:%M:%SZ) (read-only)"
  report; exit 0
fi

exec > >(tee -a "$LOG") 2>&1
echo "================ harden.sh run on $(hostname) at $(date -u +%Y-%m-%dT%H:%M:%SZ) by ${SUDO_USER:-root}"
step "BEFORE"
report

# ------------------------------------------------------------------ 1. services
step "1/5  Starting logging (rsyslog), scheduling (cron) and SSH"
export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt-get update -q >/dev/null
apt-get install "${APT_OPTS[@]}" rsyslog cron openssh-server >/dev/null
for s in rsyslog cron ssh; do start_service "$s"; done
echo "  started: rsyslog cron ssh"

# ------------------------------------------------------------------ 2. patch known vulnerabilities
step "2/5  Installing security updates (closes known vulnerabilities) and turning on automatic updates"
apt-get upgrade "${APT_OPTS[@]}" | grep -E '^[0-9]+ upgraded' || true
apt-get install "${APT_OPTS[@]}" unattended-upgrades >/dev/null
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
// Managed by harden.sh (IR-001 lessons learned): check for and install security updates daily.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
echo "  automatic security updates: on"

# ------------------------------------------------------------------ 3. SSH: keys only
step "3/5  SSH: key-only login, no root login, 3 tries per connection"
[ -f "$SSH_CONF" ] && cp "$SSH_CONF" "$SSH_CONF.bak"
cat > "$SSH_CONF" <<'EOF'
# Managed by harden.sh (IR-001 lessons learned). Files in sshd_config.d are read first,
# and "00-" sorts first, so these settings win over any later file.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
EOF
if sshd -t; then
  restart_service ssh; echo "  sshd config valid, SSH restarted"
else
  echo "  sshd rejected the config: restoring the previous one"
  if [ -f "$SSH_CONF.bak" ]; then mv "$SSH_CONF.bak" "$SSH_CONF"; else rm -f "$SSH_CONF"; fi
fi

# ------------------------------------------------------------------ 4. fail2ban: lock out guessing
step "4/5  fail2ban: ban an IP for 1 hour after 3 failed logins in 10 minutes"
apt-get install "${APT_OPTS[@]}" fail2ban nftables >/dev/null
if [ ! -f /var/log/auth.log ]; then             # rsyslog writes SSH logins here; fail2ban reads it
  install -o syslog -g adm -m 640 /dev/null /var/log/auth.log && restart_service rsyslog
fi
cat > "$F2B_CONF" <<'EOF'
# Managed by harden.sh (IR-001 lessons learned: 6 password guesses went unanswered).
[sshd]
enabled  = true
backend  = auto
logpath  = /var/log/auth.log
maxretry = 3
findtime = 10m
bantime  = 1h
EOF
start_service fail2ban
restart_service fail2ban
sleep 3
if fail2ban-client status sshd >/dev/null 2>&1; then echo "  fail2ban sshd jail: active"
else echo "  WARNING: fail2ban did not start. See: sudo journalctl -u fail2ban -n 20"; fi

# ------------------------------------------------------------------ 5. admin-watch: detect persistence
step "5/5  admin-watch: alert on new admin accounts, user accounts and system cron jobs"
cat > "$WATCH_BIN" <<'EOF'
#!/bin/sh
# admin-watch (installed by harden.sh): compares admin accounts, user accounts and system cron
# jobs with the last approved snapshot. Any change is written to auth.log as an ALERT.
# IR-001: the attacker added an admin account (sysbackup) and a cron job (sysupdate) and
# nothing warned anyone. This closes that gap.
STATE=/var/lib/admin-watch
mkdir -p "$STATE"
{
  echo "admins: $(getent group sudo | cut -d: -f4)"
  echo "users: $(awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd | sort | tr '\n' ' ')"
  echo "cron.d: $(ls -1 /etc/cron.d 2>/dev/null | sort | tr '\n' ' ')"
} > "$STATE/current"
if [ ! -f "$STATE/baseline" ]; then cp "$STATE/current" "$STATE/baseline"; exit 0; fi
if ! cmp -s "$STATE/baseline" "$STATE/current"; then
  diff "$STATE/baseline" "$STATE/current" | grep '^[<>]' | sed 's/^</WAS:/; s/^>/NOW:/' |
    while read -r line; do logger -p auth.warning -t admin-watch "ALERT change detected - $line"; done
  cp "$STATE/current" "$STATE/baseline"     # alert once per change
fi
EOF
chmod 755 "$WATCH_BIN"
echo '* * * * * root /usr/local/sbin/admin-watch' > "$WATCH_CRON"
chmod 644 "$WATCH_CRON"
rm -f "$WATCH_STATE/baseline"
"$WATCH_BIN"                                   # today's state becomes the approved baseline
echo "  approved baseline: $(tr '\n' ';' < "$WATCH_STATE/baseline")"

# ------------------------------------------------------------------ after
step "AFTER"
report
echo
echo "Done. Full log: $LOG"
echo "Prove it:  ssh testuser@127.0.0.1             -> Permission denied (publickey)"
echo "           sudo fail2ban-client status sshd   -> jail is active"
echo "           sudo grep admin-watch /var/log/auth.log   (after adding a test admin and waiting 1 min)"
