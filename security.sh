#!/usr/bin/env bash

set -euo pipefail

# =========================
# Ubuntu Security Checklist
# =========================
# Incident-response checklist for Ubuntu systems.
# Output: PASS/WARN/FAIL lines + summary, saves a log file.
#
# Usage:
#   bash security.sh                 # read-only checks (no system modifications)
#   bash security.sh --install-tools # install missing tools before running checks

INSTALL_TOOLS=0
REMOVE_TOOLS=0
for arg in "$@"; do
  case "$arg" in
    --install-tools) INSTALL_TOOLS=1 ;;
    --remove-tools)  REMOVE_TOOLS=1 ;;
    -h|--help)
      printf 'Usage: %s [--install-tools] [--remove-tools]\n' "$0"
      printf '  --install-tools  Install missing packages (apt) before checks\n'
      printf '  --remove-tools   Remove packages that were installed by this script\n'
      exit 0
      ;;
  esac
done

export DEBIAN_FRONTEND=noninteractive

AUDIT_PACKAGES=(
  clamav clamav-daemon rkhunter chkrootkit lynis debsums auditd nethogs
)

SCRIPT_PATH="$(readlink -f "$0")"

if [[ -t 1 ]]; then
  RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; BLU=$'\e[34m'; RST=$'\e[0m'
else
  RED=""; YEL=""; GRN=""; BLU=""; RST=""
fi

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

FINDINGS_CRITICAL=()
FINDINGS_INVESTIGATE=()
FINDINGS_INFO=()
NEXT_STEPS=()

critical() { FINDINGS_CRITICAL+=("$1"); }
investigate() { FINDINGS_INVESTIGATE+=("$1"); }
info() { FINDINGS_INFO+=("$1"); }
step() { NEXT_STEPS+=("$1"); }

need_root() {
  if [[ $EUID -ne 0 ]]; then
    printf '%s\n' "${BLU}[*]${RST} Re-running with sudo for system checks..."
    exec /usr/bin/sudo -H /bin/bash "$SCRIPT_PATH" "$@"
  fi
}

need_root "$@"

# --- Remove tools mode ---
if [[ $REMOVE_TOOLS -eq 1 ]]; then
  printf '%s\n' "${BLU}[*]${RST} Removing audit packages..."
  REMOVED=()
  SKIPPED=()
  for pkg in "${AUDIT_PACKAGES[@]}"; do
    if dpkg -s "$pkg" >/dev/null 2>&1; then
      printf '%s\n' "${BLU}[*]${RST} Removing: $pkg"
      if apt-get purge -y "$pkg" >/dev/null 2>&1; then
        REMOVED+=("$pkg")
      else
        SKIPPED+=("$pkg")
      fi
    else
      SKIPPED+=("$pkg")
    fi
  done
  apt-get autoremove -y >/dev/null 2>&1 || true
  printf '%s\n' "${GRN}[DONE]${RST} Removed: ${REMOVED[*]:-none}"
  if [[ ${#SKIPPED[@]} -gt 0 ]]; then
    printf '%s\n' "${YEL}[SKIP]${RST} Not installed / failed: ${SKIPPED[*]}"
  fi
  exit 0
fi

# --- Safe logging setup (root-owned directory, no symlink following) ---
LOG_DIR="/var/log/security_check"
mkdir -p "$LOG_DIR"
chmod 700 "$LOG_DIR"
umask 077

TS="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="${LOG_DIR}/security_check_${TS}.log"

if [[ -L "$LOG_FILE" ]]; then
  printf '%s\n' "${RED}[ABORT]${RST} Log file path is a symlink — possible attack. Aborting."
  exit 99
fi

if [[ -L "$LOG_DIR" ]]; then
  printf '%s\n' "${RED}[ABORT]${RST} Log directory is a symlink — possible attack. Aborting."
  exit 99
fi

touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

log_raw() { printf '%s\n' "$*" >> "$LOG_FILE"; }
say()  { printf '%s\n' "$*" >> "$LOG_FILE"; }
show() {
  if [[ "$1" == "-n" ]]; then
    shift; printf '%s' "$*"
  else
    printf '%s\n' "$*"
  fi
}

pass() { PASS_COUNT=$((PASS_COUNT + 1)); say "[PASS] $*"; show "${GRN}[PASS]${RST} $*"; }
warn() { WARN_COUNT=$((WARN_COUNT + 1)); say "[WARN] $*"; show "${YEL}[WARN]${RST} $*"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); say "[FAIL] $*"; show "${RED}[FAIL]${RST} $*"; }

have() { command -v "$1" >/dev/null 2>&1; }

log_full() {
  say "$1"
  log_raw "$2"
}

show_excerpt() {
  local data="$1"
  local max="${2:-30}"
  local lines
  lines="$(printf '%s\n' "$data" | wc -l)"
  if [[ "$lines" -le "$max" ]]; then
    show "$data"
  else
    printf '%s\n' "$data" | head -n "$max"
    show "  ... ($lines lines total, see log for full output)"
  fi
}

section() { say ""; say "== $* =="; show ""; show "${BLU}== $* ==${RST}"; }

APT_UPDATED=0
apt_install() {
  local pkg="$1"
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    pass "Package installed: $pkg"
    return 0
  fi
  if [[ $INSTALL_TOOLS -eq 0 ]]; then
    warn "Package not installed: $pkg (use --install-tools to install)"
    return 1
  fi
  if [[ $APT_UPDATED -eq 0 ]]; then
    show "${BLU}[*]${RST} apt update..."
    apt-get update -y >> "$LOG_FILE" 2>&1 || true
    APT_UPDATED=1
  fi
  show -n "${BLU}[*]${RST} Installing: $pkg ... "
  if apt-get install -y -q "$pkg" >> "$LOG_FILE" 2>&1; then
    printf '%s\n' "done"
    pass "Installed: $pkg"
  else
    printf '%s\n' "failed"
    warn "Failed to install: $pkg (continuing)"
  fi
}

# --- Start logging header ---
say "Ubuntu Security Checklist"
say "Time: $(date -Is)"
say "Host: $(hostname)"
say "User: ${SUDO_USER:-$USER}"
say "Log:  $LOG_FILE"
say "Kernel: $(uname -a)"

show "${BLU}Ubuntu Security Checklist${RST}"
show "Time: $(date -Is)"
show "Host: $(hostname)"
show "User: ${SUDO_USER:-$USER}"
show "Log:  $LOG_FILE"
show "Kernel: $(uname -a)"

U="${SUDO_USER:-}"

# --- Tools ---
section "Installing / verifying tools"
COMMON_PACKAGES=( curl jq lsof net-tools psmisc )
for pkg in "${COMMON_PACKAGES[@]}"; do
  apt_install "$pkg"
done
for pkg in "${AUDIT_PACKAGES[@]}"; do
  apt_install "$pkg" || true
done

# --- Update AV signatures (only with --install-tools) ---
if [[ $INSTALL_TOOLS -eq 1 ]]; then
  section "Updating signatures"
  if have freshclam; then
    systemctl stop clamav-freshclam >/dev/null 2>&1 || true
    if freshclam >> "$LOG_FILE" 2>&1; then
      pass "ClamAV signatures updated (freshclam)"
    else
      warn "freshclam update failed (may be temporary)"
    fi
    systemctl start clamav-freshclam >/dev/null 2>&1 || true
  else
    warn "freshclam not found"
  fi
fi

# ==============
# Checklist items
# ==============

section "1) Suspicious processes (node/npm, tmp execution, odd parents)"
NODE_PROCS="$(ps -eo pid,user,comm,args --no-headers | awk '$3 ~ /^node$/ || $3 ~ /^npm$/ {print}' || true)"
if [[ -z "${NODE_PROCS}" ]]; then
  pass "No node/npm processes running"
else
  warn "node/npm processes running (review):"
  log_full "node/npm processes:" "$NODE_PROCS"
  show_excerpt "$NODE_PROCS"
  if pgrep -f "node .*(/tmp|/var/tmp|\.cache)" >/dev/null 2>&1; then
    fail "Found node execution from /tmp or ~/.cache"
    critical "Node/npm process running from /tmp or ~/.cache"
    step "Kill suspicious node processes: kill <PID>"
  else
    warn "node running, but not obviously from /tmp/.cache (still review)"
    investigate "node/npm processes are running — verify they are expected"
  fi
fi

TMP_EXEC="$(pgrep -af "(/tmp/|/var/tmp/|/dev/shm/|/run/user/.*/doc/)" 2>/dev/null || true)"
# Filter out known-safe patterns (IDE temp files, etc.)
TMP_EXEC_FILTERED="$(printf '%s\n' "$TMP_EXEC" | grep -vE "cef_server.*params\.txt|JetBrains|jetbrains|gnome-|gvfs-|dconf|pulse" || true)"
if [[ -z "${TMP_EXEC_FILTERED}" ]]; then
  pass "No suspicious processes executing from tmp/shm/run-user-doc"
else
  warn "Some processes reference tmp/shm/run-user-doc (review):"
  log_full "tmp exec processes:" "$TMP_EXEC"
  show_excerpt "$TMP_EXEC_FILTERED"
  investigate "Processes running from /tmp or /dev/shm — verify they are expected"
fi

section "2) Network listeners and suspicious outbound"
LISTEN="$(ss -tulpn 2>/dev/null || true)"
if [[ -n "$LISTEN" ]]; then
  pass "Collected listening sockets (ss)"
  log_full "Listening sockets:" "$LISTEN"
  show_excerpt "$LISTEN"
else
  warn "Could not collect sockets via ss"
fi

NODE_NET="$(ss -tpn 2>/dev/null | grep -E 'node|npm' || true)"
if [[ -z "$NODE_NET" ]]; then
  pass "No node/npm network sockets found"
else
  warn "node/npm network sockets present (review):"
  log_full "node/npm sockets:" "$NODE_NET"
  show_excerpt "$NODE_NET"
fi

ESTAB="$(ss -tpna state established 2>/dev/null || true)"
if [[ -n "$ESTAB" ]]; then
  pass "Collected established connections"
  log_full "Established connections:" "$ESTAB"
  show_excerpt "$ESTAB" 20
else
  pass "No established connections found (or ss not available)"
fi

section "3) Persistence: cron, systemd, autostart, shell hooks, at/anacron"

ROOT_CRON="$(crontab -l 2>/dev/null || true)"
if [[ -z "$ROOT_CRON" ]]; then
  pass "Root crontab empty"
else
  warn "Root crontab has entries (review):"
  log_full "Root crontab:" "$ROOT_CRON"
  show_excerpt "$ROOT_CRON"
fi

CRON_GREP="$(grep -RIn --binary-files=without-match -E "curl|wget|node|npm|base64|python -c|perl -e|nc |ncat|socat|bash -c|sh -c" /etc/cron* 2>/dev/null || true)"
CRON_FILTERED="$(printf '%s\n' "$CRON_GREP" | grep -vE "google-chrome|yandex-browser|chromium|rkhunter|freshclam|clamav|apt-|unattended-upgrades" || true)"
if [[ -z "$CRON_FILTERED" ]]; then
  pass "No suspicious patterns in /etc/cron* (known-good package scripts excluded)"
else
  fail "Suspicious patterns found in /etc/cron*:"
  log_full "cron suspicious:" "$CRON_GREP"
  show_excerpt "$CRON_FILTERED"
  investigate "Suspicious commands in system cron — verify legitimacy"
  step "Review cron files: ls -la /etc/cron.d/ /etc/cron.daily/"
fi
if [[ -n "$CRON_GREP" && -z "$CRON_FILTERED" ]]; then
  info "Browser/package manager cron scripts use base64/curl (normal for GPG key updates)"
fi

# at queue
ATQ="$(atq 2>/dev/null || true)"
if [[ -z "$ATQ" ]]; then
  pass "No pending at jobs"
else
  warn "Pending at jobs found (review):"
  log_full "at queue:" "$ATQ"
  show_excerpt "$ATQ"
fi

# anacrontab
if [[ -f /etc/anacrontab ]]; then
  ANACRON="$(cat /etc/anacrontab 2>/dev/null || true)"
  log_full "anacrontab:" "$ANACRON"
  if printf '%s\n' "$ANACRON" | grep -E "curl|wget|node|npm|base64|python|perl|nc |ncat|socat" -q 2>/dev/null; then
    fail "Suspicious patterns in /etc/anacrontab"
    show_excerpt "$ANACRON"
  else
    pass "anacrontab looks normal"
  fi
fi

# /var/spool/cron/crontabs for all users
SPOOL_CRONS="$(ls -la /var/spool/cron/crontabs/ 2>/dev/null || true)"
if [[ -n "$SPOOL_CRONS" ]]; then
  log_full "Spool crontabs:" "$SPOOL_CRONS"
  for cf in /var/spool/cron/crontabs/*; do
    [[ -f "$cf" ]] || continue
    CONTENT="$(cat "$cf" 2>/dev/null || true)"
    log_full "Crontab $cf:" "$CONTENT"
    CRON_BODY="$(printf '%s\n' "$CONTENT" | grep -vE '^\s*#|^\s*$')"
    if printf '%s\n' "$CRON_BODY" | grep -E "curl|wget|node|base64|/dev/shm" -q 2>/dev/null; then
      fail "Suspicious patterns in user crontab: $cf"
      show_excerpt "$CRON_BODY" 10
      investigate "User crontab ($cf) has suspicious commands"
      step "Review user crontab: crontab -l -u $(basename "$cf")"
    fi
  done
fi

# systemd services (system)
SYSTEMD_BAD="$(systemctl list-unit-files --type=service --no-pager 2>/dev/null | grep -E 'node|npm|tmp|cache' | grep -vE 'systemd-tmpfiles|systemd-update-utmp|esm-cache|kmod-static-nodes|nscd|packagekit-cache' || true)"
if [[ -z "$SYSTEMD_BAD" ]]; then
  pass "No suspicious systemd service names (standard services excluded)"
else
  warn "Some service unit files match suspicious keywords (review):"
  log_full "systemd suspicious names:" "$SYSTEMD_BAD"
  show_excerpt "$SYSTEMD_BAD"
  investigate "Systemd services with suspicious names found"
fi

# systemd unit file content audit (ExecStart)
UNIT_HITS=""
for udir in /etc/systemd/system /run/systemd/system; do
  [[ -d "$udir" ]] || continue
  while IFS= read -r uf; do
    [[ -f "$uf" ]] || continue
    HIT="$(grep -nE "ExecStart.*(curl|wget|node|npm|base64|/tmp/|/dev/shm|python -c|perl -e|bash -c)" "$uf" 2>/dev/null || true)"
    if [[ -n "$HIT" ]]; then
      UNIT_HITS+="--- $uf ---"$'\n'"$HIT"$'\n'
    fi
  done < <(find "$udir" -maxdepth 2 -name '*.service' -o -name '*.timer' 2>/dev/null)
done
if [[ -z "$UNIT_HITS" ]]; then
  pass "No suspicious ExecStart in custom systemd units"
else
  fail "Suspicious ExecStart found in systemd units:"
  log_full "systemd ExecStart audit:" "$UNIT_HITS"
  show_excerpt "$UNIT_HITS"
  critical "Systemd units with suspicious ExecStart commands"
  step "Inspect unit files: systemctl cat <unit-name>"
fi

# systemd timers
TIMERS="$(systemctl list-timers --all --no-pager 2>/dev/null || true)"
if [[ -n "$TIMERS" ]]; then
  pass "Collected systemd timers"
  log_full "systemd timers:" "$TIMERS"
  show_excerpt "$TIMERS" 20
fi

# user-level systemd
if [[ -n "$U" ]]; then
  USER_UNITS="$(sudo -u "$U" systemctl --user list-units --type=service --no-pager 2>/dev/null || true)"
  if [[ -n "$USER_UNITS" ]]; then
    pass "Collected user systemd services for $U"
    log_full "User systemd ($U):" "$USER_UNITS"
    show_excerpt "$USER_UNITS" 20
    if printf '%s\n' "$USER_UNITS" | grep -E 'node|npm|tmp|cache' -q 2>/dev/null; then
      warn "User services include suspicious keywords (review)"
    fi
  fi

  # user systemd unit files
  USER_UNIT_DIR="/home/$U/.config/systemd/user"
  if [[ -d "$USER_UNIT_DIR" ]]; then
    USER_UNIT_FILES="$(find "$USER_UNIT_DIR" -type f 2>/dev/null || true)"
    if [[ -n "$USER_UNIT_FILES" ]]; then
      warn "User systemd unit files found in $USER_UNIT_DIR:"
      log_full "User unit files:" "$USER_UNIT_FILES"
      show_excerpt "$USER_UNIT_FILES"
    fi
  fi
fi

# Autostart entries
if [[ -n "$U" ]]; then
  AUTOSTART_DIR="/home/$U/.config/autostart"
  if [[ -d "$AUTOSTART_DIR" ]]; then
    AUTOSTART_LIST="$(ls -1 "$AUTOSTART_DIR" 2>/dev/null || true)"
    if [[ -z "$AUTOSTART_LIST" ]]; then
      pass "No user autostart entries in $AUTOSTART_DIR"
    else
      warn "User autostart entries present (review):"
      show_excerpt "$AUTOSTART_LIST"
      AUTO_HIT="$(grep -RIn --binary-files=without-match -E "node|npm|curl|wget|base64|eval" "$AUTOSTART_DIR" 2>/dev/null || true)"
      if [[ -n "$AUTO_HIT" ]]; then
        fail "Suspicious patterns in autostart files:"
        log_full "autostart suspicious:" "$AUTO_HIT"
        show_excerpt "$AUTO_HIT"
      fi
    fi
  else
    pass "No user autostart directory for $U"
  fi
fi

# Shell init hooks (user)
if [[ -n "$U" ]]; then
  SHELL_FILES=( "/home/$U/.bashrc" "/home/$U/.profile" "/home/$U/.bash_profile" "/home/$U/.zshrc" "/home/$U/.bash_logout" )
  HOOK_HITS=""
  for f in "${SHELL_FILES[@]}"; do
    if [[ -f "$f" ]]; then
      hit="$(grep -nE "curl|wget|node|npm|Function\.constructor|eval\(|base64|/tmp/|/var/tmp/|dev/shm|LD_PRELOAD" "$f" 2>/dev/null || true)"
      if [[ -n "$hit" ]]; then
        HOOK_HITS+="--- $f ---"$'\n'"$hit"$'\n'
      fi
    fi
  done
  if [[ -z "$HOOK_HITS" ]]; then
    pass "No obvious suspicious patterns in user shell init files"
  else
    warn "User shell init files contain suspicious patterns (review carefully):"
    log_full "user shell hooks:" "$HOOK_HITS"
    show_excerpt "$HOOK_HITS"
  fi
fi

# System-wide shell init hooks
section "3b) System-wide shell init files"
SYS_SHELL_HITS=""
for f in /etc/profile /etc/bash.bashrc /etc/environment; do
  if [[ -f "$f" ]]; then
    hit="$(grep -nE "curl|wget|node|npm|eval|base64|/tmp/|LD_PRELOAD|Function\.constructor" "$f" 2>/dev/null || true)"
    if [[ -n "$hit" ]]; then
      SYS_SHELL_HITS+="--- $f ---"$'\n'"$hit"$'\n'
    fi
  fi
done

PROFILED_HITS="$(grep -RIn --binary-files=without-match -E "curl|wget|node|npm|eval|base64|/tmp/|LD_PRELOAD" /etc/profile.d/ 2>/dev/null | grep -vE "locale-check|locale-fix|bash_completion|vte-|cedilla-fix" || true)"
if [[ -n "$PROFILED_HITS" ]]; then
  SYS_SHELL_HITS+="--- /etc/profile.d/ ---"$'\n'"$PROFILED_HITS"$'\n'
fi

if [[ -z "$SYS_SHELL_HITS" ]]; then
  pass "No suspicious patterns in system shell init files"
else
  warn "System shell init files contain suspicious patterns:"
  log_full "system shell hooks:" "$SYS_SHELL_HITS"
  show_excerpt "$SYS_SHELL_HITS"
fi

section "4) Recent suspicious files in /tmp, ~/.cache, and project-like areas"
if [[ -n "$U" ]]; then
  RECENT_TMP="$(find /tmp /var/tmp "/home/$U/.cache" -maxdepth 3 -type f -mtime -7 2>/dev/null || true)"
  if [[ -z "$RECENT_TMP" ]]; then
    pass "No recent files (last 7 days) found in tmp/cache"
  else
    warn "Recent files in tmp/cache (last 7 days):"
    log_full "Recent tmp/cache files:" "$RECENT_TMP"
    show_excerpt "$RECENT_TMP"
    SUSP_TMP="$(printf '%s\n' "$RECENT_TMP" | grep -E '\.js$|\.sh$|\.py$|\.bin$|programx64|main\.js' | grep -vE 'gstreamer|mesa_shader|icon-cache|fontconfig|node-compile-cache' || true)"
    if [[ -n "$SUSP_TMP" ]]; then
      fail "Suspicious recent artifacts detected (js/sh/py/bin):"
      log_full "suspicious artifacts:" "$SUSP_TMP"
      show_excerpt "$SUSP_TMP"
      investigate "Suspicious files in /tmp or ~/.cache"
      step "Inspect suspicious files manually and delete if malicious"
    fi
  fi
fi

section "5) LD_PRELOAD / linker hijacking"
if [[ -f /etc/ld.so.preload ]]; then
  PRELOAD_CONTENT="$(cat /etc/ld.so.preload 2>/dev/null || true)"
  if [[ -n "$PRELOAD_CONTENT" ]]; then
    fail "/etc/ld.so.preload is NOT empty — possible library injection:"
    log_full "ld.so.preload:" "$PRELOAD_CONTENT"
    show "$PRELOAD_CONTENT"
    critical "/etc/ld.so.preload contains entries — possible rootkit"
    step "Inspect /etc/ld.so.preload and remove malicious entries"
  else
    pass "/etc/ld.so.preload exists but is empty"
  fi
else
  pass "/etc/ld.so.preload does not exist"
fi

LDCONF_HITS="$(grep -RIn --binary-files=without-match -E "/tmp/|/dev/shm|/home/" /etc/ld.so.conf /etc/ld.so.conf.d/ 2>/dev/null || true)"
if [[ -z "$LDCONF_HITS" ]]; then
  pass "No suspicious entries in ld.so.conf*"
else
  fail "Suspicious entries in ld.so.conf* (review):"
  log_full "ld.so.conf suspicious:" "$LDCONF_HITS"
  show_excerpt "$LDCONF_HITS"
fi

# Check environment for LD_PRELOAD in running processes
LDPRELOAD_PROCS="$(grep -r "LD_PRELOAD" /proc/*/environ 2>/dev/null | head -n 50 || true)"
if [[ -z "$LDPRELOAD_PROCS" ]]; then
  pass "No running processes have LD_PRELOAD set"
else
  fail "Processes with LD_PRELOAD set (review):"
  log_full "LD_PRELOAD processes:" "$LDPRELOAD_PROCS"
  show_excerpt "$LDPRELOAD_PROCS"
fi

section "6) SSH keys and configuration"
SSH_ISSUES=""

# authorized_keys for all users
while IFS=: read -r username _ uid _ _ homedir _; do
  [[ "$uid" -lt 0 ]] && continue
  AK="$homedir/.ssh/authorized_keys"
  AK2="$homedir/.ssh/authorized_keys2"
  for akf in "$AK" "$AK2"; do
    if [[ -f "$akf" ]]; then
      KEY_COUNT="$(grep -c '^[^#]' "$akf" 2>/dev/null || echo 0)"
      if [[ "$KEY_COUNT" -gt 0 ]]; then
        SSH_ISSUES+="$akf: $KEY_COUNT key(s) for user $username"$'\n'
        CONTENT="$(cat "$akf" 2>/dev/null || true)"
        log_full "authorized_keys ($username - $akf):" "$CONTENT"
        # Check for command= prefix (forced commands, could be backdoor)
        if grep -qE '^(command=|no-pty|permitopen)' "$akf" 2>/dev/null; then
          SSH_ISSUES+="  ^ has forced command/restrictions — review"$'\n'
        fi
      fi
    fi
  done
done < /etc/passwd

if [[ -z "$SSH_ISSUES" ]]; then
  pass "No authorized_keys files found with keys"
else
  warn "SSH authorized_keys found (review for unauthorized access):"
  log_full "SSH keys summary:" "$SSH_ISSUES"
  show_excerpt "$SSH_ISSUES"
fi

# sshd_config audit
if [[ -f /etc/ssh/sshd_config ]]; then
  SSHD_RISKY="$(grep -nE "^(PermitRootLogin\s+(yes|without-password|prohibit-password)|AuthorizedKeysCommand|PermitEmptyPasswords\s+yes|PasswordAuthentication\s+yes)" /etc/ssh/sshd_config 2>/dev/null || true)"
  SSHD_INCLUDE="$(grep -nE "^Include" /etc/ssh/sshd_config 2>/dev/null || true)"
  if [[ -n "$SSHD_RISKY" ]]; then
    warn "sshd_config has notable settings (review):"
    log_full "sshd_config risky:" "$SSHD_RISKY"
    show "$SSHD_RISKY"
  else
    pass "sshd_config: no obviously risky settings found"
  fi
  if [[ -n "$SSHD_INCLUDE" ]]; then
    warn "sshd_config includes external files (check them too):"
    show "$SSHD_INCLUDE"
  fi
fi

# SSH config ProxyCommand/LocalCommand
if [[ -n "$U" ]]; then
  SSH_CFG="/home/$U/.ssh/config"
  if [[ -f "$SSH_CFG" ]]; then
    PROXY_HIT="$(grep -nE "^\s*(ProxyCommand|LocalCommand|PermitLocalCommand)" "$SSH_CFG" 2>/dev/null || true)"
    if [[ -n "$PROXY_HIT" ]]; then
      fail "User SSH config has active ProxyCommand/LocalCommand (review):"
      log_full "ssh config proxy:" "$PROXY_HIT"
      show "$PROXY_HIT"
      investigate "Active ProxyCommand/LocalCommand in SSH config"
      step "Review ~/.ssh/config for unexpected ProxyCommand entries"
    else
      pass "User SSH config: no active ProxyCommand/LocalCommand"
    fi
  fi
fi

section "7) Sudoers audit"
SUDOERS_HITS=""
for sf in /etc/sudoers /etc/sudoers.d/*; do
  [[ -f "$sf" ]] || continue
  CONTENT="$(cat "$sf" 2>/dev/null || true)"
  log_full "sudoers ($sf):" "$CONTENT"
  HIT="$(printf '%s\n' "$CONTENT" | grep -nE "NOPASSWD|ALL=\(ALL\)|env_keep.*LD_PRELOAD|!authenticate" 2>/dev/null || true)"
  if [[ -n "$HIT" ]]; then
    SUDOERS_HITS+="--- $sf ---"$'\n'"$HIT"$'\n'
  fi
done
if [[ -z "$SUDOERS_HITS" ]]; then
  pass "sudoers: no NOPASSWD/LD_PRELOAD env_keep entries found"
else
  warn "sudoers notable entries (review):"
  log_full "sudoers hits:" "$SUDOERS_HITS"
  show_excerpt "$SUDOERS_HITS"
fi

section "8) User/account integrity (passwd/shadow/group)"
# New UID-0 accounts
UID0="$(awk -F: '$3 == 0 && $1 != "root" {print}' /etc/passwd 2>/dev/null || true)"
if [[ -z "$UID0" ]]; then
  pass "No non-root UID 0 accounts"
else
  fail "Non-root accounts with UID 0 (backdoor indicator):"
  log_full "UID 0 accounts:" "$UID0"
  show "$UID0"
  critical "Non-root accounts with UID 0 detected — likely backdoor"
  step "Remove UID 0 backdoor accounts: sudo userdel <username>"
fi

# Accounts with truly empty password (not locked/disabled)
EMPTYPW="$(awk -F: '$2 == "" && $1 != "root" {print $1}' /etc/shadow 2>/dev/null || true)"
if [[ -z "$EMPTYPW" ]]; then
  pass "No accounts with empty password"
else
  fail "Accounts with EMPTY password (anyone can log in):"
  show "$EMPTYPW"
  critical "Accounts with empty passwords: $EMPTYPW"
  step "Lock these accounts: sudo passwd -l <username>"
fi

# Recently modified passwd/shadow/group
for cf in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
  if [[ -f "$cf" ]]; then
    MTIME="$(stat -c '%Y %y' "$cf" 2>/dev/null || true)"
    NOW="$(date +%s)"
    FTIME="$(stat -c '%Y' "$cf" 2>/dev/null || echo 0)"
    AGE_DAYS=$(( (NOW - FTIME) / 86400 ))
    if [[ $AGE_DAYS -lt 7 ]]; then
      if [[ $INSTALL_TOOLS -eq 1 ]]; then
        pass "$cf modified $AGE_DAYS day(s) ago (expected: --install-tools creates service accounts)"
      else
        warn "$cf modified $AGE_DAYS day(s) ago ($MTIME) — review"
        investigate "$cf was recently modified — check for unauthorized accounts"
      fi
    else
      pass "$cf last modified $AGE_DAYS days ago"
    fi
  fi
done

# Login history
section "8b) Login history"
LAST_OUT="$(last -n 30 2>/dev/null || true)"
if [[ -n "$LAST_OUT" ]]; then
  pass "Collected last 30 login entries"
  log_full "last output:" "$LAST_OUT"
  show_excerpt "$LAST_OUT" 15
fi

LASTB_OUT="$(lastb -n 30 2>/dev/null || true)"
if [[ -n "$LASTB_OUT" ]]; then
  warn "Failed login attempts (last 30):"
  log_full "lastb output:" "$LASTB_OUT"
  show_excerpt "$LASTB_OUT" 15
else
  pass "No failed login attempts recorded"
fi

SSH_JOURNAL="$(journalctl -u ssh -u sshd --no-pager -n 50 2>/dev/null || true)"
if [[ -n "$SSH_JOURNAL" ]]; then
  pass "Collected recent SSH journal entries"
  log_full "SSH journal:" "$SSH_JOURNAL"
  show_excerpt "$SSH_JOURNAL" 15
fi

section "9) Firewall, routing, and DNS"
# nftables
NFT_RULES="$(nft list ruleset 2>/dev/null || true)"
if [[ -n "$NFT_RULES" ]]; then
  pass "Collected nftables ruleset"
  log_full "nft ruleset:" "$NFT_RULES"
  show_excerpt "$NFT_RULES" 20
else
  warn "No nftables ruleset found (nft not available or empty)"
fi

# iptables
if have iptables; then
  IPT="$(iptables -S 2>/dev/null || true)"
  IPT_NAT="$(iptables -t nat -S 2>/dev/null || true)"
  log_full "iptables -S:" "$IPT"
  log_full "iptables -t nat -S:" "$IPT_NAT"
  IPT_NON_DEFAULT="$(printf '%s\n' "$IPT" | grep -vE '^\-P ' || true)"
  IPT_NON_DOCKER="$(printf '%s\n' "$IPT_NON_DEFAULT" | grep -vE 'DOCKER|docker|br-' || true)"
  if [[ -n "$IPT_NON_DOCKER" ]]; then
    warn "iptables has non-Docker custom rules (review):"
    show_excerpt "$IPT" 15
    investigate "Custom iptables rules found (non-Docker)"
  elif [[ -n "$IPT_NON_DEFAULT" ]]; then
    info "iptables has Docker-related rules only (normal if Docker is installed)"
    pass "iptables: only Docker rules and default policies"
  else
    pass "iptables: only default policies"
  fi
fi

# ufw
if have ufw; then
  UFW_STATUS="$(ufw status verbose 2>/dev/null || true)"
  log_full "ufw status:" "$UFW_STATUS"
  show_excerpt "$UFW_STATUS" 10
fi

# Routing
ROUTES="$(ip route 2>/dev/null || true)"
IP_RULES="$(ip rule 2>/dev/null || true)"
log_full "ip route:" "$ROUTES"
log_full "ip rule:" "$IP_RULES"
pass "Collected routing table and rules (see log)"

# DNS
RESOLV="$(cat /etc/resolv.conf 2>/dev/null || true)"
log_full "/etc/resolv.conf:" "$RESOLV"
show_excerpt "$RESOLV" 10

HOSTS_SUSPICIOUS="$(grep -vE '^\s*#|^\s*$|localhost|ip6-|broadcasthost' /etc/hosts 2>/dev/null || true)"
if [[ -n "$HOSTS_SUSPICIOUS" ]]; then
  warn "/etc/hosts has non-standard entries (review):"
  log_full "/etc/hosts non-standard:" "$HOSTS_SUSPICIOUS"
  show_excerpt "$HOSTS_SUSPICIOUS"
  investigate "/etc/hosts contains custom entries — verify they are expected"
  while IFS= read -r hline; do
    step "Verify /etc/hosts entry: $hline"
  done <<< "$HOSTS_SUSPICIOUS"
else
  pass "/etc/hosts looks standard"
fi

section "10) Kernel modules"
LSMOD_OUT="$(lsmod 2>/dev/null || true)"
if [[ -n "$LSMOD_OUT" ]]; then
  pass "Collected loaded kernel modules"
  log_full "lsmod:" "$LSMOD_OUT"
  show_excerpt "$LSMOD_OUT" 20
fi

# /etc/modules
if [[ -f /etc/modules ]]; then
  MODULES_CONTENT="$(grep -v '^\s*#' /etc/modules 2>/dev/null | grep -v '^\s*$' || true)"
  if [[ -n "$MODULES_CONTENT" ]]; then
    warn "/etc/modules has entries (review):"
    log_full "/etc/modules:" "$MODULES_CONTENT"
    show "$MODULES_CONTENT"
  else
    pass "/etc/modules is empty (no custom modules)"
  fi
fi

# modprobe.d
MODPROBE_HITS="$(grep -RIn --binary-files=without-match -E "install\s" /etc/modprobe.d/ 2>/dev/null | grep -vE "install\s+/bin/(true|false)|alsa-base\.conf|/sbin/modprobe" || true)"
if [[ -n "$MODPROBE_HITS" ]]; then
  warn "modprobe.d has install directives (review for persistence):"
  log_full "modprobe.d install:" "$MODPROBE_HITS"
  show_excerpt "$MODPROBE_HITS"
else
  pass "No suspicious modprobe.d install directives"
fi

section "11) SUID/SGID binaries and file capabilities"
show "${BLU}[*]${RST} Scanning for SUID/SGID binaries (may take a moment)..."
SUID_FILES="$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null || true)"
if [[ -n "$SUID_FILES" ]]; then
  pass "Collected SUID/SGID binaries"
  log_full "SUID/SGID:" "$SUID_FILES"
  show_excerpt "$SUID_FILES" 20
  # Flag anything in /tmp, /home, /dev/shm
  SUID_SUSP="$(printf '%s\n' "$SUID_FILES" | grep -E "^(/tmp/|/var/tmp/|/dev/shm/|/home/)" || true)"
  if [[ -n "$SUID_SUSP" ]]; then
    fail "SUID/SGID binaries in suspicious locations:"
    show "$SUID_SUSP"
  fi
fi

if have getcap; then
  CAPS="$(getcap -r / 2>/dev/null || true)"
  if [[ -n "$CAPS" ]]; then
    pass "Collected file capabilities"
    log_full "File capabilities:" "$CAPS"
    show_excerpt "$CAPS" 15
    CAPS_SUSP="$(printf '%s\n' "$CAPS" | grep -E "(/tmp/|/var/tmp/|/dev/shm/|/home/)" || true)"
    if [[ -n "$CAPS_SUSP" ]]; then
      fail "File capabilities on binaries in suspicious locations:"
      show "$CAPS_SUSP"
    fi
  fi
fi

section "12) Docker / containers"
if have docker; then
  DOCKER_PS="$(docker ps -a --no-trunc 2>/dev/null || true)"
  if [[ -n "$DOCKER_PS" ]]; then
    warn "Docker containers found (review):"
    log_full "docker ps -a:" "$DOCKER_PS"
    show_excerpt "$DOCKER_PS" 15
  else
    pass "No Docker containers"
  fi

  DOCKER_IMAGES="$(docker images --no-trunc 2>/dev/null || true)"
  if [[ -n "$DOCKER_IMAGES" ]]; then
    log_full "docker images:" "$DOCKER_IMAGES"
  fi

  # Users in docker group
  DOCKER_GROUP="$(getent group docker 2>/dev/null || true)"
  if [[ -n "$DOCKER_GROUP" ]]; then
    warn "Docker group members: $DOCKER_GROUP"
  fi
else
  pass "Docker not installed"
fi

if have podman; then
  PODMAN_PS="$(podman ps -a --no-trunc 2>/dev/null || true)"
  if [[ -n "$PODMAN_PS" ]]; then
    warn "Podman containers found (review):"
    log_full "podman ps -a:" "$PODMAN_PS"
    show_excerpt "$PODMAN_PS" 15
  fi
fi

section "13) Package integrity (debsums) and rootkit checks"
if have debsums; then
  show "${BLU}[*]${RST} Running debsums (may take a moment)..."
  DEBSUMS_OUT="$(debsums -s 2>&1 || true)"
  if [[ -z "$DEBSUMS_OUT" ]]; then
    pass "debsums: no modified packaged files reported"
  else
    log_full "debsums:" "$DEBSUMS_OUT"
    DEBSUMS_CHANGED="$(printf '%s\n' "$DEBSUMS_OUT" | grep -v "missing file" || true)"
    DEBSUMS_MISSING="$(printf '%s\n' "$DEBSUMS_OUT" | grep "missing file" || true)"
    if [[ -n "$DEBSUMS_CHANGED" ]]; then
      fail "debsums: package files have CHANGED checksums (possible tampering):"
      show_excerpt "$DEBSUMS_CHANGED"
      critical "Package files with changed checksums — possible binary tampering"
      step "Reinstall affected packages: sudo apt-get install --reinstall <package>"
    fi
    if [[ -n "$DEBSUMS_MISSING" ]]; then
      MISSING_COUNT="$(printf '%s\n' "$DEBSUMS_MISSING" | wc -l)"
      info "debsums: $MISSING_COUNT missing files (packages partially removed — not a security issue)"
      pass "debsums: missing files are from removed packages (info only)"
    fi
  fi
else
  warn "debsums not available"
fi

if have rkhunter; then
  show "${BLU}[*]${RST} Running rkhunter..."
  rkhunter --update >> "$LOG_FILE" 2>&1 || true
  RKH="$(rkhunter --check --sk --rwo 2>/dev/null || true)"
  if printf '%s\n' "$RKH" | grep -E "Warning:" -q 2>/dev/null; then
    warn "rkhunter warnings present:"
    log_full "rkhunter:" "$RKH"
    show_excerpt "$RKH"
  else
    pass "rkhunter: no warnings"
  fi
else
  warn "rkhunter not available"
fi

if have chkrootkit; then
  show "${BLU}[*]${RST} Running chkrootkit..."
  CHK="$(chkrootkit 2>/dev/null || true)"
  if printf '%s\n' "$CHK" | grep -E "INFECTED|infected" -q 2>/dev/null; then
    fail "chkrootkit indicates infection:"
    log_full "chkrootkit:" "$CHK"
    show_excerpt "$CHK"
    critical "chkrootkit detected infection indicators"
    step "Investigate chkrootkit results in the full log"
  else
    pass "chkrootkit: no infected indicators"
  fi
else
  warn "chkrootkit not available"
fi

section "14) Malware scan (ClamAV) — focused paths"
if have clamscan && [[ -n "$U" ]]; then
  SCAN_PATHS=( "/home/$U" "/tmp" "/var/tmp" )
  show "${BLU}[*]${RST} Running clamscan on: ${SCAN_PATHS[*]} (this may take time)"
  CLAM="$(clamscan -r --infected --no-summary "${SCAN_PATHS[@]}" 2>/dev/null || true)"
  if [[ -z "$CLAM" ]]; then
    pass "ClamAV: no infected files detected in scanned paths"
  else
    fail "ClamAV reported infected files:"
    log_full "ClamAV:" "$CLAM"
    show_excerpt "$CLAM"
    critical "ClamAV detected malware"
    step "Quarantine/delete infected files reported by ClamAV"
  fi
else
  warn "ClamAV scan skipped (missing clamscan or no SUDO_USER)"
fi

section "15) Node/npm footprint (global packages, npm logs)"
if [[ -n "$U" ]] && have npm; then
  NPMG="$(sudo -u "$U" npm list -g --depth=0 2>/dev/null || true)"
  if [[ -n "$NPMG" ]]; then
    pass "Collected global npm packages"
    log_full "npm global:" "$NPMG"
    show_excerpt "$NPMG" 20
    if printf '%s\n' "$NPMG" | grep -E "request|axios" -q 2>/dev/null; then
      warn "axios/request present globally — review why"
    fi
  fi

  NPMLOGS="/home/$U/.npm/_logs"
  if [[ -d "$NPMLOGS" ]]; then
    REC_NPMLOGS="$(find "$NPMLOGS" -type f -mtime -7 2>/dev/null || true)"
    if [[ -z "$REC_NPMLOGS" ]]; then
      pass "No recent npm logs in last 7 days"
    else
      warn "Recent npm logs (last 7 days):"
      log_full "npm logs:" "$REC_NPMLOGS"
      show_excerpt "$REC_NPMLOGS"
    fi
  fi
else
  warn "npm not found or no SUDO_USER — skipping npm checks"
fi

section "16) Lynis audit (high-signal summary)"
if have lynis; then
  show "${BLU}[*]${RST} Running lynis audit system..."
  lynis audit system --quick >> "$LOG_FILE" 2>&1 || true
  LYN_SUM="$(grep -E "Warnings|Suggestions|Hardening index" "$LOG_FILE" | tail -n 50 || true)"
  if [[ -n "$LYN_SUM" ]]; then
    pass "Lynis audit completed (see log for details)"
    show_excerpt "$LYN_SUM"
  else
    warn "Lynis ran, but summary markers not found (check log)"
  fi
else
  warn "lynis not available"
fi

# =========
# Copy log to user space
# =========
USER_LOG=""
if [[ -n "$U" ]]; then
  USER_LOG_DIR="/home/$U/security_check"
  mkdir -p "$USER_LOG_DIR" 2>/dev/null || true
  USER_LOG="${USER_LOG_DIR}/$(basename "$LOG_FILE")"
  if cp "$LOG_FILE" "$USER_LOG" 2>/dev/null; then
    chown "$U":"$U" "$USER_LOG" 2>/dev/null || true
    chown "$U":"$U" "$USER_LOG_DIR" 2>/dev/null || true
    chmod 600 "$USER_LOG" 2>/dev/null || true
  else
    USER_LOG=""
  fi
fi

# =====================
# STRUCTURED REPORT
# =====================
report() { printf '%s\n' "$1"; printf '%s\n' "$1" >> "$LOG_FILE"; }

report ""
report "======================================="
report "       SECURITY AUDIT REPORT"
report "======================================="
report "Date: $(date -Is)"
report "Host: $(hostname)"
report "User: ${SUDO_USER:-$USER}"
report ""

# Verdict
if [[ ${#FINDINGS_CRITICAL[@]} -gt 0 ]]; then
  report "${RED}--- VERDICT: COMPROMISED ---${RST}"
  report "${RED}Critical indicators found — immediate action required!${RST}"
elif [[ ${#FINDINGS_INVESTIGATE[@]} -gt 0 ]]; then
  report "${YEL}--- VERDICT: INVESTIGATE ---${RST}"
  report "${YEL}Some findings require manual review (see below).${RST}"
else
  report "${GRN}--- VERDICT: CLEAN ---${RST}"
  report "${GRN}No indicators of compromise found.${RST}"
fi

report ""

# Critical
report "--- CRITICAL (immediate action) ---"
if [[ ${#FINDINGS_CRITICAL[@]} -gt 0 ]]; then
  for f in "${FINDINGS_CRITICAL[@]}"; do
    report "  ${RED}!${RST} $f"
  done
else
  report "  None"
fi
report ""

# Investigate
report "--- INVESTIGATE (manual review needed) ---"
if [[ ${#FINDINGS_INVESTIGATE[@]} -gt 0 ]]; then
  for f in "${FINDINGS_INVESTIGATE[@]}"; do
    report "  ${YEL}?${RST} $f"
  done
else
  report "  None"
fi
report ""

# Info
report "--- INFORMATIONAL ---"
if [[ ${#FINDINGS_INFO[@]} -gt 0 ]]; then
  for f in "${FINDINGS_INFO[@]}"; do
    report "  - $f"
  done
else
  report "  None"
fi
report ""

# Stats
report "--- STATISTICS ---"
report "  Checks passed: $PASS_COUNT"
report "  Warnings:      $WARN_COUNT"
report "  Failures:       $FAIL_COUNT"
report ""

# Next steps
report "--- RECOMMENDED NEXT STEPS ---"
if [[ ${#NEXT_STEPS[@]} -gt 0 ]]; then
  for s in "${NEXT_STEPS[@]}"; do
    report "  → $s"
  done
elif [[ ${#FINDINGS_INVESTIGATE[@]} -gt 0 ]]; then
  report "  → Review the findings above and verify they are expected"
else
  report "  → No further action required"
fi
report ""

report "--- LOG FILES ---"
report "  Full log:  $LOG_FILE"
if [[ -n "$USER_LOG" ]]; then
  report "  User copy: $USER_LOG"
fi
report "======================================="

# Exit code
if [[ ${#FINDINGS_CRITICAL[@]} -gt 0 ]]; then
  exit 2
elif [[ ${#FINDINGS_INVESTIGATE[@]} -gt 0 ]]; then
  exit 1
else
  exit 0
fi
