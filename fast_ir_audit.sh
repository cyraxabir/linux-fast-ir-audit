#!/usr/bin/env bash
# ==============================================================================
# Linux IR Audit - Read-Only Security Audit & Evidence Collector
# Edition A: single Bash script | Linux hosts only | strict operational read-only
#
# Writes ONLY its own report/evidence under /tmp/ir_audit_* plus an archive and
# checksum. It does not install tools, change configuration, stop processes,
# alter firewall rules, modify accounts, or remediate findings.
#
# Note: reading files may update atime on filesystems configured to do so.
# Evidence collection consumes CPU, memory, disk I/O, and storage.
# ==============================================================================

set -uo pipefail
umask 077

SCRIPT_VERSION="1.0.2"
HOST="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)"
# Determine the VM's primary local IP without making any network connection.
PRIMARY_IP=""
if command -v ip >/dev/null 2>&1; then
  PRIMARY_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '
    { for (i=1; i<=NF; i++) if ($i=="src" && (i+1)<=NF) { print $(i+1); exit } }
  ')"
fi
if [[ -z "${PRIMARY_IP}" ]] && command -v hostname >/dev/null 2>&1; then
  PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
[[ -n "${PRIMARY_IP}" ]] || PRIMARY_IP="Not detected"
ALL_IPS=""
if command -v hostname >/dev/null 2>&1; then
  ALL_IPS="$(hostname -I 2>/dev/null | xargs 2>/dev/null || true)"
fi
[[ -n "${ALL_IPS}" ]] || ALL_IPS="${PRIMARY_IP}"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="/tmp/ir_audit_${HOST}_${TS}"
EV_DIR="${OUT_DIR}/evidence"
REPORT="${OUT_DIR}/SUMMARY_REPORT.txt"
FINDINGS_TSV="${OUT_DIR}/findings.tsv"
FINDINGS_JSON="${OUT_DIR}/findings.json"
MANIFEST="${OUT_DIR}/SHA256SUMS"
ARCHIVE="/tmp/ir_evidence_${HOST}_${TS}.tar.gz"
ARCHIVE_SHA="${ARCHIVE}.sha256"

ALERT_COUNT=0
WARN_COUNT=0
INFO_COUNT=0
ERROR_COUNT=0

# Findings are stored as: severity<TAB>confidence<TAB>module<TAB>description
: > /dev/null
mkdir -p "${EV_DIR}" || {
  echo "[ERROR] Cannot create ${EV_DIR}" >&2
  exit 1
}
chmod 700 "${OUT_DIR}" 2>/dev/null || true
: > "${REPORT}"
: > "${FINDINGS_TSV}"

have() { command -v "$1" >/dev/null 2>&1; }

log()  { printf '%s\n' "$*" | tee -a "${REPORT}"; }
sec()  { log ""; log "================================================================"; log "$*"; log "================================================================"; }
info() { INFO_COUNT=$((INFO_COUNT + 1)); log "[INFO] $*"; }
warn() { WARN_COUNT=$((WARN_COUNT + 1)); log "[WARN] $*"; }
error(){ ERROR_COUNT=$((ERROR_COUNT + 1)); log "[ERROR] $*"; }

finding() {
  local severity="$1" confidence="$2" module="$3" description="$4"
  case "${severity}" in
    CRITICAL|HIGH) ALERT_COUNT=$((ALERT_COUNT + 1)) ;;
    MEDIUM|LOW) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    *) INFO_COUNT=$((INFO_COUNT + 1)) ;;
  esac
  # Keep TSV fields single-line and tab-free.
  description="${description//$'\t'/ }"
  description="${description//$'\n'/ }"
  printf '%s\t%s\t%s\t%s\n' "${severity}" "${confidence}" "${module}" "${description}" >> "${FINDINGS_TSV}"
  log "[${severity}] [confidence:${confidence}] [${module}] ${description}"
}

capture() {
  # capture output-file command [args...]
  local dest="$1"; shift
  "$@" > "${dest}" 2>&1
  local rc=$?
  if [[ ${rc} -ne 0 ]]; then
    printf '\n[command exit status: %s]\n' "${rc}" >> "${dest}"
  fi
  return 0
}

capture_shell() {
  # capture_shell output-file command-string
  local dest="$1"; shift
  bash -c "$*" > "${dest}" 2>&1
  local rc=$?
  if [[ ${rc} -ne 0 ]]; then
    printf '\n[command exit status: %s]\n' "${rc}" >> "${dest}"
  fi
  return 0
}

is_linux() {
  [[ "$(uname -s 2>/dev/null)" == "Linux" ]]
}

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "[!] Run with root privileges for a complete audit: sudo bash $0" >&2
  exit 1
fi

if ! is_linux; then
  echo "[!] This script supports Linux hosts only." >&2
  exit 1
fi

log "LINUX IR AUDIT - READ-ONLY SECURITY COLLECTION"
log "Script version : ${SCRIPT_VERSION}"
log "Hostname       : ${HOST}"
log "VM primary IP  : ${PRIMARY_IP}"
log "VM IP address(es): ${ALL_IPS}"
log "UTC start      : ${TS}"
log "Kernel         : $(uname -a 2>/dev/null)"
log "Output         : ${OUT_DIR}"
log "Policy         : No remediation; no configuration or service changes."
log "Note           : Collection writes evidence files and may cause normal read I/O."

# ------------------------------------------------------------------------------
# 1. SYSTEM INVENTORY
# ------------------------------------------------------------------------------
sec "1. SYSTEM INVENTORY"
{
  echo "Hostname: $(hostname -f 2>/dev/null || hostname 2>/dev/null)"
  echo "VM primary IP: ${PRIMARY_IP}"
  echo "VM IP address(es): ${ALL_IPS}"
  echo "Date UTC: $(date -u -Is 2>/dev/null)"
  echo "Uptime:"
  uptime 2>&1
  echo
  echo "OS release:"
  cat /etc/os-release 2>/dev/null
  echo
  echo "Kernel:"
  uname -a 2>&1
  echo
  echo "Architecture:"
  uname -m 2>&1
  echo
  echo "Memory:"
  free -h 2>&1
  echo
  echo "Filesystem usage:"
  df -hT 2>&1
  echo
  echo "Block devices:"
  lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS 2>&1
} > "${EV_DIR}/system_inventory.txt" 2>&1
info "System inventory collected."

# ------------------------------------------------------------------------------
# 2. VPN, TUNNELING AND PROXY INDICATORS
# ------------------------------------------------------------------------------
sec "2. VPN, TUNNELING AND PROXY INDICATORS"
TUNNEL_BINS=(tailscale tailscaled zerotier-one wg wg-quick cloudflared ngrok frpc frps chisel rathole bore gost sshuttle)
FOUND_TUNNEL=0

for bin in "${TUNNEL_BINS[@]}"; do
  BIN_PATH="$(command -v "${bin}" 2>/dev/null || true)"
  if [[ -n "${BIN_PATH}" ]]; then
    finding "MEDIUM" "LOW" "tunneling" "Tunnel/VPN utility installed: ${bin} (${BIN_PATH}); validate authorization."
    FOUND_TUNNEL=1
  fi
done

if have pgrep; then
  if pgrep -af 'tailscale|zerotier|cloudflared|ngrok|frpc|frps|chisel|rathole|bore|gost|sshuttle' > "${EV_DIR}/tunnel_processes.txt" 2>/dev/null; then
    finding "MEDIUM" "MEDIUM" "tunneling" "Potential VPN/tunnel process found; inspect evidence/tunnel_processes.txt."
    FOUND_TUNNEL=1
  else
    : > "${EV_DIR}/tunnel_processes.txt"
  fi
fi

if have ip; then
  ip -brief link > "${EV_DIR}/network_interfaces.txt" 2>&1 || true
  if grep -Ei 'tailscale|(^|[[:space:]])(wg|zt|tun|tap)[0-9a-z._-]*' "${EV_DIR}/network_interfaces.txt" > "${EV_DIR}/tunnel_interfaces.txt"; then
    finding "MEDIUM" "LOW" "tunneling" "VPN/tunnel-like network interface found; verify ownership."
  else
    : > "${EV_DIR}/tunnel_interfaces.txt"
  fi
fi

if have env; then
  env | grep -Ei '(^|_)(http|https|all|no)_proxy=' > "${EV_DIR}/proxy_environment.txt" 2>/dev/null || true
fi

if [[ ${FOUND_TUNNEL} -eq 0 ]]; then
  info "No known tunnel/VPN binary or matching process was identified."
fi

# Save Tailscale details only if installed.
if have tailscale; then
  capture "${EV_DIR}/tailscale_status.txt" tailscale status
  capture "${EV_DIR}/tailscale_ip.txt" tailscale ip
fi

# ------------------------------------------------------------------------------
# 3. SSH CONFIGURATION AND AUTHORIZED KEYS
# ------------------------------------------------------------------------------
sec "3. SSH CONFIGURATION AND AUTHORIZED KEYS"
{
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [[ -f "${f}" ]] || continue
    echo "### ${f}"
    grep -Ev '^[[:space:]]*#|^[[:space:]]*$' "${f}" 2>/dev/null || true
    echo
  done
} > "${EV_DIR}/sshd_config_effective_fragments.txt"

{
  for keyfile in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
    [[ -f "${keyfile}" ]] || continue
    echo "### FILE: ${keyfile}"
    stat -c 'Owner: %U:%G | Mode: %a | Modified: %y | Changed: %z' "${keyfile}" 2>/dev/null || true
    echo "Non-comment key count: $(grep -Evc '^[[:space:]]*#|^[[:space:]]*$' "${keyfile}" 2>/dev/null || true)"
    # Public keys are sensitive operational metadata; output directory is mode 700.
    grep -Ev '^[[:space:]]*#|^[[:space:]]*$' "${keyfile}" 2>/dev/null || true
    echo
  done
} > "${EV_DIR}/ssh_authorized_keys.txt"

if [[ -s "${EV_DIR}/ssh_authorized_keys.txt" ]]; then
  warn "SSH authorized_keys evidence collected; manually validate each key and its owner."
else
  info "No authorized_keys files found in the common root/home locations."
fi

RECENT_KEYS="$(find /root /home -maxdepth 4 -type f -name 'authorized_keys*' -mtime -7 -print 2>/dev/null || true)"
if [[ -n "${RECENT_KEYS}" ]]; then
  finding "HIGH" "MEDIUM" "ssh" "authorized_keys file modified within the last 7 days: $(echo "${RECENT_KEYS}" | tr '\n' ' ')"
fi

if have sshd; then
  capture "${EV_DIR}/sshd_effective_config.txt" sshd -T
else
  info "sshd binary unavailable; effective sshd configuration was not queried."
fi

# ------------------------------------------------------------------------------
# 4. USERS, PASSWORD STATE AND PRIVILEGES
# ------------------------------------------------------------------------------
sec "4. USERS, PASSWORD STATE AND PRIVILEGES"
cp -p /etc/passwd "${EV_DIR}/passwd" 2>/dev/null || true
cp -p /etc/group "${EV_DIR}/group" 2>/dev/null || true
cp -p /etc/sudoers "${EV_DIR}/sudoers" 2>/dev/null || true
if [[ -d /etc/sudoers.d ]]; then
  mkdir -p "${EV_DIR}/sudoers.d"
  cp -p /etc/sudoers.d/* "${EV_DIR}/sudoers.d/" 2>/dev/null || true
fi

UID0_USERS="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd 2>/dev/null)"
if [[ -n "${UID0_USERS}" ]]; then
  finding "CRITICAL" "HIGH" "accounts" "Non-root account(s) with UID 0: $(echo "${UID0_USERS}" | tr '\n' ' ')"
else
  info "No non-root UID 0 accounts found."
fi

if [[ -r /etc/shadow ]]; then
  EMPTY_PW="$(awk -F: '($2 == "" || $2 == "::") {print $1}' /etc/shadow 2>/dev/null)"
  if [[ -n "${EMPTY_PW}" ]]; then
    finding "HIGH" "HIGH" "accounts" "Account(s) with empty password field: $(echo "${EMPTY_PW}" | tr '\n' ' ')"
  else
    info "No empty password fields detected in /etc/shadow."
  fi
else
  warn "Cannot read /etc/shadow; empty-password check unavailable."
fi

awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1 " UID=" $3 " HOME=" $6 " SHELL=" $7}' /etc/passwd > "${EV_DIR}/interactive_login_users.txt" 2>/dev/null || true
grep -E '^(sudo|wheel|admin|docker|lxd):' /etc/group > "${EV_DIR}/privileged_groups.txt" 2>/dev/null || true

if grep -rnE '^[[:space:]]*[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null > "${EV_DIR}/nopasswd_sudoers.txt"; then
  finding "MEDIUM" "MEDIUM" "privileges" "NOPASSWD sudo rule(s) found; validate whether they are approved."
else
  : > "${EV_DIR}/nopasswd_sudoers.txt"
fi

# Record exact sudo policy file timestamps and metadata (no configuration changes).
SUDOERS_META="${EV_DIR}/sudoers_file_metadata.txt"
: > "${SUDOERS_META}"
{
  printf '%s\n' 'Sudo policy file metadata (timestamps are host-local timezone):'
  printf '%s\n' 'PATH | LAST_MODIFIED (mtime) | METADATA_CHANGED (ctime) | OWNER | MODE'
  if [[ -e /etc/sudoers || -L /etc/sudoers ]]; then
    stat -c '%n | %y | %z | %U:%G | %a' /etc/sudoers 2>/dev/null || echo '/etc/sudoers | metadata unavailable'
  else
    echo '/etc/sudoers | not present'
  fi
  if [[ -d /etc/sudoers.d ]]; then
    while IFS= read -r -d '' sudoers_file; do
      stat -c '%n | %y | %z | %U:%G | %a' "${sudoers_file}" 2>/dev/null || echo "${sudoers_file} | metadata unavailable"
    done < <(find /etc/sudoers.d -maxdepth 1 -type f -print0 2>/dev/null | sort -z)
  else
    echo '/etc/sudoers.d | directory not present'
  fi
} > "${SUDOERS_META}"
info "Sudoers file timestamps and metadata saved to evidence/sudoers_file_metadata.txt."
while IFS= read -r meta_line; do
  log "  ${meta_line}"
done < "${SUDOERS_META}"

RECENT_AUTH="$(find /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d -mtime -7 -print 2>/dev/null || true)"
if [[ -n "${RECENT_AUTH}" ]]; then
  finding "MEDIUM" "LOW" "accounts" "Account or sudo configuration path modified within 7 days: $(echo "${RECENT_AUTH}" | tr '\n' ' ')"
fi

# ------------------------------------------------------------------------------
# 5. AUTHENTICATION AND LOGIN EVIDENCE
# ------------------------------------------------------------------------------
sec "5. AUTHENTICATION AND LOGIN EVIDENCE"
if have w; then capture "${EV_DIR}/active_sessions.txt" w; fi
if have who; then capture "${EV_DIR}/who.txt" who -a; fi
if have last; then capture "${EV_DIR}/last_logins.txt" last -n 50 -a; fi
if have lastb; then capture "${EV_DIR}/failed_logins.txt" lastb -n 50 -a; fi

if have journalctl; then
  journalctl --no-pager -n 2000 2>/dev/null | grep -Ei 'Failed password|authentication failure|Accepted (password|publickey)|Invalid user|sudo:|session opened' > "${EV_DIR}/auth_log_indicators.txt" || true
elif [[ -r /var/log/auth.log ]]; then
  grep -Ei 'Failed password|authentication failure|Accepted (password|publickey)|Invalid user|sudo:|session opened' /var/log/auth.log | tail -n 2000 > "${EV_DIR}/auth_log_indicators.txt" 2>/dev/null || true
elif [[ -r /var/log/secure ]]; then
  grep -Ei 'Failed password|authentication failure|Accepted (password|publickey)|Invalid user|sudo:|session opened' /var/log/secure | tail -n 2000 > "${EV_DIR}/auth_log_indicators.txt" 2>/dev/null || true
else
  info "No supported authentication log source found."
fi

FAIL_COUNT="$(grep -Eic 'Failed password|authentication failure|Invalid user' "${EV_DIR}/auth_log_indicators.txt" 2>/dev/null || echo 0)"
if [[ "${FAIL_COUNT}" =~ ^[0-9]+$ ]] && (( FAIL_COUNT >= 20 )); then
  finding "MEDIUM" "MEDIUM" "authentication" "At least ${FAIL_COUNT} failed/invalid authentication log entries in collected sample; investigate source IPs and time window."
elif [[ "${FAIL_COUNT}" =~ ^[0-9]+$ ]] && (( FAIL_COUNT > 0 )); then
  info "${FAIL_COUNT} failed/invalid authentication entries found in collected sample."
fi

# ------------------------------------------------------------------------------
# 6. PROCESS INVENTORY AND SUSPICIOUS EXECUTION
# ------------------------------------------------------------------------------
sec "6. PROCESS INVENTORY AND SUSPICIOUS EXECUTION"
if have ps; then capture "${EV_DIR}/process_tree.txt" ps auxwwf; fi
if have pgrep; then
  if pgrep -af 'xmrig|minerd|kinsing|kdevtmpfsi|/dev/tcp/|nc[[:space:]]+-e|ncat[[:space:]]+-e|curl.*\|.*sh|wget.*\|.*sh' > "${EV_DIR}/suspicious_processes.txt" 2>/dev/null; then
    finding "HIGH" "MEDIUM" "processes" "Known suspicious process/command pattern matched; inspect suspicious_processes.txt."
  else
    : > "${EV_DIR}/suspicious_processes.txt"
    info "No configured suspicious process patterns matched."
  fi
fi

if ls -l /proc/[0-9]*/exe 2>/dev/null | grep '(deleted)' > "${EV_DIR}/deleted_executable_processes.txt"; then
  finding "HIGH" "MEDIUM" "processes" "Process executable link points to a deleted file; inspect deleted_executable_processes.txt."
else
  : > "${EV_DIR}/deleted_executable_processes.txt"
fi

# ------------------------------------------------------------------------------
# 7. NETWORK SNAPSHOT
# ------------------------------------------------------------------------------
sec "7. NETWORK SNAPSHOT"
if have ss; then
  capture "${EV_DIR}/listening_sockets.txt" ss -tulpen
  capture "${EV_DIR}/established_connections.txt" ss -tupn
elif have netstat; then
  capture "${EV_DIR}/listening_sockets.txt" netstat -tulpen
  capture "${EV_DIR}/established_connections.txt" netstat -tupn
else
  warn "Neither ss nor netstat is available; socket inventory unavailable."
fi

if have ip; then
  capture "${EV_DIR}/ip_addresses.txt" ip -brief address
  capture "${EV_DIR}/ip_routes.txt" ip route show
  capture "${EV_DIR}/ip_neighbors.txt" ip neigh show
fi

if have getent; then
  capture "${EV_DIR}/hosts_resolution.txt" getent hosts localhost
fi

# ------------------------------------------------------------------------------
# 8. PERSISTENCE: SYSTEMD, CRON AND STARTUP
# ------------------------------------------------------------------------------
sec "8. PERSISTENCE: SYSTEMD, CRON AND STARTUP"
if have systemctl; then
  capture "${EV_DIR}/running_services.txt" systemctl list-units --type=service --state=running --no-pager
  capture "${EV_DIR}/enabled_services.txt" systemctl list-unit-files --type=service --state=enabled --no-pager
  capture "${EV_DIR}/systemd_timers.txt" systemctl list-timers --all --no-pager
fi

find /etc/systemd/system /usr/local/lib/systemd/system /etc/init.d -maxdepth 3 -type f -mtime -14 -print 2>/dev/null > "${EV_DIR}/recent_service_files.txt" || true
if [[ -s "${EV_DIR}/recent_service_files.txt" ]]; then
  finding "MEDIUM" "LOW" "persistence" "System service/init file modified within 14 days; review recent_service_files.txt."
fi

grep -rnE 'ExecStart=.*(/tmp/|/dev/shm/|/var/tmp/|curl|wget|base64|bash -c|sh -c|nc[[:space:]]|ncat|python)' /etc/systemd/system 2>/dev/null > "${EV_DIR}/suspicious_service_commands.txt" || true
if [[ -s "${EV_DIR}/suspicious_service_commands.txt" ]]; then
  finding "HIGH" "MEDIUM" "persistence" "Potentially suspicious ExecStart command pattern found in systemd units."
fi

{
  echo "### /etc/crontab"
  cat /etc/crontab 2>/dev/null || true
  echo
  echo "### /etc/cron.d"
  for f in /etc/cron.d/*; do [[ -f "${f}" ]] && { echo "## ${f}"; cat "${f}" 2>/dev/null; }; done
  echo
  echo "### User crontabs"
  while IFS=: read -r user _; do
    jobs="$(crontab -u "${user}" -l 2>/dev/null || true)"
    if [[ -n "${jobs}" ]]; then
      echo "## USER: ${user}"
      printf '%s\n' "${jobs}"
    fi
  done < /etc/passwd
  echo
  echo "### Periodic cron directories"
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [[ -d "${d}" ]] || continue
    find "${d}" -maxdepth 1 -type f -printf '%p | %u:%g | %m | %TY-%Tm-%Td %TH:%TM\n' 2>/dev/null
  done
} > "${EV_DIR}/cron_inventory.txt" 2>&1

if grep -Ein '(curl|wget|base64|bash[[:space:]]+-i|/dev/tcp|/tmp/|/dev/shm/|nc[[:space:]]|ncat|python.*-c|perl.*-e|xmrig)' "${EV_DIR}/cron_inventory.txt" > "${EV_DIR}/suspicious_cron_patterns.txt"; then
  finding "HIGH" "MEDIUM" "persistence" "Suspicious command pattern found in cron inventory; manual validation required."
else
  : > "${EV_DIR}/suspicious_cron_patterns.txt"
fi

for f in /etc/rc.local /etc/profile /etc/bash.bashrc /root/.bashrc /root/.profile; do
  [[ -f "${f}" ]] || continue
  stat -c '%n | %U:%G | %a | modified=%y' "${f}" 2>/dev/null
done > "${EV_DIR}/startup_file_metadata.txt"

# ------------------------------------------------------------------------------
# 9. MALWARE AND SUSPICIOUS FILE INDICATORS
# ------------------------------------------------------------------------------
sec "9. MALWARE AND SUSPICIOUS FILE INDICATORS"
find /tmp /var/tmp /dev/shm -maxdepth 3 -type f \
  \( -executable -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.elf' \) \
  ! -path "${OUT_DIR}/*" -print 2>/dev/null > "${EV_DIR}/temporary_executables.txt" || true
if [[ -s "${EV_DIR}/temporary_executables.txt" ]]; then
  finding "MEDIUM" "LOW" "malware" "Executable/script files found in temporary directories; inspect temporary_executables.txt."
fi

# Search common web roots for high-signal PHP webshell primitives. This is a
# heuristic only; legitimate applications may contain these strings.
WEB_ROOTS=()
for d in /var/www /srv/www /usr/share/nginx/html; do
  [[ -d "${d}" ]] && WEB_ROOTS+=("${d}")
done
if ((${#WEB_ROOTS[@]} > 0)) && have grep; then
  grep -RIlE --include='*.php' --exclude-dir=vendor --exclude-dir=node_modules \
    '(eval[[:space:]]*\([[:space:]]*base64_decode|assert[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST)|shell_exec[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST)|passthru[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST))' \
    "${WEB_ROOTS[@]}" 2>/dev/null > "${EV_DIR}/webshell_heuristic_matches.txt" || true
  if [[ -s "${EV_DIR}/webshell_heuristic_matches.txt" ]]; then
    finding "HIGH" "MEDIUM" "malware" "Potential PHP webshell heuristic match; inspect listed files and validate manually."
  fi
fi

# ------------------------------------------------------------------------------
# 10. FILESYSTEM PERMISSIONS, SUID/SGID AND CAPABILITIES
# ------------------------------------------------------------------------------
sec "10. FILESYSTEM PERMISSIONS AND CAPABILITIES"
# Bounded search: common executable/application paths, max depth 5.
find /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin /opt \
  -xdev -maxdepth 5 -type f \( -perm -4000 -o -perm -2000 \) -printf '%m %u:%g %p\n' \
  2>/dev/null > "${EV_DIR}/suid_sgid_files.txt" || true

if have getcap; then
  capture_shell "${EV_DIR}/file_capabilities.txt" "getcap -r /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin /opt 2>/dev/null"
else
  info "getcap is unavailable; file capability inventory skipped."
fi

# Recently changed executable files in common system paths; bounded and sampled.
find /usr/local/bin /usr/local/sbin /opt -xdev -maxdepth 5 -type f -executable -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM %u:%g %p\n' \
  2>/dev/null > "${EV_DIR}/recent_executables.txt" || true
if [[ -s "${EV_DIR}/recent_executables.txt" ]]; then
  finding "LOW" "LOW" "filesystem" "Executable files under /usr/local or /opt modified within 7 days; validate expected deployments."
fi

# ------------------------------------------------------------------------------
# 11. KERNEL AND SECURITY POSTURE
# ------------------------------------------------------------------------------
sec "11. KERNEL AND SECURITY POSTURE"
if have lsmod; then capture "${EV_DIR}/loaded_kernel_modules.txt" lsmod; fi
if [[ -s /etc/ld.so.preload ]]; then
  finding "HIGH" "MEDIUM" "kernel_security" "/etc/ld.so.preload is non-empty; verify every referenced library."
  cp -p /etc/ld.so.preload "${EV_DIR}/ld.so.preload" 2>/dev/null || true
else
  info "/etc/ld.so.preload is absent or empty."
fi

if have getenforce; then capture "${EV_DIR}/selinux_status.txt" getenforce; fi
if have aa-status; then capture "${EV_DIR}/apparmor_status.txt" aa-status; fi
if have ufw; then capture "${EV_DIR}/ufw_status.txt" ufw status verbose; fi
if have firewall-cmd; then capture "${EV_DIR}/firewalld_status.txt" firewall-cmd --state; fi
if have nft; then capture "${EV_DIR}/nft_ruleset.txt" nft list ruleset; fi
if have iptables; then capture "${EV_DIR}/iptables_rules.txt" iptables -S; fi

# Package inventory only; no updates, installs, or package verification actions.
if have dpkg-query; then
  capture "${EV_DIR}/installed_packages.txt" dpkg-query -W -f='${binary:Package}\t${Version}\n'
elif have rpm; then
  capture "${EV_DIR}/installed_packages.txt" rpm -qa
fi

# ------------------------------------------------------------------------------
# 12. REPORTING, JSON, HASHES AND ARCHIVE
# ------------------------------------------------------------------------------
sec "12. REPORTING AND EVIDENCE INTEGRITY"
log "Critical/High findings : ${ALERT_COUNT}"
log "Medium/Low findings    : ${WARN_COUNT}"
log "Informational findings : ${INFO_COUNT}"
log "Collection errors      : ${ERROR_COUNT}"

# Convert TSV findings to valid JSON using Python 3 if present, otherwise awk.
if have python3; then
  python3 - "${FINDINGS_TSV}" "${FINDINGS_JSON}" <<'PY'
import csv, json, sys
src, dst = sys.argv[1], sys.argv[2]
items = []
with open(src, newline="", encoding="utf-8", errors="replace") as f:
    for row in csv.reader(f, delimiter="\t"):
        if len(row) == 4:
            items.append({
                "severity": row[0],
                "confidence": row[1],
                "module": row[2],
                "description": row[3]
            })
with open(dst, "w", encoding="utf-8") as f:
    json.dump({"schema_version": "1.0", "findings": items}, f, indent=2)
    f.write("\n")
PY
else
  awk -F '\t' '
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return s }
    BEGIN { print "{\"schema_version\":\"1.0\",\"findings\":["; first=1 }
    NF >= 4 {
      if (!first) printf ",\n";
      printf "{\"severity\":\"%s\",\"confidence\":\"%s\",\"module\":\"%s\",\"description\":\"%s\"}", esc($1), esc($2), esc($3), esc($4);
      first=0
    }
    END { print "]}" }
  ' "${FINDINGS_TSV}" > "${FINDINGS_JSON}"
fi

# Hash all collected files except the manifest itself.
if have sha256sum; then
  (
    cd "${OUT_DIR}" || exit 1
    find . -type f ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 -r sha256sum
  ) > "${MANIFEST}" 2>"${OUT_DIR}/hash_errors.txt"
else
  error "sha256sum unavailable; evidence manifest not generated."
fi

# Archive is created only after all report/evidence files are complete.
if have tar; then
  tar -czf "${ARCHIVE}" -C /tmp "$(basename "${OUT_DIR}")" 2>"${OUT_DIR}/archive_errors.txt"
  if [[ -f "${ARCHIVE}" ]]; then
    chmod 600 "${ARCHIVE}" 2>/dev/null || true
    if have sha256sum; then
      sha256sum "${ARCHIVE}" > "${ARCHIVE_SHA}"
      chmod 600 "${ARCHIVE_SHA}" 2>/dev/null || true
    fi
  else
    error "Evidence archive creation failed; see archive_errors.txt if present."
  fi
else
  error "tar unavailable; evidence archive not created."
fi

chmod -R go-rwx "${OUT_DIR}" 2>/dev/null || true
chmod 600 "${REPORT}" "${FINDINGS_TSV}" "${FINDINGS_JSON}" "${MANIFEST}" 2>/dev/null || true

log ""
log "==================== AUDIT COMPLETE ===================="
log "Output directory : ${OUT_DIR}"
log "Text report      : ${REPORT}"
log "JSON findings    : ${FINDINGS_JSON}"
log "Evidence manifest: ${MANIFEST}"
log "Evidence archive : ${ARCHIVE}"
if [[ -f "${ARCHIVE_SHA}" ]]; then
  log "Archive SHA-256  : $(awk '{print $1}' "${ARCHIVE_SHA}")"
fi
log "Critical/High    : ${ALERT_COUNT}"
log "Medium/Low       : ${WARN_COUNT}"
log "Info             : ${INFO_COUNT}"
log "========================================================="
exit 0
