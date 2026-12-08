#!/usr/bin/env bash
# ==============================================================================
# linux-fast-ir-audit (fast_ir_audit.sh)
# Fast Read-Only Linux Incident Response & Triage Audit Script
#
# Checks:
#   1. Unauthorized Tailscale & Covert Tunnels
#   2. SSH Authorized Keys & Effective SSHD Configuration
#   3. User Accounts, Non-Root UID 0, Empty Passwords & Sudoers
#   4. Suspicious Systemd Services & LD_PRELOAD Persistence
#   5. Cron Jobs & Systemd Timers
#   6. Malicious Scripts, Deleted-Binary Processes & Network Sockets
#   7. Forensic Evidence Packaging & SHA-256 Integrity Hashing
#
# Safety:
#   Strictly read-only against system state (no service restarts, no kills,
#   no config edits, never copies /etc/shadow). Writes only to /tmp/ir_audit_*
#   and /tmp/ir_evidence_*.tar.gz(.sha256).
# ==============================================================================

set -uo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[!] Root privileges are required for a complete audit. Run: sudo bash $0"
  exit 1
fi

HOST="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="/tmp/ir_audit_${HOST}_${TS}"
EV_DIR="${OUT_DIR}/evidence"
REPORT="${OUT_DIR}/SUMMARY_REPORT.txt"
ARCHIVE="/tmp/ir_evidence_${HOST}_${TS}.tar.gz"
ALERT_COUNT=0

mkdir -p "${EV_DIR}"
chmod 700 "${OUT_DIR}"

log()   { echo -e "$1" | tee -a "${REPORT}"; }
alert() { ALERT_COUNT=$((ALERT_COUNT + 1)); echo -e "[ALERT] $1" | tee -a "${REPORT}"; }
warn()  { echo -e "[WARN]  $1" | tee -a "${REPORT}"; }
ok()    { echo -e "[OK]    $1" | tee -a "${REPORT}"; }
sec()   { echo -e "\n==================== $1 ====================" | tee -a "${REPORT}"; }

log "FAST READ-ONLY INCIDENT RESPONSE AUDIT"
log "Host: ${HOST} | UTC Time: ${TS} | Kernel: $(uname -a)"
log "Output Directory: ${OUT_DIR}"

# ------------------------------------------------------------------------------
# 1. UNAUTHORIZED TAILSCALE & COVERT TUNNELS
# ------------------------------------------------------------------------------
sec "1. TAILSCALE & TUNNELING CHECK"

TUNNEL_BINS=(tailscale tailscaled zerotier-one wg cloudflared ngrok frpc chisel rathole bore)
FOUND_TUNNEL=0

for bin in "${TUNNEL_BINS[@]}"; do
  BIN_PATH="$(command -v "${bin}" 2>/dev/null || true)"
  if [[ -n "${BIN_PATH}" ]]; then
    alert "Tunnel/VPN binary found: ${bin} (${BIN_PATH})"
    FOUND_TUNNEL=1
  fi
done

if pgrep -af "tailscale|zerotier|cloudflared|ngrok|frpc|chisel|bore|rathole" > "${EV_DIR}/tunnel_procs.txt" 2>/dev/null; then
  alert "Active tunnel/VPN process detected! See evidence/tunnel_procs.txt"
  cat "${EV_DIR}/tunnel_procs.txt" | tee -a "${REPORT}"
  FOUND_TUNNEL=1
else
  rm -f "${EV_DIR}/tunnel_procs.txt"
fi

if command -v tailscale >/dev/null 2>&1; then
  tailscale status > "${EV_DIR}/tailscale_status.txt" 2>&1 || true
  tailscale ip > "${EV_DIR}/tailscale_ip.txt" 2>&1 || true
  alert "Tailscale installed — status saved to evidence/tailscale_status.txt"
fi

if ip -brief link 2>/dev/null | grep -E "tailscale|wg|zt|tun|tap" > "${EV_DIR}/tunnel_ifaces.txt"; then
  alert "VPN/Tunnel network interface detected:"
  cat "${EV_DIR}/tunnel_ifaces.txt" | tee -a "${REPORT}"
  FOUND_TUNNEL=1
else
  rm -f "${EV_DIR}/tunnel_ifaces.txt"
fi

[[ ${FOUND_TUNNEL} -eq 0 ]] && ok "No Tailscale or common covert tunnel binaries/interfaces found."

# ------------------------------------------------------------------------------
# 2. SSH KEYS & SSHD CONFIGURATION
# ------------------------------------------------------------------------------
sec "2. SSH AUTHORIZED KEYS & CONFIG"

grep -Ev '^\s*#|^\s*$' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null > "${EV_DIR}/sshd_effective_config.txt" || true

{
  for keyfile in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
    [[ -f "${keyfile}" ]] || continue
    MTIME="$(stat -c '%y' "${keyfile}" 2>/dev/null)"
    COUNT="$(grep -Evc '^\s*#|^\s*$' "${keyfile}" 2>/dev/null || echo 0)"
    echo ">>> FILE: ${keyfile} | Keys: ${COUNT} | Modified: ${MTIME}"
    grep -Ev '^\s*#|^\s*$' "${keyfile}" || true
    echo ""
  done
} > "${EV_DIR}/ssh_authorized_keys.txt"

if [[ -s "${EV_DIR}/ssh_authorized_keys.txt" ]]; then
  warn "Authorized SSH keys dumped to evidence/ssh_authorized_keys.txt (verify every key manually):"
  grep -E "^>>> FILE:" "${EV_DIR}/ssh_authorized_keys.txt" | tee -a "${REPORT}"
fi

RECENT_KEYS="$(find /root /home -maxdepth 3 -name 'authorized_keys*' -mtime -7 2>/dev/null || true)"
if [[ -n "${RECENT_KEYS}" ]]; then
  alert "SSH authorized_keys modified within last 7 days:"
  echo "${RECENT_KEYS}" | tee -a "${REPORT}"
else
  ok "No authorized_keys files modified in the last 7 days."
fi

# ------------------------------------------------------------------------------
# 3. USER ACCOUNTS, UID 0, SUDOERS & LOGINS
# ------------------------------------------------------------------------------
sec "3. USER ACCOUNTS & PRIVILEGE CHECK"

cp -p /etc/passwd "${EV_DIR}/passwd" 2>/dev/null || true
cp -p /etc/group "${EV_DIR}/group" 2>/dev/null || true
cp -rp /etc/sudoers /etc/sudoers.d "${EV_DIR}/" 2>/dev/null || true

# UID 0 check
UID0_USERS="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)"
if [[ -n "${UID0_USERS}" ]]; then
  alert "Non-root UID 0 account(s) detected: ${UID0_USERS}"
else
  ok "No non-root UID 0 accounts."
fi

# Empty password check (inspected in-memory; /etc/shadow is never copied)
EMPTY_PW="$(awk -F: '($2 == "" || $2 == "::") {print $1}' /etc/shadow 2>/dev/null || true)"
if [[ -n "${EMPTY_PW}" ]]; then
  alert "Account(s) with EMPTY password in /etc/shadow: ${EMPTY_PW}"
else
  ok "No empty password hashes in /etc/shadow."
fi

# Interactive login shells
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1 " (UID:" $3 ", Shell:" $7 ")"}' /etc/passwd > "${EV_DIR}/login_users.txt"
log "Users with interactive login shells:"
cat "${EV_DIR}/login_users.txt" | tee -a "${REPORT}"

# Sudo/Wheel/Docker group members
grep -E '^(sudo|wheel|admin|docker):' /etc/group > "${EV_DIR}/privileged_groups.txt" 2>/dev/null || true
log "Privileged groups (sudo/wheel/admin/docker):"
cat "${EV_DIR}/privileged_groups.txt" | tee -a "${REPORT}"

# NOPASSWD sudoers check
if grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -Ev '^\s*#' > "${EV_DIR}/nopasswd_sudoers.txt"; then
  warn "NOPASSWD sudo rules found (see evidence/nopasswd_sudoers.txt)."
else
  rm -f "${EV_DIR}/nopasswd_sudoers.txt"
fi

# Recently modified auth files
RECENT_AUTH="$(find /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d -mtime -7 2>/dev/null || true)"
if [[ -n "${RECENT_AUTH}" ]]; then
  alert "Account/sudo file(s) modified within last 7 days:"
  echo "${RECENT_AUTH}" | tee -a "${REPORT}"
fi

# Login evidence
w > "${EV_DIR}/active_sessions.txt" 2>&1 || true
last -n 30 -a > "${EV_DIR}/last_logins.txt" 2>&1 || true
lastb -n 30 -a > "${EV_DIR}/failed_logins.txt" 2>&1 || true

# ------------------------------------------------------------------------------
# 4. SUSPICIOUS SERVICES & SYSTEMD PERSISTENCE
# ------------------------------------------------------------------------------
sec "4. SERVICES & PERSISTENCE"

systemctl list-units --type=service --state=running --no-pager > "${EV_DIR}/running_services.txt" 2>&1 || true
systemctl list-unit-files --type=service --state=enabled --no-pager > "${EV_DIR}/enabled_services.txt" 2>&1 || true

RECENT_UNITS="$(find /etc/systemd/system /usr/local/lib/systemd/system /etc/init.d -maxdepth 2 -type f -mtime -14 2>/dev/null || true)"
if [[ -n "${RECENT_UNITS}" ]]; then
  alert "Service unit files created/modified in last 14 days:"
  echo "${RECENT_UNITS}" | tee -a "${REPORT}"
else
  ok "No custom systemd/init.d service files modified in last 14 days."
fi

# Suspicious ExecStart in custom systemd units
if grep -rnE "ExecStart=.*(/tmp/|/dev/shm/|/var/tmp/|curl|wget|base64|bash -c|sh -c|python|nc |ncat)" /etc/systemd/system/ 2>/dev/null > "${EV_DIR}/suspicious_services.txt"; then
  alert "Suspicious ExecStart found in /etc/systemd/system/:"
  cat "${EV_DIR}/suspicious_services.txt" | tee -a "${REPORT}"
else
  rm -f "${EV_DIR}/suspicious_services.txt"
  ok "No obvious malicious ExecStart patterns in /etc/systemd/system/."
fi

# LD_PRELOAD hijacking check
if [[ -s /etc/ld.so.preload ]]; then
  alert "/etc/ld.so.preload is NON-EMPTY (rootkit/hijack indicator)!"
  cp -p /etc/ld.so.preload "${EV_DIR}/ld.so.preload"
else
  ok "/etc/ld.so.preload is clean/absent."
fi

# ------------------------------------------------------------------------------
# 5. CRON JOBS & SYSTEMD TIMERS
# ------------------------------------------------------------------------------
sec "5. CRON JOBS & TIMERS"

{
  echo "--- /etc/crontab ---"
  cat /etc/crontab 2>/dev/null || true
  echo "--- /etc/cron.d/* ---"
  head -n 100 /etc/cron.d/* 2>/dev/null || true
  echo "--- User Crontabs ---"
  for u in $(cut -f1 -d: /etc/passwd); do
    CT="$(crontab -u "${u}" -l 2>/dev/null | grep -Ev '^\s*#|^\s*$' || true)"
    if [[ -n "${CT}" ]]; then
      echo ">>> User: ${u}"
      echo "${CT}"
    fi
  done
} > "${EV_DIR}/all_crontabs.txt"

systemctl list-timers --all --no-pager > "${EV_DIR}/systemd_timers.txt" 2>&1 || true

SUSP_CRON="$(grep -En "(curl|wget|base64|bash -i|/dev/tcp|/tmp/|/dev/shm/|nc |ncat|python.*-c|perl.*-e|xmrig)" "${EV_DIR}/all_crontabs.txt" /etc/cron.hourly/* /etc/cron.daily/* 2>/dev/null || true)"
if [[ -n "${SUSP_CRON}" ]]; then
  alert "Suspicious command pattern found in Cron Jobs:"
  echo "${SUSP_CRON}" | tee -a "${REPORT}"
else
  ok "No obvious malicious one-liners detected in crontabs (full dump in evidence/all_crontabs.txt)."
fi

# ------------------------------------------------------------------------------
# 6. MALICIOUS SCRIPTS, DELETED BINARIES & NETWORK IOCs
# ------------------------------------------------------------------------------
sec "6. MALICIOUS SCRIPTS, PROCESSES & NETWORK"

# Full volatile snapshots
ps auxwwf > "${EV_DIR}/ps_auxwwf.txt" 2>&1 || true
ss -tulnp > "${EV_DIR}/ss_listening.txt" 2>&1 || true
ss -tupn  > "${EV_DIR}/ss_established.txt" 2>&1 || true

# Running processes from deleted binaries
DELETED_PROCS="$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep '(deleted)' || true)"
if [[ -n "${DELETED_PROCS}" ]]; then
  alert "Process(es) running from DELETED binaries (fileless/malware indicator):"
  echo "${DELETED_PROCS}" | tee -a "${EV_DIR}/deleted_bin_procs.txt" | tee -a "${REPORT}"
else
  ok "No processes running from deleted binaries."
fi

# Suspicious running process patterns
SUSP_PROCS="$(ps auxww | grep -iE "(xmrig|minerd|kinsing|kdevtmpfsi|/dev/tcp/|nc -e|ncat -e|base64 -d|curl .*\|.*sh|wget .*\|.*sh)" | grep -v grep || true)"
if [[ -n "${SUSP_PROCS}" ]]; then
  alert "Suspicious active process detected:"
  echo "${SUSP_PROCS}" | tee -a "${EV_DIR}/suspicious_procs.txt" | tee -a "${REPORT}"
else
  ok "No known miner/reverse-shell process patterns matched."
fi

# Executables or scripts in /tmp, /var/tmp, /dev/shm
TMP_SUSP="$(find /tmp /var/tmp /dev/shm -maxdepth 3 -type f \( -executable -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.elf' \) ! -path "${OUT_DIR}/*" 2>/dev/null || true)"
if [[ -n "${TMP_SUSP}" ]]; then
  warn "Executable or script files found in /tmp, /var/tmp, or /dev/shm:"
  echo "${TMP_SUSP}" | tee -a "${EV_DIR}/tmp_scripts.txt" | tee -a "${REPORT}"
else
  ok "No suspicious scripts/executables in /tmp, /var/tmp, or /dev/shm."
fi

# ------------------------------------------------------------------------------
# 7. EVIDENCE PACKAGING & INTEGRITY HASH
# ------------------------------------------------------------------------------
sec "AUDIT COMPLETE"
log "Total [ALERT] Findings: ${ALERT_COUNT}"

tar -czf "${ARCHIVE}" -C "/tmp" "$(basename "${OUT_DIR}")"
sha256sum "${ARCHIVE}" > "${ARCHIVE}.sha256"
chmod 600 "${ARCHIVE}" "${ARCHIVE}.sha256"

log "Evidence Archive : ${ARCHIVE}"
log "SHA-256 Checksum : $(cat "${ARCHIVE}.sha256")"
log "Cleanup (after copying archive off host): rm -rf ${OUT_DIR} ${ARCHIVE} ${ARCHIVE}.sha256"
