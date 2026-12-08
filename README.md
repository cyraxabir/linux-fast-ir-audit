# linux-fast-ir-audit

![Platform](https://img.shields.io/badge/Platform-Linux-blue)
![Shell](https://img.shields.io/badge/Shell-Bash-4EAA25)
![Mode](https://img.shields.io/badge/Mode-Read--Only-success)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

A lightweight, **strictly read-only** Linux Incident Response (IR) and security triage script designed for rapid checks on production servers. Within ~10–15 seconds, it audits common persistence and intrusion vectors, highlights `[ALERT]` and `[WARN]` findings, and bundles volatile and configuration evidence into a SHA-256 verified `.tar.gz` archive.

---

## What It Checks

| # | Audit Module | Indicators & Artifacts Checked | Saved Evidence |
| :--- | :--- | :--- | :--- |
| **1** | **Tailscale & Tunnels** | `tailscale`, `tailscaled`, `zerotier-one`, `wg`, `cloudflared`, `ngrok`, `frpc`, `chisel`, `rathole`, `bore` binaries, active processes, `tailscale status`, and `tailscale`/`wg`/`zt`/`tun`/`tap` interfaces | `tunnel_procs.txt`, `tailscale_status.txt`, `tailscale_ip.txt`, `tunnel_ifaces.txt` |
| **2** | **SSH Keys & Config** | All `/root/.ssh/authorized_keys*` and `/home/*/.ssh/authorized_keys*` files, modification timestamps (<7 days), and effective non-comment `sshd_config` directives | `ssh_authorized_keys.txt`, `sshd_effective_config.txt` |
| **3** | **Users & Privileges** | Non-root `UID 0` accounts, empty password hashes in `/etc/shadow` (checked in-memory only), interactive login shells, `sudo`/`wheel`/`admin`/`docker` group members, `NOPASSWD` sudo rules, recent auth file changes, and login history (`w`, `last`, `lastb`) | `passwd`, `group`, `sudoers`, `sudoers.d/`, `login_users.txt`, `privileged_groups.txt`, `nopasswd_sudoers.txt`, `active_sessions.txt`, `last_logins.txt`, `failed_logins.txt` |
| **4** | **Services & Persistence** | Running/enabled systemd services, custom unit files created/modified in the last 14 days, suspicious `ExecStart` patterns (`/tmp`, `/dev/shm`, `curl`, `wget`, `base64`, reverse shells), and `/etc/ld.so.preload` hijacking | `running_services.txt`, `enabled_services.txt`, `suspicious_services.txt`, `ld.so.preload` |
| **5** | **Cron & Timers** | `/etc/crontab`, `/etc/cron.d/*`, per-user crontabs, `/etc/cron.hourly/*`, `/etc/cron.daily/*`, and `systemd` timers for obfuscated or remote-fetch one-liners | `all_crontabs.txt`, `systemd_timers.txt` |
| **6** | **Processes & Network** | Full process tree (`ps auxwwf`), listening & established sockets (`ss`), processes executing from `(deleted)` binaries, known cryptominer/shell patterns, and scripts/executables in `/tmp`, `/var/tmp`, and `/dev/shm` | `ps_auxwwf.txt`, `ss_listening.txt`, `ss_established.txt`, `deleted_bin_procs.txt`, `suspicious_procs.txt`, `tmp_scripts.txt` |

---

## Quick Start

> **Incident Response Note:** If you suspect an active compromise, **do not reboot** the server or kill suspicious processes before running this script—doing so destroys volatile memory and socket evidence.

1. **Run the audit script as `root`:**
   ```bash
   chmod +x fast_ir_audit.sh
   sudo ./fast_ir_audit.sh
   ```

2. **Filter critical `[ALERT]` and `[WARN]` lines immediately:**
   ```bash
   sudo grep -A 5 -E "^\[(ALERT|WARN)\]" /tmp/ir_audit_*/SUMMARY_REPORT.txt
   ```

3. **Pull the evidence archive and verify its SHA-256 hash from your workstation/SOC host:**
   ```bash
   scp user@server-ip:/tmp/ir_evidence_*.tar.gz* ./
   sha256sum -c ir_evidence_*.tar.gz.sha256
   ```

4. **Clean up temporary files on the server after transfer:**
   ```bash
   sudo rm -rf /tmp/ir_audit_* /tmp/ir_evidence_*
   ```

---

## Production Safety Guarantees

- **Zero System State Changes:** Does not restart daemons, kill processes, flush firewall rules, or modify any system files.
- **No `/etc/shadow` Disk Copy:** Inspects `/etc/shadow` in-memory via `awk` to detect empty password hashes without copying password hashes into the archive.
- **Bounded Filesystem Traversal:** All `find` checks are capped at `-maxdepth 2` or `-maxdepth 3` to avoid I/O spikes on large storage volumes.
- **Minimal Footprint:** Output is written strictly to `/tmp/ir_audit_<host>_<timestamp>/` (`chmod 700`) and `/tmp/ir_evidence_<host>_<timestamp>.tar.gz` (`chmod 600`), typically under 5 MB.
- **Optional Low-Priority Execution:** On heavily loaded production nodes, run with:
  ```bash
  sudo nice -n 19 ionice -c3 ./fast_ir_audit.sh
  ```

---

## Interpreting Common Findings

- **Processes running from `(deleted)` binaries:** Standard system binaries (such as `/usr/lib/systemd/systemd`, `/usr/bin/sudo`, or `/usr/bin/python3.*`) often appear as `(deleted)` after routine `apt`/`dnf` package upgrades on long-running servers that have not rebooted or restarted old `tmux`/`screen` sessions. Verify with `ps -ef -q <PID>` and package upgrade logs (`/var/log/dpkg.log*`) before treating it as fileless malware.
- **Authorized SSH keys warning:** The script always emits a `[WARN]` listing every `authorized_keys` file discovered so an analyst manually audits every public key fingerprint and comment.

---

## Repository Structure

```text
linux-fast-ir-audit/
├── fast_ir_audit.sh                  # Main read-only IR audit & evidence collection script
├── README.md                         # Usage, safety guarantees, and triage guide
├── LICENSE                           # MIT License
└── examples/
    └── SAMPLE_SUMMARY_REPORT.txt     # Example output from a triage run
```

---

## License

Released under the [MIT License](LICENSE).
