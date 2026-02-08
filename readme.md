# audit

Security audit checklist for Ubuntu systems (incident response)

## Download and verify

```bash
curl -fsSL -o security.sh https://raw.githubusercontent.com/ilyar/audit/main/security.sh
```

### Verify

Every push generates a cryptographic [artifact attestation](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) via Sigstore, verify with [gh cli](https://cli.github.com) **v2.49.0+**:

```bash
gh attestation verify security.sh -R ilyar/audit
```

## Usage

```bash
# Read-only checks (no system modifications)
sudo bash security.sh

# Install missing tools before running checks
sudo bash security.sh --install-tools

# Remove audit tools installed by this script
sudo bash security.sh --remove-tools
```

## What it checks

1. Suspicious processes (node/npm, tmp execution)
2. Network listeners and established connections
3. Persistence: cron, at, anacron, systemd (system + user), autostart, shell hooks
4. System-wide shell init files (`/etc/profile.d/`, `/etc/bash.bashrc`, `/etc/environment`)
5. Recent suspicious files in /tmp, ~/.cache
6. `LD_PRELOAD` / linker hijacking (`/etc/ld.so.preload`, `ld.so.conf`, process env)
7. SSH keys (`authorized_keys` for all users), `sshd_config`, user SSH config
8. Sudoers audit (`NOPASSWD`, `env_keep LD_PRELOAD`)
9. User/account integrity (`/etc/passwd`, `/etc/shadow` — UID 0, empty passwords, mtime)
10. Login history (`last`, `lastb`, SSH journal)
11. Firewall rules (nftables, iptables, ufw), routing, DNS (`/etc/hosts`, `resolv.conf`)
12. Kernel modules (`lsmod`, `/etc/modules`, `modprobe.d`)
13. SUID/SGID binaries and file capabilities
14. Docker/Podman containers
15. Package integrity (debsums) and rootkit checks (rkhunter, chkrootkit)
16. ClamAV malware scan (home + tmp)
17. Node/npm global packages and logs
18. Lynis audit

## Output

- `PASS` / `WARN` / `FAIL` lines to console during checks
- Structured final report with:
  - **VERDICT**: `CLEAN` / `INVESTIGATE` / `COMPROMISED`
  - **CRITICAL**: items requiring immediate action
  - **INVESTIGATE**: items needing manual review
  - **INFORMATIONAL**: notes about expected findings
  - **RECOMMENDED NEXT STEPS**: actionable commands
- Full log: `/var/log/security_check/security_check_<timestamp>.log`
- User-readable copy: `~/security_check/security_check_<timestamp>.log`
