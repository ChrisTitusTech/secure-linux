# secure-linux

[![CI](https://github.com/ChrisTitusTech/secure-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/ChrisTitusTech/secure-linux/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A cross-distribution Linux baseline hardening script that configures a host firewall, applies kernel & network `sysctl` hardening, sets up Fail2ban for SSH brute-force protection, and audits listening network ports.

## Supported Distributions

`secure.sh` automatically detects your distribution, package manager, init system, and native firewall:

| Distribution Family | Package Manager | Default Firewall | Init System |
| --- | --- | --- | --- |
| Debian, Ubuntu, Mint, Pop!_OS | `apt` | `ufw` | `systemd` / `sysvinit` |
| Fedora, RHEL, Rocky, Alma, CentOS | `dnf` / `yum` | `firewalld` | `systemd` |
| Arch Linux, Manjaro, EndeavourOS | `pacman` | `ufw` | `systemd` |
| openSUSE, SLES | `zypper` | `firewalld` | `systemd` |
| Alpine Linux | `apk` | `ufw` | `openrc` |

## What It Does

1. **Package Management** — Installs the selected firewall (`ufw` or `firewalld`) and `fail2ban` if missing (including EPEL lookup on RHEL-family systems).
2. **Firewall Hardening** — Automatically detects active/configured SSH ports via `ssh.socket`/`sshd.socket` (when active, socket ports take precedence over service/config detection; pass repeated `--ssh-port` flags for every required SSH port if you run additional listeners, since explicit `--ssh-port` flags replace auto-detection), running `ssh.service`/`sshd.service` listeners and arguments, or `sshd -T` (falling back to `sshd_config`/`sshd_config.d`), adds SSH rules (connection rate-limited on UFW; allowed on the default-route interface's zone — or the default zone if unbound/offline — with Fail2ban brute-force protection on firewalld), checks `/etc/default/ufw` for `IPV6=no` on IPv6 hosts, sets UFW default-deny incoming, and optionally opens HTTP/HTTPS or custom ports. Existing firewall allow rules are preserved (additive); on multi-zone firewalld hosts, configure any additional zones manually.
3. **Kernel & Network Hardening (`/etc/sysctl.d/99-secure-linux.conf`)** — Applies safe, persistent drop-in hardening parameters:
   - Reverse path filtering (`rp_filter = 1`) for IP spoofing protection
   - SYN flood (`tcp_syncookies = 1`) and TIME-WAIT assassination (`tcp_rfc1337 = 1`) protection
   - Disables ICMP redirects and source routing (IPv4 and IPv6 when enabled)
   - Ignores broadcast pings and logs martian packets
   - Restricts kernel pointers (`kptr_restrict = 2`), `dmesg` (`dmesg_restrict = 1`), `ptrace` (`yama.ptrace_scope = 1`), enables full ASLR (`randomize_va_space = 2`), and protects hardlinks/symlinks/SUID core dumps
4. **Fail2ban (`/etc/fail2ban/jail.d/99-secure-linux.local`)** — Configures an SSH jail drop-in matching your active firewall backend and log backend (`auto` or `systemd` on journald-only systems) without overwriting an existing `jail.local`. A standalone reference [`jail.local`](jail.local) is also included in this repository.
5. **Listening Ports Audit** — Lists active listening sockets using `ss -tulnp` (with `netstat` fallback).

## Usage

> **Note:** Always preview changes with `--dry-run` first, especially on remote servers over SSH.

```bash
git clone https://github.com/ChrisTitusTech/secure-linux.git
cd secure-linux
chmod +x secure.sh

# Preview what the script will do without making changes
sudo ./secure.sh --dry-run

# Run baseline hardening (SSH only by default)
sudo ./secure.sh

# Run baseline hardening and allow HTTP/HTTPS (80/tcp, 443/tcp)
sudo ./secure.sh --allow-http

# Specify a custom SSH port and additional ports
sudo ./secure.sh --ssh-port 2222 --allow-port 443/tcp --allow-port 51820/udp
```

### Options

| Flag | Description |
| --- | --- |
| `-n`, `--dry-run` | Show all actions without modifying the system |
| `--ssh-port PORT` | SSH port to allow (rate-limited on UFW); repeatable (default: auto-detected, fallback `22`) |
| `--allow-http` | Allow inbound HTTP (`80/tcp`) and HTTPS (`443/tcp`) |
| `--allow-port PORT[/PROTO]` | Allow an extra port (e.g., `8080/tcp`, `51820/udp`; bare port defaults to `tcp`); repeatable |
| `--firewall BACKEND` | Force firewall backend: `auto`, `ufw`, or `firewalld` (default: `auto`) |
| `--rp-filter MODE` | Reverse-path filtering mode: `1` (strict, default) or `2` (loose, for asymmetric/policy routing). Sets `all` and `default`; Linux uses `max(all, interface)`, so check per-interface settings if strict mode is required on an interface already set to `2`. |
| `--skip-packages` | Skip installing missing packages |
| `--skip-firewall` | Skip firewall configuration |
| `--skip-sysctl` | Skip kernel `sysctl` hardening |
| `--skip-fail2ban` | Skip Fail2ban configuration |
| `--skip-audit` | Skip the listening ports audit |
| `-h`, `--help` | Show help message and exit |

## Backups & Reverting

Before modifying `/etc/sysctl.d/99-secure-linux.conf` or `/etc/fail2ban/jail.d/99-secure-linux.local`, `secure.sh` creates a timestamped backup (`*.bak.<timestamp>`) if the file already exists.

To revert:
- **Fail2ban**: Restore the previous backup (`mv /etc/fail2ban/jail.d/99-secure-linux.local.bak.<timestamp> /etc/fail2ban/jail.d/99-secure-linux.local`) or remove `/etc/fail2ban/jail.d/99-secure-linux.local` if none existed, then restart `fail2ban`.
- **Sysctl**: Restore the previous backup or remove `/etc/sysctl.d/99-secure-linux.conf`. Note that `sysctl --system` only reapplies keys defined in remaining files; reboot the host (or reset individual keys with `sysctl -w`) to restore default live kernel values.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## Security

To report a security vulnerability, please follow the instructions in [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE).
