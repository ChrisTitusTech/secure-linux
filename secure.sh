#!/usr/bin/env bash
# secure.sh - Cross-distribution Linux baseline hardening script
# Supports Debian/Ubuntu, RHEL/Fedora/Rocky/Alma/CentOS, Arch, openSUSE, and Alpine.

set -euo pipefail
IFS=$'\n\t'
umask 022

SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME
readonly SYSCTL_CONF="/etc/sysctl.d/99-secure-linux.conf"
readonly FAIL2BAN_DROPIN="/etc/fail2ban/jail.d/99-secure-linux.local"
TIMESTAMP="$(date +%Y%m%d%H%M%S)"
readonly TIMESTAMP

# --- Default configuration ---
DRY_RUN=false
SSH_PORTS=()
ALLOW_HTTP=false
EXTRA_PORTS=()
FIREWALL_PREF="auto"
RP_FILTER_MODE="1"
SKIP_PACKAGES=false
SKIP_FIREWALL=false
SKIP_SYSCTL=false
SKIP_FAIL2BAN=false
SKIP_AUDIT=false

# --- Detected runtime state ---
DISTRO_ID="unknown"
DISTRO_ID_LIKE=""
DISTRO_NAME="Linux"
PKG_MANAGER="unknown"
INIT_SYSTEM="unknown"
FIREWALL_BACKEND="unknown"
FIREWALLD_TARGET_ZONE=""

# --- Color / logging helpers ---
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    readonly C_BLUE='\033[0;34m'
    readonly C_GREEN='\033[0;32m'
    readonly C_YELLOW='\033[1;33m'
    readonly C_RED='\033[0;31m'
    readonly C_RESET='\033[0m'
else
    readonly C_BLUE=''
    readonly C_GREEN=''
    readonly C_YELLOW=''
    readonly C_RED=''
    readonly C_RESET=''
fi

log_info()  { printf '%b[INFO]%b  %s\n' "$C_BLUE"   "$C_RESET" "$*"; }
log_ok()    { printf '%b[OK]%b    %s\n' "$C_GREEN"  "$C_RESET" "$*"; }
log_warn()  { printf '%b[WARN]%b  %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
log_error() { printf '%b[ERROR]%b %s\n' "$C_RED"    "$C_RESET" "$*" >&2; }

usage() {
    cat <<EOF
Usage: sudo ${SCRIPT_NAME} [OPTIONS]

Cross-distribution Linux baseline security hardening script.

Options:
  -n, --dry-run               Show actions that would be taken without making changes
      --ssh-port PORT         SSH port to allow (rate-limited on UFW); repeatable (default: auto-detect, fallback 22)
      --allow-http            Allow inbound HTTP (80/tcp) and HTTPS (443/tcp)
      --allow-port PORT[/PRO] Allow an additional port (e.g., 8080/tcp or 51820/udp; bare port defaults to tcp); repeatable
      --firewall BACKEND      Firewall backend: auto, ufw, or firewalld (default: auto)
      --rp-filter MODE        Reverse-path filtering mode: 1 (strict, default) or 2 (loose, for asymmetric routing)
      --skip-packages         Skip installing missing packages
      --skip-firewall         Skip firewall configuration
      --skip-sysctl           Skip kernel sysctl hardening
      --skip-fail2ban         Skip Fail2ban configuration
      --skip-audit            Skip listening ports audit at the end
  -h, --help                  Show this help message and exit

Examples:
  sudo ./${SCRIPT_NAME} --dry-run
  sudo ./${SCRIPT_NAME} --allow-http
  sudo ./${SCRIPT_NAME} --ssh-port 2222 --allow-port 443/tcp --allow-port 51820/udp
EOF
}

join_space() {
    local IFS=' '
    printf '%s' "$*"
}

run_cmd() {
    if [[ "$DRY_RUN" == true ]]; then
        printf '[DRY-RUN] %s\n' "$(join_space "$@")"
        return 0
    fi
    "$@"
}

backup_file() {
    local target="$1"
    if [[ -f "$target" || -L "$target" ]]; then
        local backup="${target}.bak.${TIMESTAMP}"
        log_info "Backing up ${target} -> ${backup}"
        run_cmd cp -a "$target" "$backup"
    fi
}

validate_port_number() {
    local port="$1"
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

validate_port_spec() {
    local spec="$1"
    if [[ "$spec" =~ ^([0-9]+)(/(tcp|udp))?$ ]]; then
        validate_port_number "${BASH_REMATCH[1]}"
        return $?
    fi
    return 1
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -n|--dry-run)
                DRY_RUN=true
                shift
                ;;
            --ssh-port)
                if [[ $# -lt 2 ]] || ! validate_port_number "$2"; then
                    log_error "Invalid --ssh-port value: '${2:-}'"
                    exit 1
                fi
                SSH_PORTS+=("$2")
                shift 2
                ;;
            --allow-http)
                ALLOW_HTTP=true
                shift
                ;;
            --allow-port)
                if [[ $# -lt 2 ]] || ! validate_port_spec "$2"; then
                    log_error "Invalid --allow-port value: '${2:-}' (expected PORT or PORT/tcp|udp)"
                    exit 1
                fi
                EXTRA_PORTS+=("$2")
                shift 2
                ;;
            --firewall)
                if [[ $# -lt 2 ]]; then
                    log_error "Missing value for --firewall"
                    exit 1
                fi
                case "$2" in
                    auto|ufw|firewalld) FIREWALL_PREF="$2" ;;
                    *)
                        log_error "Unsupported --firewall backend: '$2' (expected: auto, ufw, firewalld)"
                        exit 1
                        ;;
                esac
                shift 2
                ;;
            --rp-filter)
                if [[ $# -lt 2 ]]; then
                    log_error "Missing value for --rp-filter"
                    exit 1
                fi
                case "$2" in
                    1|2) RP_FILTER_MODE="$2" ;;
                    *)
                        log_error "Invalid --rp-filter mode: '$2' (expected: 1 or 2)"
                        exit 1
                        ;;
                esac
                shift 2
                ;;
            --skip-packages) SKIP_PACKAGES=true; shift ;;
            --skip-firewall) SKIP_FIREWALL=true; shift ;;
            --skip-sysctl)   SKIP_SYSCTL=true;   shift ;;
            --skip-fail2ban) SKIP_FAIL2BAN=true; shift ;;
            --skip-audit)    SKIP_AUDIT=true;    shift ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                usage >&2
                exit 1
                ;;
        esac
    done
}

check_privileges() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        log_error "This script is intended for Linux systems only (detected: $(uname -s))."
        exit 1
    fi

    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        if [[ "$DRY_RUN" == true ]]; then
            log_warn "Running in --dry-run mode without root privileges; some detection checks may be limited."
        else
            log_error "This script must be run as root (e.g., sudo ./${SCRIPT_NAME})."
            exit 1
        fi
    fi
}

detect_system() {
    if [[ -r /etc/os-release ]]; then
        DISTRO_ID="$(awk -F= '$1=="ID" {gsub(/"/, "", $2); print tolower($2); exit}' /etc/os-release)"
        DISTRO_ID_LIKE="$(awk -F= '$1=="ID_LIKE" {gsub(/"/, "", $2); print tolower($2); exit}' /etc/os-release)"
        DISTRO_NAME="$(awk -F= '$1=="PRETTY_NAME" {gsub(/"/, "", $2); print $2; exit}' /etc/os-release)"
    fi
    DISTRO_ID="${DISTRO_ID:-unknown}"
    DISTRO_NAME="${DISTRO_NAME:-Linux}"

    if command -v apt-get >/dev/null 2>&1; then
        PKG_MANAGER="apt"
    elif command -v dnf >/dev/null 2>&1; then
        PKG_MANAGER="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG_MANAGER="yum"
    elif command -v pacman >/dev/null 2>&1; then
        PKG_MANAGER="pacman"
    elif command -v zypper >/dev/null 2>&1; then
        PKG_MANAGER="zypper"
    elif command -v apk >/dev/null 2>&1; then
        PKG_MANAGER="apk"
    fi

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        INIT_SYSTEM="systemd"
    elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
        INIT_SYSTEM="openrc"
    elif command -v service >/dev/null 2>&1; then
        INIT_SYSTEM="sysvinit"
    fi

    log_info "Detected OS: ${DISTRO_NAME} (id=${DISTRO_ID}, pkg=${PKG_MANAGER}, init=${INIT_SYSTEM})"
}

is_rhel_or_suse_family() {
    case "$DISTRO_ID" in
        rhel|centos|fedora|rocky|almalinux|ol|opensuse*|sles) return 0 ;;
    esac
    case " ${DISTRO_ID_LIKE} " in
        *" rhel "*|*" fedora "*|*" centos "*|*" suse "*|*" opensuse "*) return 0 ;;
    esac
    return 1
}

add_unique_ssh_port() {
    local candidate="$1"
    validate_port_number "$candidate" || return 0
    local existing
    if [[ ${#SSH_PORTS[@]} -gt 0 ]]; then
        for existing in "${SSH_PORTS[@]}"; do
            [[ "$existing" == "$candidate" ]] && return 0
        done
    fi
    SSH_PORTS+=("$candidate")
}

extract_ssh_ports_from_config() {
    awk '
        BEGIN {
            FS = "[ \t=]+"
        }
        {
            sub(/\r$/, "")
            sub(/^[ \t]+/, "")
            if ($0 == "" || $0 ~ /^#/) next
            key = tolower($1)
            val = $2
            gsub(/^"|"$/, "", val)
            if (key == "port" && val ~ /^[0-9]+$/) {
                ports[++n_ports] = val
            } else if (key == "listenaddress" && val != "") {
                has_la = 1
                if (val ~ /^\[[^]]+\]:[0-9]+$/ || val ~ /^[^:]+:[0-9]+$/) {
                    sub(/^.*:/, "", val)
                    la_ports[++n_la_ports] = val
                } else {
                    has_implicit_la = 1
                }
            }
        }
        END {
            for (i = 1; i <= n_la_ports; i++) {
                print la_ports[i]
            }
            if (!has_la || has_implicit_la) {
                if (n_ports > 0) {
                    for (i = 1; i <= n_ports; i++) {
                        print ports[i]
                    }
                } else if (has_implicit_la) {
                    print "22"
                }
            }
        }
    ' "$@"
}

detect_ssh_port() {
    if [[ ${#SSH_PORTS[@]} -gt 0 ]]; then
        log_info "Using specified SSH port(s): $(join_space "${SSH_PORTS[@]}")"
        return 0
    fi

    local port_candidate
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        local sock_unit listen_line
        for sock_unit in ssh.socket sshd.socket; do
            if systemctl is-active --quiet "$sock_unit" 2>/dev/null; then
                while IFS= read -r listen_line; do
                    # Extract trailing port from ListenStream values like "22", "0.0.0.0:2222", or "[::]:2222"
                    port_candidate="$(printf '%s' "$listen_line" | awk '{
                        for (i = 1; i <= NF; i++) {
                            if ($i ~ /:([0-9]+)$/) { sub(/^.*:/, "", $i); print $i }
                            else if ($i ~ /^[0-9]+$/) { print $i }
                        }
                    }')"
                    if [[ -n "$port_candidate" ]]; then
                        local p
                        while IFS= read -r p; do
                            add_unique_ssh_port "$p"
                        done <<< "$port_candidate"
                    fi
                done < <(systemctl show -p Listen --value "$sock_unit" 2>/dev/null || true)
            fi
        done
    fi

    local socket_activated=false
    if [[ ${#SSH_PORTS[@]} -gt 0 ]]; then
        socket_activated=true
    fi

    local sshd_extra_args=()
    if [[ "$socket_activated" == false ]]; then
        local sshd_pids=()
        local svc_unit pid pid_file
        if [[ "$INIT_SYSTEM" == "systemd" ]]; then
            for svc_unit in ssh.service sshd.service; do
                if systemctl is-active --quiet "$svc_unit" 2>/dev/null; then
                    pid="$(systemctl show -p MainPID --value "$svc_unit" 2>/dev/null || true)"
                    if [[ "$pid" =~ ^[1-9][0-9]*$ ]]; then
                        local seen=false existing_pid
                        if [[ ${#sshd_pids[@]} -gt 0 ]]; then
                            for existing_pid in "${sshd_pids[@]}"; do
                                [[ "$existing_pid" == "$pid" ]] && seen=true && break
                            done
                        fi
                        if [[ "$seen" == false ]]; then
                            sshd_pids+=("$pid")
                        fi
                    fi
                fi
            done
        fi
        if [[ ${#sshd_pids[@]} -eq 0 ]]; then
            for pid_file in /run/sshd.pid /var/run/sshd.pid; do
                if [[ -r "$pid_file" ]]; then
                    pid="$(awk 'NR==1 { print $1; exit }' "$pid_file" 2>/dev/null || true)"
                    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && [[ -r "/proc/${pid}/comm" ]] && [[ "$(cat "/proc/${pid}/comm" 2>/dev/null || true)" == "sshd" ]]; then
                        sshd_pids+=("$pid")
                        break
                    fi
                fi
            done
        fi

        if [[ ${#sshd_pids[@]} -gt 0 ]]; then
            if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v ss >/dev/null 2>&1; then
                for pid in "${sshd_pids[@]}"; do
                    while IFS= read -r port_candidate; do
                        add_unique_ssh_port "$port_candidate"
                    done < <(ss -tlpn 2>/dev/null | awk -v pid="$pid" '
                        $1 == "LISTEN" && index($0, "pid=" pid) > 0 && $0 ~ ("pid=" pid "([^0-9]|$)") {
                            if ($4 ~ /:([0-9]+)$/) {
                                sub(/^.*:/, "", $4)
                                print $4
                            }
                        }
                    ' || true)
                done
            fi

            local arg_line
            for pid in "${sshd_pids[@]}"; do
                if [[ -r "/proc/${pid}/cmdline" ]]; then
                    while IFS= read -r arg_line; do
                        [[ -n "$arg_line" ]] && sshd_extra_args+=("$arg_line")
                    done < <(tr '\0' '\n' < "/proc/${pid}/cmdline" 2>/dev/null | awk '
                            function handle_token(tok,    lower, val) {
                                gsub(/^["'\'']|["'\'']$/, "", tok)
                                lower = tolower(tok)
                                if (expect_port) {
                                    if (tok ~ /^[0-9]+$/) { print "-p"; print tok }
                                    expect_port = 0
                                    return
                                }
                                if (expect_opt_port) {
                                    if (tok ~ /^[0-9]+$/) { print "-o"; print "Port=" tok }
                                    expect_opt_port = 0
                                    return
                                }
                                if (expect_file) {
                                    if (tok != "") { print "-f"; print tok }
                                    expect_file = 0
                                    return
                                }
                                if (expect_la) {
                                    if (tok != "") { print "-o"; print "ListenAddress=" tok }
                                    expect_la = 0
                                    return
                                }
                                if (expect_opt) {
                                    expect_opt = 0
                                    if (lower == "port") {
                                        expect_opt_port = 1
                                    } else if (lower ~ /^port[ \t=]+[0-9]+$/) {
                                        val = tok; sub(/^[^ \t=]+[ \t=]+/, "", val)
                                        print "-o"; print "Port=" val
                                    } else if (lower == "listenaddress") {
                                        expect_la = 1
                                    } else if (lower ~ /^listenaddress[ \t=]+.+/) {
                                        val = tok; sub(/^[^ \t=]+[ \t=]+/, "", val)
                                        print "-o"; print "ListenAddress=" val
                                    }
                                    return
                                }
                                if (tok ~ /^-[46Ddeq]*p$/) {
                                    expect_port = 1
                                } else if (tok ~ /^-[46Ddeq]*p[0-9]+$/) {
                                    sub(/^-[46Ddeq]*p/, "", tok)
                                    print "-p"; print tok
                                } else if (tok ~ /^-[46Ddeq]*f$/) {
                                    expect_file = 1
                                } else if (tok ~ /^-[46Ddeq]*f.+/) {
                                    sub(/^-[46Ddeq]*f/, "", tok)
                                    print "-f"; print tok
                                } else if (tok ~ /^-[46Ddeq]*o$/) {
                                    expect_opt = 1
                                } else if (tok ~ /^-[46Ddeq]*o.+/) {
                                    sub(/^-[46Ddeq]*o/, "", tok)
                                    expect_opt = 1
                                    handle_token(tok)
                                }
                            }
                            NR == 1 && $0 ~ /^sshd: / {
                                for (i = 1; i <= NF; i++) handle_token($i)
                                next
                            }
                            {
                                handle_token($0)
                            }
                    ' || true)
                fi
            done
        fi
    fi

    local config_ports_found=false
    if [[ "$socket_activated" == false ]] && command -v sshd >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        if [[ ${#sshd_extra_args[@]} -gt 0 ]]; then
            while IFS= read -r port_candidate; do
                if validate_port_number "$port_candidate"; then
                    config_ports_found=true
                    add_unique_ssh_port "$port_candidate"
                fi
            done < <(sshd -T "${sshd_extra_args[@]}" 2>/dev/null | extract_ssh_ports_from_config || true)
        fi
        if [[ "$config_ports_found" == false ]]; then
            while IFS= read -r port_candidate; do
                if validate_port_number "$port_candidate"; then
                    config_ports_found=true
                    add_unique_ssh_port "$port_candidate"
                fi
            done < <(sshd -T 2>/dev/null | extract_ssh_ports_from_config || true)
        fi
    fi

    if [[ "$socket_activated" == false && "$config_ports_found" == false ]]; then
        local files=()
        local f
        if [[ -d /etc/ssh/sshd_config.d ]]; then
            while IFS= read -r -d '' f; do
                if [[ -r "$f" ]]; then
                    files+=("$f")
                fi
            done < <(find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null | sort -z)
        fi
        if [[ -r /etc/ssh/sshd_config ]]; then
            files+=("/etc/ssh/sshd_config")
        fi

        if [[ ${#files[@]} -gt 0 ]]; then
            while IFS= read -r port_candidate; do
                add_unique_ssh_port "$port_candidate"
            done < <(extract_ssh_ports_from_config "${files[@]}" 2>/dev/null || true)
        fi
    fi

    local source_label="auto-detected"
    if [[ ${#SSH_PORTS[@]} -eq 0 ]]; then
        SSH_PORTS=("22")
        source_label="default"
    fi
    log_info "Using SSH port(s): $(join_space "${SSH_PORTS[@]}") (${source_label})"
}

is_firewalld_active() {
    command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1
}

is_ufw_active() {
    command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qi '^Status: active'
}

detect_firewall_backend() {
    local firewalld_active=false
    local ufw_active=false
    is_firewalld_active && firewalld_active=true
    is_ufw_active && ufw_active=true

    if [[ "$FIREWALL_PREF" != "auto" ]]; then
        FIREWALL_BACKEND="$FIREWALL_PREF"
    elif [[ "$firewalld_active" == true ]]; then
        FIREWALL_BACKEND="firewalld"
    elif [[ "$ufw_active" == true ]]; then
        FIREWALL_BACKEND="ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && is_rhel_or_suse_family; then
        FIREWALL_BACKEND="firewalld"
    elif command -v ufw >/dev/null 2>&1; then
        FIREWALL_BACKEND="ufw"
    elif is_rhel_or_suse_family; then
        FIREWALL_BACKEND="firewalld"
    else
        FIREWALL_BACKEND="ufw"
    fi

    if [[ "$firewalld_active" == true && "$ufw_active" == true ]]; then
        log_warn "Both firewalld and UFW are active; only '${FIREWALL_BACKEND}' will be configured. Review the other firewall to avoid conflicting rules."
    fi
    log_info "Selected firewall backend: ${FIREWALL_BACKEND}"
}

enable_and_restart_service() {
    local svc="$1"
    case "$INIT_SYSTEM" in
        systemd)
            run_cmd systemctl enable "$svc" || return 1
            run_cmd systemctl restart "$svc"
            ;;
        openrc)
            run_cmd rc-update add "$svc" default || return 1
            run_cmd rc-service "$svc" restart
            ;;
        sysvinit)
            if command -v update-rc.d >/dev/null 2>&1; then
                run_cmd update-rc.d "$svc" defaults || return 1
            elif command -v chkconfig >/dev/null 2>&1; then
                run_cmd chkconfig "$svc" on || return 1
            fi
            run_cmd service "$svc" restart
            ;;
        *)
            log_warn "Unsupported or undetected init system; please enable and start '${svc}' manually."
            ;;
    esac
}

enable_and_start_service() {
    local svc="$1"
    case "$INIT_SYSTEM" in
        systemd)
            run_cmd systemctl enable --now "$svc"
            ;;
        openrc)
            run_cmd rc-update add "$svc" default || return 1
            run_cmd rc-service "$svc" start
            ;;
        sysvinit)
            if command -v update-rc.d >/dev/null 2>&1; then
                run_cmd update-rc.d "$svc" defaults || return 1
            elif command -v chkconfig >/dev/null 2>&1; then
                run_cmd chkconfig "$svc" on || return 1
            fi
            run_cmd service "$svc" start
            ;;
        *)
            log_warn "Unsupported or undetected init system; please enable and start '${svc}' manually."
            ;;
    esac
}

install_packages() {
    if [[ "$SKIP_PACKAGES" == true ]]; then
        log_info "Skipping package installation (--skip-packages)."
        return 0
    fi

    local pkgs=()
    if [[ "$SKIP_FIREWALL" == false ]]; then
        if [[ "$FIREWALL_BACKEND" == "ufw" ]] && ! command -v ufw >/dev/null 2>&1; then
            pkgs+=("ufw")
        elif [[ "$FIREWALL_BACKEND" == "firewalld" ]] && ! command -v firewall-cmd >/dev/null 2>&1; then
            pkgs+=("firewalld")
        fi
    fi

    if [[ "$SKIP_FAIL2BAN" == false ]]; then
        if ! command -v fail2ban-server >/dev/null 2>&1; then
            pkgs+=("fail2ban")
        fi
        if [[ "$INIT_SYSTEM" == "systemd" && ! -f /var/log/auth.log && ! -f /var/log/secure ]]; then
            if [[ "$PKG_MANAGER" == "apt" ]] && ! dpkg -s python3-systemd >/dev/null 2>&1; then
                pkgs+=("python3-systemd")
            elif [[ "$PKG_MANAGER" == "dnf" || "$PKG_MANAGER" == "yum" || "$PKG_MANAGER" == "zypper" ]] && ! rpm -q --whatprovides python3-systemd >/dev/null 2>&1; then
                pkgs+=("python3-systemd")
            elif [[ "$PKG_MANAGER" == "pacman" ]] && ! pacman -Q python-systemd >/dev/null 2>&1; then
                pkgs+=("python-systemd")
            fi
        fi
    fi

    if [[ ${#pkgs[@]} -eq 0 ]]; then
        log_ok "All required packages are already installed."
        return 0
    fi

    log_info "Installing missing packages ($(join_space "${pkgs[@]}")) via ${PKG_MANAGER}..."
    case "$PKG_MANAGER" in
        apt)
            run_cmd env DEBIAN_FRONTEND=noninteractive apt-get update -qq
            run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
            ;;
        dnf)
            if [[ "$DISTRO_ID" != "fedora" ]] && printf '%s\n' "${pkgs[@]}" | grep -qx 'fail2ban'; then
                if [[ "$DRY_RUN" == true ]]; then
                    printf '[DRY-RUN] Check if fail2ban is available in dnf repos; install epel-release if needed\n'
                elif ! dnf list available fail2ban >/dev/null 2>&1; then
                    log_info "Enabling EPEL repository for fail2ban on ${DISTRO_ID}..."
                    run_cmd dnf install -y epel-release || log_warn "Could not install epel-release; fail2ban installation may fail."
                fi
            fi
            run_cmd dnf install -y "${pkgs[@]}"
            ;;
        yum)
            if printf '%s\n' "${pkgs[@]}" | grep -qx 'fail2ban'; then
                if [[ "$DRY_RUN" == true ]]; then
                    printf '[DRY-RUN] Check if fail2ban is available in yum repos; install epel-release if needed\n'
                elif ! yum list available fail2ban >/dev/null 2>&1; then
                    log_info "Enabling EPEL repository for fail2ban on ${DISTRO_ID}..."
                    run_cmd yum install -y epel-release || log_warn "Could not install epel-release; fail2ban installation may fail."
                fi
            fi
            run_cmd yum install -y "${pkgs[@]}"
            ;;
        pacman)
            # Avoid partial upgrades (-Sy without -u); install from current sync DB
            run_cmd pacman -S --noconfirm --needed "${pkgs[@]}"
            ;;
        zypper)
            run_cmd zypper --non-interactive install --no-recommends "${pkgs[@]}"
            ;;
        apk)
            run_cmd apk add --no-cache "${pkgs[@]}"
            ;;
        *)
            log_warn "No supported package manager found. Please install manually: $(join_space "${pkgs[@]}")"
            ;;
    esac
}

classify_session_family() {
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        if [[ "$SSH_CONNECTION" == *:*:* ]]; then
            printf 'ipv6'
        else
            printf 'non-ipv6'
        fi
        return 0
    fi
    if command -v who >/dev/null 2>&1; then
        local who_line remote_host
        who_line="$(who -m 2>/dev/null || true)"
        if [[ -n "$who_line" ]]; then
            remote_host="$(printf '%s\n' "$who_line" | awk 'match($0, /\([^)]+\)/) { print substr($0, RSTART + 1, RLENGTH - 2); exit }')"
            if [[ -z "$remote_host" ]]; then
                printf 'non-ipv6'
            elif [[ "$remote_host" == *:*:* && "$remote_host" =~ ^[0-9a-fA-F:.]+(%[^[:space:]]+)?$ ]]; then
                printf 'ipv6'
            elif [[ "$remote_host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$remote_host" =~ ^:[0-9]+(\.[0-9]+)?$ ]]; then
                printf 'non-ipv6'
            else
                printf 'unknown'
            fi
            return 0
        fi
    fi
    printf 'unknown'
}

configure_ufw() {
    if ! command -v ufw >/dev/null 2>&1 && [[ "$DRY_RUN" == false ]]; then
        log_error "ufw is not installed; install it or pass --skip-firewall."
        return 1
    fi

    local ufw_ipv6=""
    if [[ -r /etc/default/ufw ]]; then
        ufw_ipv6="$(awk -F= '
            /^[[:space:]]*IPV6[[:space:]]*=/ {
                val = $2
                sub(/[[:space:]]*#.*$/, "", val)
                gsub(/^[[:space:]"'\'']+|[[:space:]"'\'']+$/, "", val)
                last = tolower(val)
            }
            END { print last }
        ' /etc/default/ufw 2>/dev/null || true)"
    fi
    if [[ "$ufw_ipv6" == "no" ]]; then
        local session_family
        session_family="$(classify_session_family)"
        if [[ "$session_family" == "ipv6" ]]; then
            log_error "UFW is configured with IPV6=no in /etc/default/ufw while the current SSH session uses IPv6; aborting to avoid lockout. Set IPV6=yes in /etc/default/ufw or pass --skip-firewall."
            return 1
        fi
        if [[ -d /proc/sys/net/ipv6 ]]; then
            if [[ "$session_family" == "unknown" ]]; then
                log_error "UFW is configured with IPV6=no in /etc/default/ufw on an IPv6-enabled host and the current session address family cannot be determined; aborting to avoid IPv6 SSH lockout. Set IPV6=yes in /etc/default/ufw or pass --skip-firewall."
                return 1
            fi
            log_warn "UFW is configured with IPV6=no in /etc/default/ufw on an IPv6-enabled host: UFW will not install IPv6 allow rules, which can disrupt IPv6 SSH sessions or leave IPv6 traffic unmanaged. Set IPV6=yes in /etc/default/ufw if you want UFW to manage IPv6."
        fi
    fi

    log_info "Configuring UFW firewall rules..."
    # Add SSH rule(s) before tightening incoming policy so an active UFW never locks out SSH
    local ssh_p
    for ssh_p in "${SSH_PORTS[@]}"; do
        run_cmd ufw limit "${ssh_p}/tcp" comment 'SSH rate-limited'
    done

    if [[ "$ALLOW_HTTP" == true ]]; then
        run_cmd ufw allow 80/tcp comment 'HTTP'
        run_cmd ufw allow 443/tcp comment 'HTTPS'
    fi

    local port_spec normalized
    if [[ ${#EXTRA_PORTS[@]} -gt 0 ]]; then
        for port_spec in "${EXTRA_PORTS[@]}"; do
            if [[ "$port_spec" == */* ]]; then
                normalized="$port_spec"
            else
                normalized="${port_spec}/tcp"
            fi
            run_cmd ufw allow "$normalized"
        done
    fi

    run_cmd ufw default deny incoming
    run_cmd ufw default allow outgoing
    run_cmd ufw --force enable
    enable_and_start_service ufw
    if command -v docker >/dev/null 2>&1; then
        log_warn "Docker is detected: Docker manages iptables/nftables directly and may expose published container ports despite UFW rules. Bind containers to 127.0.0.1 or configure Docker firewall rules explicitly."
    fi
    log_ok "UFW configured and enabled."
}

apply_firewalld_rule() {
    local mode="$1"
    shift
    case "$mode" in
        offline)
            run_cmd firewall-offline-cmd "$@"
            ;;
        online)
            run_cmd firewall-cmd --permanent "$@"
            run_cmd firewall-cmd "$@"
            ;;
    esac
}

configure_firewalld() {
    if ! command -v firewall-cmd >/dev/null 2>&1 && [[ "$DRY_RUN" == false ]]; then
        log_error "firewall-cmd is not installed; install firewalld or pass --skip-firewall."
        return 1
    fi

    log_info "Configuring firewalld rules..."
    local mode="online"
    local started_before=true
    if ! firewall-cmd --state >/dev/null 2>&1; then
        started_before=false
        if command -v firewall-offline-cmd >/dev/null 2>&1; then
            mode="offline"
        else
            enable_and_start_service firewalld
        fi
    fi

    local target_zone=""
    if [[ "$mode" == "online" ]] && command -v ip >/dev/null 2>&1; then
        local default_dev
        default_dev="$(ip route show default 2>/dev/null | awk 'NR==1 { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }' || true)"
        if [[ -n "$default_dev" ]]; then
            target_zone="$(firewall-cmd --get-zone-of-interface="$default_dev" 2>/dev/null || true)"
            [[ "$target_zone" == "no zone" ]] && target_zone=""
        fi
    fi

    FIREWALLD_TARGET_ZONE="$target_zone"
    if [[ -z "$FIREWALLD_TARGET_ZONE" ]]; then
        if [[ "$mode" == "online" ]]; then
            FIREWALLD_TARGET_ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || true)"
        elif command -v firewall-offline-cmd >/dev/null 2>&1; then
            FIREWALLD_TARGET_ZONE="$(firewall-offline-cmd --get-default-zone 2>/dev/null || true)"
        fi
    fi

    local zone_args=()
    if [[ -n "$FIREWALLD_TARGET_ZONE" ]]; then
        zone_args=(--zone="$FIREWALLD_TARGET_ZONE")
        if [[ -n "$target_zone" ]]; then
            log_info "Targeting firewalld zone '${FIREWALLD_TARGET_ZONE}' (bound to default-route interface)."
        else
            log_info "Targeting firewalld default zone '${FIREWALLD_TARGET_ZONE}'."
        fi
    fi

    local ssh_p
    for ssh_p in "${SSH_PORTS[@]}"; do
        if [[ "$ssh_p" == "22" ]]; then
            apply_firewalld_rule "$mode" ${zone_args[@]+"${zone_args[@]}"} --add-service=ssh
        else
            apply_firewalld_rule "$mode" ${zone_args[@]+"${zone_args[@]}"} --add-port="${ssh_p}/tcp"
        fi
    done

    if [[ "$ALLOW_HTTP" == true ]]; then
        apply_firewalld_rule "$mode" ${zone_args[@]+"${zone_args[@]}"} --add-service=http
        apply_firewalld_rule "$mode" ${zone_args[@]+"${zone_args[@]}"} --add-service=https
    fi

    local port_spec normalized
    if [[ ${#EXTRA_PORTS[@]} -gt 0 ]]; then
        for port_spec in "${EXTRA_PORTS[@]}"; do
            if [[ "$port_spec" == */* ]]; then
                normalized="$port_spec"
            else
                normalized="${port_spec}/tcp"
            fi
            apply_firewalld_rule "$mode" ${zone_args[@]+"${zone_args[@]}"} --add-port="$normalized"
        done
    fi

    if [[ "$started_before" == true || "$mode" == "offline" ]]; then
        enable_and_start_service firewalld
    fi

    if [[ "$DRY_RUN" == false ]]; then
        local check_zone="${target_zone:-$(firewall-cmd --get-default-zone 2>/dev/null || true)}"
        local check_target
        check_target="$(firewall-cmd --permanent --zone="${check_zone:-public}" --get-target 2>/dev/null || true)"
        if [[ "$check_zone" == "trusted" || "$check_target" == "ACCEPT" ]]; then
            log_warn "firewalld zone '${check_zone}' has target '${check_target}' (allows unsolicited inbound traffic); consider switching to a restrictive zone such as 'public' or 'drop'."
        fi
    fi

    log_ok "firewalld configured and active."
}

configure_firewall() {
    if [[ "$SKIP_FIREWALL" == true ]]; then
        log_info "Skipping firewall configuration (--skip-firewall)."
        return 0
    fi

    case "$FIREWALL_BACKEND" in
        ufw)       configure_ufw ;;
        firewalld) configure_firewalld ;;
        *)         log_warn "Unknown firewall backend '${FIREWALL_BACKEND}'; skipping." ;;
    esac
}

configure_sysctl() {
    if [[ "$SKIP_SYSCTL" == true ]]; then
        log_info "Skipping kernel sysctl hardening (--skip-sysctl)."
        return 0
    fi

    log_info "Writing kernel hardening parameters to ${SYSCTL_CONF}..."
    backup_file "$SYSCTL_CONF"

    local sysctl_content
    sysctl_content="# Managed by secure-linux (${TIMESTAMP})
# Cross-distribution baseline kernel & network hardening

# --- Network: IP spoofing & SYN flood protection ---
net.ipv4.conf.all.rp_filter = ${RP_FILTER_MODE}
net.ipv4.conf.default.rp_filter = ${RP_FILTER_MODE}
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1

# --- Network: Disable ICMP redirects & source routing ---
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# --- Network: ICMP hardening & martian packet logging ---
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# --- Kernel & filesystem hardening ---
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.randomize_va_space = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0"

    if [[ -d /proc/sys/net/ipv6 ]]; then
        sysctl_content="${sysctl_content}

# --- IPv6 hardening ---
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0"
    fi

    if [[ -e /proc/sys/kernel/yama/ptrace_scope ]]; then
        sysctl_content="${sysctl_content}

# --- Restrict ptrace to parent processes ---
kernel.yama.ptrace_scope = 1"
    fi

    if [[ "$DRY_RUN" == true ]]; then
        printf '[DRY-RUN] Write %s:\n%s\n' "$SYSCTL_CONF" "$sysctl_content"
        printf '[DRY-RUN] sysctl -p %s\n' "$SYSCTL_CONF"
        return 0
    fi

    mkdir -p /etc/sysctl.d
    local sysctl_tmp
    sysctl_tmp="$(mktemp /etc/sysctl.d/.99-secure-linux.XXXXXX)"
    if ! printf '%s\n' "$sysctl_content" > "$sysctl_tmp" || ! chmod 0644 "$sysctl_tmp" || ! mv -f "$sysctl_tmp" "$SYSCTL_CONF"; then
        rm -f "$sysctl_tmp"
        log_error "Failed to write ${SYSCTL_CONF}."
        return 1
    fi

    if sysctl -p "$SYSCTL_CONF" >/dev/null 2>&1; then
        log_ok "Kernel sysctl parameters applied from ${SYSCTL_CONF}."
    else
        log_warn "Some sysctl keys may not be supported by this kernel; retrying with -e (ignore unknown keys)."
        sysctl -e -p "$SYSCTL_CONF" >/dev/null 2>&1 || log_warn "sysctl apply returned warnings; review with: sysctl -p ${SYSCTL_CONF}"
    fi
}

configure_fail2ban() {
    if [[ "$SKIP_FAIL2BAN" == true ]]; then
        log_info "Skipping Fail2ban configuration (--skip-fail2ban)."
        return 0
    fi

    if ! command -v fail2ban-server >/dev/null 2>&1 && [[ "$DRY_RUN" == false ]]; then
        log_error "fail2ban is not installed; install it or pass --skip-fail2ban."
        return 1
    fi

    local f2b_backend="auto"
    if [[ ! -f /var/log/auth.log && ! -f /var/log/secure && "$INIT_SYSTEM" == "systemd" ]]; then
        f2b_backend="systemd"
    fi

    local banaction_line=""
    if [[ "$SKIP_FIREWALL" == false ]]; then
        if [[ "$FIREWALL_BACKEND" == "ufw" && -f /etc/fail2ban/action.d/ufw.conf ]]; then
            banaction_line="banaction = ufw"
        elif [[ "$FIREWALL_BACKEND" == "firewalld" && -f /etc/fail2ban/action.d/firewallcmd-rich-rules.conf ]]; then
            if [[ -n "$FIREWALLD_TARGET_ZONE" ]]; then
                banaction_line="banaction = firewallcmd-rich-rules[zone=${FIREWALLD_TARGET_ZONE}]"
            else
                banaction_line="banaction = firewallcmd-rich-rules"
            fi
        fi
    fi

    local ssh_ports_csv
    ssh_ports_csv="$(IFS=,; printf '%s' "${SSH_PORTS[*]}")"

    local f2b_content
    f2b_content="# Managed by secure-linux (${TIMESTAMP})
[sshd]
enabled = true
port = ${ssh_ports_csv}
bantime = 3600
findtime = 600
maxretry = 5
backend = ${f2b_backend}"

    if [[ -n "$banaction_line" ]]; then
        f2b_content="${f2b_content}
${banaction_line}"
    fi

    log_info "Writing Fail2ban drop-in config to ${FAIL2BAN_DROPIN}..."
    local had_existing=false
    local f2b_backup="${FAIL2BAN_DROPIN}.bak.${TIMESTAMP}"
    if [[ -f "$FAIL2BAN_DROPIN" || -L "$FAIL2BAN_DROPIN" ]]; then
        had_existing=true
        backup_file "$FAIL2BAN_DROPIN"
    fi

    if [[ "$DRY_RUN" == true ]]; then
        printf '[DRY-RUN] Write %s:\n%s\n' "$FAIL2BAN_DROPIN" "$f2b_content"
        enable_and_restart_service fail2ban
        return 0
    fi

    mkdir -p /etc/fail2ban/jail.d
    local f2b_tmp
    f2b_tmp="$(mktemp /etc/fail2ban/jail.d/.99-secure-linux.XXXXXX)"
    if ! printf '%s\n' "$f2b_content" > "$f2b_tmp" || ! chmod 0644 "$f2b_tmp" || ! mv -f "$f2b_tmp" "$FAIL2BAN_DROPIN"; then
        rm -f "$f2b_tmp"
        log_error "Failed to write ${FAIL2BAN_DROPIN}."
        return 1
    fi

    if command -v fail2ban-client >/dev/null 2>&1; then
        if ! fail2ban-client -t >/dev/null 2>&1; then
            log_error "fail2ban-client configuration test failed; rolling back ${FAIL2BAN_DROPIN}."
            if [[ "$had_existing" == true && ( -f "$f2b_backup" || -L "$f2b_backup" ) ]]; then
                mv -f "$f2b_backup" "$FAIL2BAN_DROPIN"
            else
                rm -f "$FAIL2BAN_DROPIN"
            fi
            return 1
        fi
    fi

    if ! enable_and_restart_service fail2ban; then
        log_error "Failed to restart fail2ban; rolling back ${FAIL2BAN_DROPIN}."
        if [[ "$had_existing" == true && ( -f "$f2b_backup" || -L "$f2b_backup" ) ]]; then
            mv -f "$f2b_backup" "$FAIL2BAN_DROPIN"
        else
            rm -f "$FAIL2BAN_DROPIN"
        fi
        if ! enable_and_restart_service fail2ban; then
            log_error "Fail2ban recovery restart also failed; inspect fail2ban service logs."
        fi
        return 1
    fi
    if [[ "$INIT_SYSTEM" == "unknown" ]]; then
        log_ok "Fail2ban config written (backend=${f2b_backend}, sshd port=${ssh_ports_csv}); enable and start fail2ban manually."
    else
        log_ok "Fail2ban configured and started (backend=${f2b_backend}, sshd port=${ssh_ports_csv})."
    fi
}

audit_listening_ports() {
    if [[ "$SKIP_AUDIT" == true ]]; then
        log_info "Skipping listening ports audit (--skip-audit)."
        return 0
    fi

    log_info "Listening network ports:"
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp || ss -tuln || true
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tulnp || netstat -tuln || true
    else
        log_warn "Neither 'ss' nor 'netstat' is installed; unable to list listening ports."
    fi
}

print_summary() {
    printf '\n'
    if [[ "$DRY_RUN" == true ]]; then
        log_ok "Dry-run complete (no changes were made)."
    else
        log_ok "Baseline hardening complete."
    fi
    log_info "Summary:"
    log_info "  OS / Init       : ${DISTRO_NAME} / ${INIT_SYSTEM}"
    log_info "  Firewall        : $([[ "$SKIP_FIREWALL" == true ]] && echo "skipped" || echo "${FIREWALL_BACKEND} (SSH port(s): $(join_space "${SSH_PORTS[@]}"))")"
    log_info "  Sysctl drop-in  : $([[ "$SKIP_SYSCTL" == true ]] && echo "skipped" || echo "${SYSCTL_CONF}")"
    log_info "  Fail2ban drop-in: $([[ "$SKIP_FAIL2BAN" == true ]] && echo "skipped" || echo "${FAIL2BAN_DROPIN}")"
}

main() {
    parse_args "$@"
    check_privileges
    detect_system
    detect_ssh_port
    detect_firewall_backend
    install_packages
    configure_firewall
    configure_sysctl
    configure_fail2ban
    audit_listening_ports
    print_summary
}

main "$@"

