#!/bin/bash
# File/Directory Verification Module
# /opt/hardening/verify/verify_20_files_dirs.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'
BOLD='\033[1m'

print_header() {
    echo
    echo "=========================================="
    echo "$1"
    echo "=========================================="
}

print_table_header() {
    printf "${BOLD}%-10s %-30s %-15s %-40s${NC}\n" "Item" "Description" "Status" "Current Value"
    printf "%s\n" "------------------------------------------------------------------------------------------------------------"
}

print_result() {
    local item="$1"
    local desc="$2"
    local status="$3"
    local value="$4"

    local color=""
    case "$status" in
        "Good")    color="$GREEN" ;;
        "Weak")    color="$RED" ;;
        "Warning") color="$YELLOW" ;;
        "Info")    color="$NC" ;;
        *)         color="$NC" ;;
    esac

    printf "%-10s %-30s ${color}%-15s${NC} %-40s\n" "$item" "$desc" "$status" "$value"
}

################ U-05 ################
verify_u05_root_home_path() {
    # root home permission
    local root_home
    root_home=$(getent passwd root | awk -F: '{print $6}')
    [[ -z "$root_home" ]] && root_home="/root"

    if [[ -d "$root_home" ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' "$root_home")
        if [[ "$perm" == "700 root:root" ]]; then
            print_result "U-05(1)" "root home permission" "Good" "$root_home: $perm"
        else
            print_result "U-05(1)" "root home permission" "Weak" "$root_home: $perm"
        fi
    else
        print_result "U-05(1)" "root home permission" "Warning" "$root_home: directory not found"
    fi

    # Check '.' in PATH
    local profile="/etc/profile"
    if [[ -f "$profile" ]]; then
        local dot_in_path
        dot_in_path=$(grep -E '^[[:space:]]*PATH=.*\.' "$profile" 2>/dev/null)
        if [[ -z "$dot_in_path" ]]; then
            print_result "U-05(2)" "Remove '.' from PATH" "Good" "No '.' in PATH"
        else
            print_result "U-05(2)" "Remove '.' from PATH" "Weak" "'.' found in PATH"
        fi
    else
        print_result "U-05(2)" "Remove '.' from PATH" "Warning" "/etc/profile not found"
    fi
}

################ U-07 ################
# /etc/passwd owner and permission (644 root:root)
######################################

verify_u07_passwd() {
    local file="/etc/passwd"

    if [[ -f "$file" ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' "$file")
        if [[ "$perm" == "644 root:root" ]]; then
            print_result "U-07" "/etc/passwd permission" "Good" "$perm"
        else
            print_result "U-07" "/etc/passwd permission" "Weak" "$perm (expected: 644 root:root)"
        fi
    else
        print_result "U-07" "/etc/passwd permission" "Weak" "File not found"
    fi
}


################ U-08 ################
verify_u08_shadow() {
    if [[ -f /etc/shadow ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' /etc/shadow)
        if [[ "$perm" == "400 root:root" ]]; then
            print_result "U-08" "/etc/shadow permission" "Good" "$perm"
        else
            print_result "U-08" "/etc/shadow permission" "Weak" "$perm (expected: 400 root:root)"
        fi
    else
        print_result "U-08" "/etc/shadow permission" "Weak" "File not found"
    fi
}

################ U-09 ################
verify_u09_hosts() {
    if [[ -f /etc/hosts ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' /etc/hosts)
        if [[ "$perm" == "600 root:root" ]]; then
            print_result "U-09" "/etc/hosts permission" "Good" "$perm"
        else
            print_result "U-09" "/etc/hosts permission" "Weak" "$perm (expected: 600 root:root)"
        fi
    else
        print_result "U-09" "/etc/hosts permission" "Warning" "File not found"
    fi
}

################ U-11 ################
verify_u11_rsyslog() {
    local syslog_file=""
    if [[ -f /etc/rsyslog.conf ]]; then
        syslog_file="/etc/rsyslog.conf"
    elif [[ -f /etc/syslog.conf ]]; then
        syslog_file="/etc/syslog.conf"
    fi

    if [[ -n "$syslog_file" ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' "$syslog_file")
        if [[ "$perm" == "640 root:root" ]]; then
            print_result "U-11" "rsyslog config permission" "Good" "$perm"
        else
            print_result "U-11" "rsyslog config permission" "Weak" "$perm (expected: 640 root:root)"
        fi
    else
        print_result "U-11" "rsyslog config permission" "Warning" "Config file not found"
    fi
}

################ U-12 ################
verify_u12_services() {
    if [[ -f /etc/services ]]; then
        local perm
        perm=$(stat -c '%a %U:%G' /etc/services)
        if [[ "$perm" == "644 root:root" ]]; then
            print_result "U-12" "/etc/services permission" "Good" "$perm"
        else
            print_result "U-12" "/etc/services permission" "Weak" "$perm (expected: 644 root:root)"
        fi
    else
        print_result "U-12" "/etc/services permission" "Warning" "File not found"
    fi
}

################ U-13 ################
verify_u13_suid_sgid() {
    local suid_count
    local sgid_count
    suid_count=$(find / -xdev -type f -perm -4000 2>/dev/null | wc -l)
    sgid_count=$(find / -xdev -type f -perm -2000 2>/dev/null | wc -l)

    print_result "U-13" "SUID/SGID files" "Info" "SUID: ${suid_count}, SGID: ${sgid_count}"

    echo "  "
    echo "   [SUID file sample (top 10)]"
    find / -xdev -type f -perm -4000 -printf "   %p (%u:%g)\n" 2>/dev/null | head -10
}

################ U-14 ################
verify_u14_env_files() {
    local env_files=(".profile" ".bashrc" ".bash_profile" ".cshrc" ".kshrc")
    local vuln_count=0

    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" || "$user" == "nobody" ]] && continue
        [[ ! -d "$home" ]] && continue

        for envfile in "${env_files[@]}"; do
            local filepath="$home/$envfile"
            [[ ! -f "$filepath" ]] && continue

            local perms owner
            perms=$(stat -c '%a' "$filepath")
            owner=$(stat -c '%U' "$filepath")

            # other-write check or owner mismatch
            if [[ $((perms % 10)) -ge 2 ]] || [[ "$owner" != "$user" ]]; then
                ((vuln_count++))
            fi
        done
    done < /etc/passwd

    if [[ "$vuln_count" -eq 0 ]]; then
        print_result "U-14" "Environment file permissions" "Good" "All files have proper permissions"
    else
        print_result "U-14" "Environment file permissions" "Weak" "${vuln_count} files require adjustment"
    fi
}

################ U-15 ################
verify_u15_world_writable() {
    local count
    count=$(find / -xdev -type f -perm -0002 2>/dev/null | wc -l)

    if [[ "$count" -eq 0 ]]; then
        print_result "U-15" "World-writable files" "Good" "None"
    else
        print_result "U-15" "World-writable files" "Weak" "${count} files found"
        echo "   [World-writable file sample (top 10)]"
        find / -xdev -type f -perm -0002 -printf "   %p (%u:%g %m)\n" 2>/dev/null | head -10
    fi
}

################ U-16 ################
verify_u16_dev_files() {
    local count
    count=$(find /dev -type f 2>/dev/null | wc -l)

    if [[ "$count" -eq 0 ]]; then
        print_result "U-16" "Regular files under /dev" "Good" "No regular files"
    else
        print_result "U-16" "Regular files under /dev" "Warning" "${count} regular files exist"
        echo "  "
        echo "   [/dev regular file sample (top 10)]"
        find /dev -type f -printf "   %p (%u:%g)\n" 2>/dev/null | head -10
    fi
}

################ U-17 ################
verify_u17_rhosts() {
    local status="Good"
    local value="No files"
    local found=0

    if [[ -f /etc/hosts.equiv ]]; then
        status="Weak"
        value="/etc/hosts.equiv exists"
        found=1
    fi

    local rhosts_count
    rhosts_count=$(find /home /root -maxdepth 2 -name ".rhosts" 2>/dev/null | wc -l)
    if [[ "$rhosts_count" -gt 0 ]]; then
        status="Weak"
        value="${value}, .rhosts: ${rhosts_count}"
        found=1
    fi

    [[ "$found" -eq 0 ]] && value="No hosts.equiv or .rhosts files"

    print_result "U-17" "hosts.equiv/.rhosts" "$status" "$value"
}

################ U-18 ################
# Network access control / well-known ports (report only)
######################################

verify_u18_network_access() {
    # 1) TCP Wrapper state
    local deny_file="/etc/hosts.deny"
    local allow_file="/etc/hosts.allow"

    if [[ -f "$deny_file" || -f "$allow_file" ]]; then
        local deny_line allow_line
        deny_line=$(grep -v '^[[:space:]]*#' "$deny_file" 2>/dev/null | head -n1 || true)
        allow_line=$(grep -v '^[[:space:]]*#' "$allow_file" 2>/dev/null | head -n1 || true)

        if echo "$deny_line" | grep -q "ALL:ALL"; then
            print_result "U-18(1)" "TCP Wrapper (hosts.deny/allow)" "Good" "deny: ALL:ALL (sample allow: ${allow_line:-none})"
        else
            print_result "U-18(1)" "TCP Wrapper (hosts.deny/allow)" "Info" "deny: ${deny_line:-none}, allow: ${allow_line:-none}"
        fi
    else
        print_result "U-18(1)" "TCP Wrapper (hosts.deny/allow)" "Info" "Not in use (files not found)"
    fi

    # 2) Whether to use firewalls (firewall/iptables/nftables)
    local fw_status="None"
    if command -v firewall-cmd >/dev/null 2>&1; then
        if firewall-cmd --state &>/dev/null; then
            fw_status="firewalld (running)"
            print_result "U-18(2)" "Firewall (firewalld)" "Good" "$fw_status"
        else
            fw_status="firewalld (installed, not running)"
            print_result "U-18(2)" "Firewall (firewalld)" "Warning" "$fw_status"
        fi
    elif command -v nft >/dev/null 2>&1; then
        fw_status="nftables present"
        print_result "U-18(2)" "Firewall (nftables)" "Info" "$fw_status"
    elif command -v iptables >/dev/null 2>&1; then
        fw_status="iptables present"
        print_result "U-18(2)" "Firewall (iptables)" "Info" "$fw_status"
    else
        print_result "U-18(2)" "Firewall" "Warning" "No firewalld / nftables / iptables command found"
    fi

   # 3) Number of well-known ports (1-1023) LISTEN sockets
    local cmd=""
    if command -v ss >/dev/null 2>&1; then
        cmd="ss -lntup"
    elif command -v netstat >/dev/null 2>&1; then
        cmd="netstat -lntup"
    fi

    if [[ -z "$cmd" ]]; then
        print_result "U-18(3)" "Listening ports 1–1023" "Warning" "No ss/netstat command"
        return
    fi

    local count
    count=$($cmd 2>/dev/null | awk '
        NR==1 { next }
        /LISTEN/ {
            port=""
            for (i=1; i<=NF; i++) {
                if ($i ~ /:[0-9]+$/) {
                    port=$i
                    sub(/.*:/,"",port)
                    break
                }
            }
            if (port+0 >= 1 && port+0 <= 1023) print
        }' | wc -l)

    print_result "U-18(3)" "Listening ports 1–1023" "Info" "${count} sockets (see sample below)"

    echo "  "
    echo "   [Listening socket sample on ports 1–1023 (top 20)]"
    $cmd 2>/dev/null | awk '
        NR==1 { next }
        /LISTEN/ {
            proto=$1
            local_addr=""
            port=""
            for (i=1; i<=NF; i++) {
                if ($i ~ /:[0-9]+$/) {
                    local_addr=$i
                    port=$i
                    sub(/.*:/,"",port)
                    break
                }
            }
            if (port+0 >= 1 && port+0 <= 1023) {
                printf "   %-5s %-22s port=%-5s %s\n", proto, local_addr, port, $0
            }
        }' | head -20
}


################ U-55 ################
verify_u55_hosts_lpd() {
    if [[ ! -f /etc/hosts.lpd ]]; then
        print_result "U-55" "/etc/hosts.lpd" "Good" "File not present (recommended)"
    else
        local perm
        perm=$(stat -c '%a %U:%G' /etc/hosts.lpd)
        if [[ "$perm" == "600 root:root" ]]; then
            print_result "U-55" "/etc/hosts.lpd" "Good" "Exists with $perm"
        else
            print_result "U-55" "/etc/hosts.lpd" "Weak" "$perm (expected: removed or 600)"
        fi
    fi
}

################ U-56 ################
verify_u56_umask() {
    local profile="/etc/profile"
    if [[ -f "$profile" ]]; then
        local umask_line
        umask_line=$(grep -E '^[[:space:]]*umask[[:space:]]+0?22' "$profile" 2>/dev/null)
        if [[ -n "$umask_line" ]]; then
            print_result "U-56" "umask setting" "Good" "umask 022 configured"
        else
            print_result "U-56" "umask setting" "Weak" "umask 022 not found"
        fi
    else
        print_result "U-56" "umask setting" "Warning" "/etc/profile not found"
    fi
}

################ U-57/U-58 ################
verify_u57_u58_home_dirs() {
    local nohome_count=0
    local perm_issue_count=0

    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" || "$user" == "nobody" ]] && continue
        [[ "$home" == "/" || -z "$home" ]] && continue

        # U-58: home directory existence
        if [[ ! -d "$home" ]]; then
            ((nohome_count++))
            continue
        fi

        # U-57: owner and permission
        local perms owner
        perms=$(stat -c '%a' "$home")
        owner=$(stat -c '%U' "$home")

        if [[ "$owner" != "$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
            ((perm_issue_count++))
        fi
    done < /etc/passwd

    if [[ "$nohome_count" -eq 0 ]]; then
        print_result "U-58" "Home directory existence" "Good" "All accounts have home directories"
    else
        print_result "U-58" "Home directory existence" "Weak" "${nohome_count} accounts without home directory"
    fi

    if [[ "$perm_issue_count" -eq 0 ]]; then
        print_result "U-57" "Home directory permissions" "Good" "All have proper owner/permissions"
    else
        print_result "U-57" "Home directory permissions" "Weak" "${perm_issue_count} home dirs require adjustment"
    fi
}

################ U-59 ################
verify_u59_hidden_files() {
    local hidden_files hidden_dirs
    hidden_files=$(find /home /root -maxdepth 3 -type f -name ".*" 2>/dev/null | wc -l)
    hidden_dirs=$(find /home /root -maxdepth 3 -type d -name ".*" 2>/dev/null | wc -l)

    print_result "U-59" "Hidden files/directories" "Info" "Files: ${hidden_files}, Dirs: ${hidden_dirs}"
    echo "  "
    echo "   [Hidden file sample (top 10)]"
    find /home /root -maxdepth 3 -type f -name ".*" -printf "   %p (%u:%g)\n" 2>/dev/null | head -10
}

################ Main ################
verify_files_dirs() {
    print_header "File/Directory Security Verification Report"
    echo "Generated at: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname   : $(hostname)"
    echo

    print_table_header

    # Basic file permissions
    verify_u05_root_home_path
    verify_u07_passwd
    verify_u08_shadow
    verify_u09_hosts
    verify_u11_rsyslog
    verify_u12_services

    echo
    # Special files
    verify_u13_suid_sgid
    echo
    verify_u14_env_files
    verify_u15_world_writable
    echo
    verify_u16_dev_files
    echo
    verify_u17_rhosts
    verify_u18_network_access
    verify_u55_hosts_lpd

    echo
    # Directories and others
    verify_u56_umask
    verify_u57_u58_home_dirs
    verify_u59_hidden_files

    echo
    echo "=========================================="
    echo "Verification complete"
    echo "=========================================="
}

# Run directly
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    verify_files_dirs
fi
