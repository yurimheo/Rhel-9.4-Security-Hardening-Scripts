#!/bin/bash
# Service/Network Verification Module
# /opt/hardening/verify/verify_30_services.sh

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
    printf "${BOLD}%-10s %-35s %-15s %-35s${NC}\n" "Item" "Description" "Status" "Current Value"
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

    printf "%-10s %-35s ${color}%-15s${NC} %-35s\n" "$item" "$desc" "$status" "$value"
}

################ U-18 ################
verify_u18_network_access() {
    local status="Info"
    local value=""

    # hosts.deny
    if [[ -f /etc/hosts.deny ]]; then
        local deny_lines
        deny_lines=$(grep -v '^#' /etc/hosts.deny | grep -v '^$' | wc -l)
        value="hosts.deny: ${deny_lines} rules"
    else
        value="hosts.deny: not present"
    fi

    # firewalld
    if command -v firewall-cmd >/dev/null 2>&1; then
        local fw_state
        fw_state=$(firewall-cmd --state 2>/dev/null || echo "inactive")
        value="${value}, firewalld: ${fw_state}"
    fi

    print_result "U-18" "Network access control" "$status" "$value"
}

################ U-19 ################
verify_u19_finger() {
    local status="Good"
    local value="Service not running"

    # finger process
    if ps -ef | grep -v grep | grep -q finger; then
        status="Weak"
        value="finger process running"
    fi

    # inetd.conf
    if [[ -f /etc/inetd.conf ]]; then
        if grep -v '^#' /etc/inetd.conf | grep -q finger; then
            status="Weak"
            value="Enabled in inetd.conf"
        fi
    fi

    # xinetd
    if [[ -d /etc/xinetd.d ]]; then
        if ls /etc/xinetd.d/finger* 2>/dev/null | grep -q .; then
            status="Weak"
            value="Configured under xinetd.d"
        fi
    fi

    print_result "U-19" "Finger service" "$status" "$value"
}

################ U-20 & U-60~64 ################
verify_u20_ftp_anonymous() {
    local status="Good"
    local value="FTP not in use"

    # FTP process
    local ftp_proc
    ftp_proc=$(ps -ef | egrep 'vsftpd|proftpd' | egrep -v grep | wc -l)

    if [[ "$ftp_proc" -gt 0 ]]; then
        local vsftpd_conf=""
        if [[ -f /etc/vsftpd/vsftpd.conf ]]; then
            vsftpd_conf="/etc/vsftpd/vsftpd.conf"
        elif [[ -f /etc/vsftpd.conf ]]; then
            vsftpd_conf="/etc/vsftpd.conf"
        fi

        if [[ -n "$vsftpd_conf" ]]; then
            local anon
            anon=$(grep '^anonymous_enable' "$vsftpd_conf" | tail -1)
            if echo "$anon" | grep -qi "=NO"; then
                status="Good"
                value="Anonymous FTP disabled"
            else
                status="Weak"
                value="Anonymous FTP allowed"
            fi
        else
            status="Warning"
            value="FTP running, config not checked"
        fi
    fi

    print_result "U-20" "Anonymous FTP" "$status" "$value"

    # FTP access control file permissions (U-60~64)
    local ftp_files=("/etc/ftpusers" "/etc/vsftpd/ftpusers" "/etc/vsftpd/user_list")
    local vuln_count=0

    for f in "${ftp_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm owner
        perm=$(stat -c '%a' "$f")
        owner=$(stat -c '%U:%G' "$f")

        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((vuln_count++))
        fi
    done

    if [[ "$vuln_count" -gt 0 ]]; then
        print_result "U-60~64" "FTP access control files" "Weak" "${vuln_count} files with bad permissions"
    else
        print_result "U-60~64" "FTP access control files" "Good" "Permissions are proper"
    fi
}

################ U-21/23/27/28/29 ################
verify_legacy_services() {
    local services=("rsh" "rlogin" "rexec" "tftp" "talk" "ntalk")
    local found=""
    local status="Good"

    # inetd.conf
    if [[ -f /etc/inetd.conf ]]; then
        for svc in "${services[@]}"; do
            if grep -v '^#' /etc/inetd.conf | grep -q "$svc"; then
                found="${found}${svc},"
                status="Weak"
            fi
        done
    fi

    # xinetd
    if [[ -d /etc/xinetd.d ]]; then
        for svc in "${services[@]}"; do
            if ls /etc/xinetd.d/${svc}* 2>/dev/null | grep -q .; then
                found="${found}${svc},"
                status="Weak"
            fi
        done
    fi

    # processes
    for svc in "${services[@]}"; do
        if ps -ef | grep -v grep | grep -q "$svc"; then
            found="${found}${svc}(proc),"
            status="Weak"
        fi
    done

    [[ -z "$found" ]] && found="None"
    [[ "$found" != "None" ]] && found=$(echo "$found" | sed 's/,$//')

    print_result "U-21,23" "Legacy services (rsh/rlogin etc.)" "$status" "$found"

    # NIS / NIS+
    local nis_proc
    nis_proc=$(ps -ef | egrep 'ypserv|ypbind' | egrep -v grep | wc -l)
    if [[ "$nis_proc" -eq 0 ]]; then
        print_result "U-27,28" "NIS/NIS+ services" "Good" "Not running"
    else
        print_result "U-27,28" "NIS/NIS+ services" "Weak" "${nis_proc} processes"
    fi

    # RPC
    local rpc_proc
    rpc_proc=$(ps -ef | egrep 'rpcbind|portmap' | egrep -v grep | wc -l)
    if [[ "$rpc_proc" -eq 0 ]]; then
        print_result "U-29" "RPC service" "Good" "Not running"
    else
        print_result "U-29" "RPC service" "Info" "${rpc_proc} processes (may be required)"
    fi
}

################ U-22 ################
verify_u22_cron() {
    local cron_files=("/etc/crontab" "/etc/cron.allow" "/etc/cron.deny")
    local vuln_count=0

    for f in "${cron_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm owner
        perm=$(stat -c '%a' "$f")
        owner=$(stat -c '%U:%G' "$f")

        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((vuln_count++))
        fi
    done

    if [[ "$vuln_count" -eq 0 ]]; then
        print_result "U-22" "cron-related file permissions" "Good" "All proper"
    else
        print_result "U-22" "cron-related file permissions" "Weak" "${vuln_count} files need adjustment"
    fi
}

################ U-24/25/69 ################
verify_nfs() {
    local status="Good"
    local value="NFS not in use"

    local nfs_running
    nfs_running=$(systemctl is-active nfs-server 2>/dev/null || echo "inactive")

    if [[ "$nfs_running" == "active" ]]; then
        if [[ -f /etc/exports ]]; then
            local perm
            perm=$(stat -c '%a %U:%G' /etc/exports)

            if grep -v '^#' /etc/exports | grep -q '\*'; then
                status="Weak"
                value="Export to everyone (*)"
            elif grep -v '^#' /etc/exports | grep -q 'no_root_squash'; then
                status="Weak"
                value="no_root_squash in use"
            elif grep -v '^#' /etc/exports | grep -q 'insecure'; then
                status="Weak"
                value="insecure option in use"
            else
                status="Good"
                value="NFS configured safely"
            fi

            # U-69: /etc/exports permission
            if [[ "$perm" != "644 root:root" ]]; then
                print_result "U-69" "/etc/exports permission" "Weak" "$perm (expected: 644 root:root)"
            else
                print_result "U-69" "/etc/exports permission" "Good" "$perm"
            fi
        else
            value="NFS running, but /etc/exports not found"
        fi
    fi

    print_result "U-24,25" "NFS service configuration" "$status" "$value"
}

################ U-30~34 ################
verify_dns_sendmail() {
    # DNS (named)
    local dns_proc
    dns_proc=$(ps -ef | grep -v grep | grep named | wc -l)
    if [[ "$dns_proc" -eq 0 ]]; then
        print_result "U-33,34" "DNS(named) service" "Good" "Not in use"
    else
        local status="Info"
        local value="DNS running"

        if [[ -f /etc/named.conf ]]; then
            if grep -v '^#' /etc/named.conf | grep -q 'allow-transfer.*any'; then
                status="Weak"
                value="Zone transfer open to any"
            fi
        fi

        print_result "U-33,34" "DNS(named) service" "$status" "$value"
    fi

    # Sendmail/MTA
    local mta_proc
    mta_proc=$(ps -ef | egrep 'sendmail|postfix' | egrep -v grep | wc -l)
    if [[ "$mta_proc" -eq 0 ]]; then
        print_result "U-30~32" "Sendmail/MTA" "Good" "Not in use"
    else
        print_result "U-30~32" "Sendmail/MTA" "Info" "${mta_proc} processes running"
    fi
}

################ U-65 ################
verify_u65_at() {
    local at_files=("/etc/at.allow" "/etc/at.deny")
    local vuln_count=0

    for f in "${at_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm owner
        perm=$(stat -c '%a' "$f")
        owner=$(stat -c '%U:%G' "$f")

        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((vuln_count++))
        fi
    done

    if [[ "$vuln_count" -eq 0 ]]; then
        print_result "U-65" "at-related file permissions" "Good" "All proper"
    else
        print_result "U-65" "at-related file permissions" "Weak" "${vuln_count} files need adjustment"
    fi
}

################ U-68 ################
verify_u68_banner() {
    local banner_files=("/etc/motd" "/etc/issue.net")
    local missing=""
    local status="Good"

    for f in "${banner_files[@]}"; do
        if [[ ! -f "$f" ]]; then
            missing="${missing}${f},"
            status="Weak"
        elif [[ ! -s "$f" ]]; then
            missing="${missing}${f}(empty),"
            status="Weak"
        fi
    done

    # vsftpd banner
    local vsftpd_conf=""
    if [[ -f /etc/vsftpd/vsftpd.conf ]]; then
        vsftpd_conf="/etc/vsftpd/vsftpd.conf"
    elif [[ -f /etc/vsftpd.conf ]]; then
        vsftpd_conf="/etc/vsftpd.conf"
    fi

    if [[ -n "$vsftpd_conf" ]]; then
        if ! grep -q '^ftpd_banner' "$vsftpd_conf"; then
            missing="${missing}vsftpd,"
            status="Weak"
        fi
    fi

    [[ -z "$missing" ]] && missing="All banners configured"
    [[ "$missing" != "All banners configured" ]] && missing=$(echo "$missing" | sed 's/,$//')

    print_result "U-68" "Login banners" "$status" "$missing"
}


################ Main ################
verify_services() {
    print_header "Service/Network Security Verification Report"
    echo "Generated at: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname   : $(hostname)"
    echo

    print_table_header

    # Network access control
    verify_u18_network_access

    # Legacy / basic services
    verify_u19_finger
    verify_u20_ftp_anonymous
    verify_legacy_services

    echo
    # Schedulers and permissions
    verify_u22_cron
    verify_u65_at

    # NFS
    verify_nfs

    echo
    # DNS / MTA
    verify_dns_sendmail

    # Login banners
    verify_u68_banner

    echo
    echo "=========================================="
    echo "Verification complete"
    echo "=========================================="
}

# When executed directly
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    verify_services
fi
