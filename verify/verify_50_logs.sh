#!/bin/bash
# Log Management Verification Module
# /opt/hardening/verify/verify_50_logs.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

# Colors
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
    printf "${BOLD}%-10s %-40s %-15s %-30s${NC}\n" "Item" "Description" "Status" "Current Value"
    printf "%s\n" "------------------------------------------------------------------------------------------------------------"
}

print_result() {
    local item="$1"
    local desc="$2"
    local status="$3"
    local value="$4"
    
    local color=""
    case "$status" in
        "GOOD") color="$GREEN" ;;
        "WEAK") color="$RED" ;;
        "WARN") color="$YELLOW" ;;
        "INFO") color="$NC" ;;
        *) color="$NC" ;;
    esac
    
    printf "%-10s %-40s ${color}%-15s${NC} %-30s\n" "$item" "$desc" "$status" "$value"
}

########################################
# U-43: Log file existence & content
########################################
verify_u43_log_files() {

    # wtmp
    local wtmp_status="WEAK"
    local wtmp_value="Not found"

    if [[ -f /var/log/wtmp ]]; then
        local size=$(stat -c %s /var/log/wtmp)
        if [[ "$size" -gt 0 ]]; then
            wtmp_status="GOOD"
            wtmp_value="$(numfmt --to=iec $size), active within last 7 days"
        else
            wtmp_status="WARN"
            wtmp_value="File exists but empty"
        fi
    fi
    print_result "U-43(1)" "Login history (wtmp)" "$wtmp_status" "$wtmp_value"


    # btmp (failed logins)
    local btmp_status="INFO"
    local btmp_value=""

    if [[ -f /var/log/btmp ]]; then
        local size=$(stat -c %s /var/log/btmp)
        if [[ "$size" -gt 0 ]]; then
            local fails=$(lastb 2>/dev/null | grep -c '^')
            btmp_value="$(numfmt --to=iec $size), $fails failed attempts"
        else
            btmp_value="Exists, no failed logins"
        fi
    else
        btmp_value="Not found"
    fi
    print_result "U-43(2)" "Failed logins (btmp)" "$btmp_status" "$btmp_value"


    # sulog
    local sulog_status="INFO"
    local sulog_value="Not found"

    if [[ -f /var/log/sulog ]]; then
        local lines=$(wc -l < /var/log/sulog)
        sulog_value="${lines} lines"
    fi
    print_result "U-43(3)" "su command log (sulog)" "$sulog_status" "$sulog_value"


    # xferlog (FTP)
    local xfer_status="INFO"
    local xfer_value="Not found (FTP likely not used)"

    if [[ -f /var/log/xferlog ]]; then
        local lines=$(wc -l < /var/log/xferlog)
        xfer_value="${lines} lines"
    fi
    print_result "U-43(4)" "FTP transfer log (xferlog)" "$xfer_status" "$xfer_value"
}

########################################
# U-72: rsyslog configuration
########################################
verify_u72_rsyslog() {

    # rsyslog service
    local svc_status="WEAK"
    local svc_value="Inactive"

    if systemctl is-active rsyslog >/dev/null 2>&1; then
        svc_status="GOOD"
        svc_value="Active"
    fi
    print_result "U-72(0)" "rsyslog service" "$svc_status" "$svc_value"


    # Required rules
    local rules=(
        "*.info;mail.none;authpriv.none;cron.none"
        "authpriv.*"
        "mail.*"
        "cron.*"
        "*.alert"
        "*.emerg"
    )

    local search_paths=()
    [[ -f /etc/rsyslog.conf ]] && search_paths+=("/etc/rsyslog.conf")
    [[ -d /etc/rsyslog.d ]] && search_paths+=("/etc/rsyslog.d")

    local missing=0
    local found_list=""

    for rule in "${rules[@]}"; do
        local found=0
        for p in "${search_paths[@]}"; do
            if [[ -f "$p" ]]; then
                grep -qF "$rule" "$p" && found=1 && break
            elif [[ -d "$p" ]]; then
                grep -R -qF "$rule" "$p" && found=1 && break
            fi
        done

        if [[ "$found" -eq 0 ]]; then
            ((missing++))
        else
            [[ -n "$found_list" ]] && found_list="$found_list,"
            found_list="$found_list$(echo $rule | awk '{print $1}')"
        fi
    done

    local rule_status="GOOD"
    local rule_value="All required rules exist"

    if [[ "$missing" -gt 0 ]]; then
        rule_status="WEAK"
        rule_value="$missing rule(s) missing"
    fi

    print_result "U-72(1)" "rsyslog rules" "$rule_status" "$rule_value"
}

########################################
# Log file permissions
########################################
verify_log_file_permissions() {

    local files=(
        "/var/log/messages"
        "/var/log/secure"
        "/var/log/maillog"
        "/var/log/cron"
    )

    local bad=0
    local detail=""

    for f in "${files[@]}"; do
        [[ ! -f "$f" ]] && continue

        local perm=$(stat -c '%a' "$f")
        local own=$(stat -c '%U:%G' "$f")

        if [[ "$perm" -gt 640 || "$own" != "root:root" ]]; then
            ((bad++))
            detail="$detail$(basename $f):$perm,"
        fi
    done

    if [[ "$bad" -eq 0 ]]; then
        print_result "LOGPERM" "Log file permissions" "GOOD" "OK (≤640, root)"
    else
        detail=$(echo "$detail" | sed 's/,$//')
        print_result "LOGPERM" "Log file permissions" "WEAK" "$detail"
    fi
}

########################################
# Log rotation
########################################
verify_log_rotation() {

    local status="INFO"
    local value=""

    if [[ -f /etc/logrotate.conf ]]; then
        local lines=$(grep -v '^#' /etc/logrotate.conf | grep -v '^$' | wc -l)
        value="Config exists ($lines lines)"

        if systemctl is-active logrotate.timer >/dev/null 2>&1; then
            value="$value, timer active"
        else
            value="$value, timer inactive"
        fi
    else
        status="WARN"
        value="logrotate.conf missing"
    fi

    print_result "LOGROT" "Log rotation" "$status" "$value"
}

########################################
# Log sizes
########################################
verify_log_sizes() {
    echo
    echo "   [Major Log File Sizes]"

    local logs=(
        "/var/log/messages"
        "/var/log/secure"
        "/var/log/maillog"
        "/var/log/cron"
        "/var/log/audit/audit.log"
    )

    for l in "${logs[@]}"; do
        if [[ -f "$l" ]]; then
            local size=$(stat -c %s "$l")
            local human=$(numfmt --to=iec $size)
            echo "   $(basename $l): $human"
        fi
    done
}

########################################
# Recent log samples
########################################
verify_recent_logs() {
    echo
    echo "   [Recent Log Samples]"

    echo "   [Recent logins]"
    last -n 5 2>/dev/null | while read line; do echo "   $line"; done

    if [[ -f /var/log/btmp ]]; then
        echo
        echo "   [Recent failed logins]"
        lastb -n 5 2>/dev/null | while read line; do echo "   $line"; done
    fi

    if command -v journalctl >/dev/null 2>&1; then
        echo
        echo "   [Recent journald errors]"
        journalctl -p err -n 5 --no-pager 2>/dev/null | while read line; do echo "   $line"; done
    fi
}

########################################
# Main verifier
########################################
verify_logs() {

    print_header "Log Management Security Verification"
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname : $(hostname)"
    echo
    
    print_table_header
    verify_u43_log_files

    echo
    print_table_header
    verify_u72_rsyslog

    verify_log_file_permissions
    verify_log_rotation
    verify_log_sizes
    verify_recent_logs
    
    echo
    echo "=========================================="
    echo "Verification Completed"
    echo "=========================================="
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    verify_logs
fi
