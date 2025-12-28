#!/bin/bash
# Account Management Verification Module
# /opt/hardening/verify/verify_10_accounts.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
BOLD='\033[1m'

print_header() {
    echo
    echo "=========================================="
    echo "$1"
    echo "=========================================="
}

print_table_header() {
    printf "${BOLD}%-10s %-30s %-15s %-30s${NC}\n" "Item" "Description" "Status" "Current Value"
    printf "%s\n" "--------------------------------------------------------------------------------------------------------"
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
        "Info")    color="$NC" ;;   # or YELLOW if you prefer
        *)         color="$NC" ;;
    esac

    printf "%-10s %-30s ${color}%-15s${NC} %-30s\n" "$item" "$desc" "$status" "$value"
}

################ U-01 ################
verify_u01_ssh_root() {
    local cfg="/etc/ssh/sshd_config"
    local status="Weak"
    local value="Not configured"

    if [[ -f "$cfg" ]]; then
        value=$(grep -i '^[[:space:]]*PermitRootLogin' "$cfg" | tail -n1 | awk '{print $2}')
        [[ -z "$value" ]] && value="(default)"

        if [[ "$value" == "no" ]]; then
            status="Good"
        else
            status="Weak"
        fi
    else
        value="File not found"
        status="Warning"
    fi

    print_result "U-01" "Disable root SSH login" "$status" "PermitRootLogin $value"
}

################ U-02/U-46 ################
verify_u02_u46_pwquality() {
    local conf="/etc/security/pwquality.conf"
    local status="Weak"

    if [[ ! -f "$conf" ]]; then
        print_result "U-02/U-46" "Password complexity" "Warning" "pwquality.conf not found"
        return
    fi

    local minlen dcredit ucredit lcredit ocredit retry
    minlen=$(grep -E '^[[:space:]]*minlen' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    dcredit=$(grep -E '^[[:space:]]*dcredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    ucredit=$(grep -E '^[[:space:]]*ucredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    lcredit=$(grep -E '^[[:space:]]*lcredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    ocredit=$(grep -E '^[[:space:]]*ocredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    retry=$(grep -E '^[[:space:]]*retry' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)

    local value="minlen=$minlen,d/u/l/o=$dcredit/$ucredit/$lcredit/$ocredit,retry=$retry"

    if [[ "$minlen" == "8" && "$dcredit" == "-1" && "$ucredit" == "-1" && "$lcredit" == "-1" && "$ocredit" == "-1" && "$retry" == "3" ]]; then
        status="Good"
    else
        status="Weak"
    fi

    print_result "U-02/U-46" "Password complexity" "$status" "$value"
}

################ U-03 ################
verify_u03_faillock() {
    local conf="/etc/security/faillock.conf"
    local status="Weak"

    if [[ ! -f "$conf" ]]; then
        print_result "U-03" "Account lockout policy" "Warning" "faillock.conf not found"
        return
    fi

    local deny unlock interval root
    deny=$(grep -E '^[[:space:]]*deny' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    unlock=$(grep -E '^[[:space:]]*unlock_time' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    interval=$(grep -E '^[[:space:]]*fail_interval' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    root=$(grep -E '^[[:space:]]*even_deny_root' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)

    local value="deny=$deny,unlock=$unlock,interval=$interval,root=$root"

    if [[ "$deny" == "5" && "$unlock" == "120" && "$interval" == "120" && "$root" == "no" ]]; then
        status="Good"
    else
        status="Weak"
    fi

    print_result "U-03" "Account lockout policy" "$status" "$value"
}

################ U-04 ################
verify_u04_shadow() {
    local status="Weak"
    local value=""

    if [[ ! -f /etc/shadow ]]; then
        print_result "U-04" "Shadow passwords" "Weak" "/etc/shadow not found"
        return
    fi

    local non_x
    non_x=$(grep -v '^[^:]*:x:' /etc/passwd | grep -v '^[^:]*:\*:' | grep -v '^[^:]*:!:' | grep -v '^[^:]*:!!:' | wc -l)

    if [[ "$non_x" -eq 0 ]]; then
        status="Good"
        value="All accounts use shadow"
    else
        status="Weak"
        value="$non_x accounts without shadow"
    fi

    print_result "U-04" "Shadow passwords" "$status" "$value"
}

################ U-44 ################
verify_u44_uid0() {
    local count
    count=$(awk -F: '$3==0 && $1!="root"' /etc/passwd | wc -l)
    local status="Good"
    local value="Only root has UID=0"

    if [[ "$count" -gt 0 ]]; then
        status="Weak"
        local users
        users=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ',' | sed 's/,$//')
        value="$count accounts: $users"
    fi

    print_result "U-44" "UID 0 accounts" "$status" "$value"
}

################ U-45 ################
verify_u45_su() {
    local su_bin="/usr/bin/su"
    local pam_su="/etc/pam.d/su"
    local status="Weak"
    local value=""

    if [[ -f "$su_bin" ]]; then
        local su_perm pam_wheel
        su_perm=$(stat -c '%a %U:%G' "$su_bin")
        pam_wheel=$(grep -E 'pam_wheel\.so.*use_uid' "$pam_su" 2>/dev/null)

        if [[ "$su_perm" == "4750 root:wheel" ]] && [[ -n "$pam_wheel" ]]; then
            status="Good"
            value="$su_perm + pam_wheel"
        else
            status="Weak"
            value="$su_perm"
        fi
    else
        status="Warning"
        value="su binary not found"
    fi

    print_result "U-45" "Restrict su command" "$status" "$value"
}

################ U-46/U-47/U-48 ################
verify_u46_u47_u48_login_defs() {
    local conf="/etc/login.defs"
    local status="Weak"

    if [[ ! -f "$conf" ]]; then
        print_result "U-46~48" "Password aging policy" "Warning" "login.defs not found"
        return
    fi

    local minlen maxdays mindays warnage
    minlen=$(grep -E '^[[:space:]]*PASS_MIN_LEN' "$conf" | tail -n1 | awk '{print $2}')
    maxdays=$(grep -E '^[[:space:]]*PASS_MAX_DAYS' "$conf" | tail -n1 | awk '{print $2}')
    mindays=$(grep -E '^[[:space:]]*PASS_MIN_DAYS' "$conf" | tail -n1 | awk '{print $2}')
    warnage=$(grep -E '^[[:space:]]*PASS_WARN_AGE' "$conf" | tail -n1 | awk '{print $2}')

    local value="len=$minlen,max=$maxdays,min=$mindays,warn=$warnage"

    if [[ "$minlen" == "8" && "$maxdays" == "90" && "$mindays" == "1" && "$warnage" == "7" ]]; then
        status="Good"
    else
        status="Weak"
    fi

    print_result "U-46~48" "Password aging policy" "$status" "$value"
}

################ U-49/U-50/U-51/U-52 ################
verify_u49_u50_u51_u52_accounts() {
    # U-49: root group members
    local root_members
    root_members=$(getent group root | cut -d: -f4)
    [[ -z "$root_members" ]] && root_members="root only"
    print_result "U-49" "root group members" "Info" "$root_members"

    # U-50: Duplicate UID
    local dup_count
    dup_count=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | wc -l)
    if [[ "$dup_count" -eq 0 ]]; then
        print_result "U-50" "Duplicate UID" "Good" "No duplicates"
    else
        print_result "U-50" "Duplicate UID" "Weak" "$dup_count duplicate values"
    fi

    # U-51: Non-existent GID
    local nogid_count=0
    while IFS=: read -r user x uid gid rest; do
        getent group "$gid" >/dev/null 2>&1 || ((nogid_count++))
    done < /etc/passwd

    if [[ "$nogid_count" -eq 0 ]]; then
        print_result "U-51" "GID existence" "Good" "All GIDs exist"
    else
        print_result "U-51" "GID existence" "Weak" "$nogid_count GIDs not found"
    fi
}

################ U-53 ################
verify_u53_system_shells() {
    local count
    count=$(awk -F: '$1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $3<1000 && $7 ~ /(bash|sh)$/ && $7 !~ /(nologin|false)/ {print $1}' /etc/passwd | wc -l)

    local status="Good"
    local value="All system accounts use nologin/false"

    if [[ "$count" -gt 0 ]]; then
        status="Weak"
        local users
        users=$(awk -F: '$1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $3<1000 && $7 ~ /(bash|sh)$/ && $7 !~ /(nologin|false)/ {print $1}' /etc/passwd | tr '\n' ',' | sed 's/,$//')
        value="$count accounts: $users"
    fi

    print_result "U-53" "System account shells" "$status" "$value"
}

################ U-54 ################
verify_u54_tmout() {
    local f="/etc/profile.d/session_timeout.sh"
    local status="Weak"
    local value="No TMOUT configured"

    if [[ -f "$f" ]]; then
        local tmout
        tmout=$(grep 'TMOUT' "$f" | grep -v '^#' | head -n1 | awk -F= '{print $2}')
        value="TMOUT=$tmout"

        if [[ "$tmout" == "600" ]]; then
            status="Good"
        else
            status="Weak"
        fi
    fi

    print_result "U-54" "Session timeout" "$status" "$value"
}

################ Main verification ################
verify_accounts() {
    local report="$VERIFY_REPORT_DIR/01_accounts_verify.txt"

    {
        print_header "Account Security Verification Report"
        echo "Generated at: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Hostname   : $(hostname)"
        echo

        # *** Single table header ***
        print_table_header

        # SSH and password-related policies
        verify_u01_ssh_root
        verify_u02_u46_pwquality
        verify_u03_faillock
        verify_u04_shadow

        # Account management
        verify_u44_uid0
        verify_u45_su
        verify_u46_u47_u48_login_defs

        # Account/group checks
        verify_u49_u50_u51_u52_accounts
        verify_u53_system_shells
        verify_u54_tmout

        echo
        echo "=========================================="
        echo "Verification complete"
        echo "=========================================="

    } | tee "$report"

    log "Account verification completed: $report"
}

# When executed directly
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    VERIFY_REPORT_DIR="/root/hardening_verify_$(date +%F_%H%M%S)"
    mkdir -p "$VERIFY_REPORT_DIR"
    verify_accounts
fi
