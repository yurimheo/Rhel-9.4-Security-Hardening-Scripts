#!/bin/bash
# Comprehensive Security Verification Script for RHEL 9.4
# Displays all U items in guide order with PASS/FAIL status

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'
BOLD='\033[1m'

# Result counters
PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
INFO_COUNT=0

print_section_header() {
    echo
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}${BLUE}  $1${NC}"
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

print_table_header() {
    printf "${BOLD}%-8s %-8s %-55s %-10s %-45s${NC}\n" \
        "Code" "Risk" "Description" "Status" "Details"
    printf "%s\n" "──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────"
}

print_result() {
    local code="$1"
    local risk="$2"
    local desc="$3"
    local status="$4"
    local detail="$5"
    
    local status_color=""
    local status_icon=""
    
    case "$status" in
        "PASS")
            status_color="$GREEN"
            status_icon="✓"
            ((PASS_COUNT++))
            ;;
        "FAIL")
            status_color="$RED"
            status_icon="✗"
            ((FAIL_COUNT++))
            ;;
        "WARN")
            status_color="$YELLOW"
            status_icon="⚠"
            ((WARN_COUNT++))
            ;;
        "INFO")
            status_color="$BLUE"
            status_icon="ℹ"
            ((INFO_COUNT++))
            ;;
        *)
            status_color="$NC"
            status_icon="?"
            ;;
    esac
    
    printf "%-8s %-8s %-55s ${status_color}%-10s${NC} %-45s\n" \
        "$code" "$risk" "$desc" "${status_icon} ${status}" "$detail"
}

###############################################################################
# ACCOUNT MANAGEMENT VERIFICATION
###############################################################################

verify_u01() {
    local cfg="/etc/ssh/sshd_config"
    if [[ -f "$cfg" ]]; then
        local value=$(grep -i '^PermitRootLogin' "$cfg" | awk '{print $2}')
        if [[ "$value" == "no" ]]; then
            print_result "U-01" "High" "Restrict root remote login" "PASS" "PermitRootLogin no"
        else
            print_result "U-01" "High" "Restrict root remote login" "FAIL" "PermitRootLogin ${value:-yes(default)}"
        fi
    else
        print_result "U-01" "High" "Restrict root remote login" "WARN" "sshd_config not found"
    fi
}

verify_u02() {
    local conf="/etc/security/pwquality.conf"
    if [[ ! -f "$conf" ]]; then
        print_result "U-02" "High" "Password complexity policy" "FAIL" "pwquality.conf not found"
        return
    fi
    
    local minlen=$(grep -E '^minlen' "$conf" | awk -F= '{print $2}' | xargs)
    local dcredit=$(grep -E '^dcredit' "$conf" | awk -F= '{print $2}' | xargs)
    local ucredit=$(grep -E '^ucredit' "$conf" | awk -F= '{print $2}' | xargs)
    local lcredit=$(grep -E '^lcredit' "$conf" | awk -F= '{print $2}' | xargs)
    local ocredit=$(grep -E '^ocredit' "$conf" | awk -F= '{print $2}' | xargs)
    
    if [[ "$minlen" == "8" && "$dcredit" == "-1" && "$ucredit" == "-1" && "$lcredit" == "-1" && "$ocredit" == "-1" ]]; then
        print_result "U-02" "High" "Password complexity policy" "PASS" "minlen=8, all credits=-1"
    else
        print_result "U-02" "High" "Password complexity policy" "FAIL" "minlen=$minlen,d/u/l/o=$dcredit/$ucredit/$lcredit/$ocredit"
    fi
}

verify_u03() {
    local conf="/etc/security/faillock.conf"
    if [[ ! -f "$conf" ]]; then
        print_result "U-03" "High" "Account lockout threshold" "FAIL" "faillock.conf not found"
        return
    fi
    
    local deny=$(grep -E '^deny' "$conf" | awk -F= '{print $2}' | xargs)
    local unlock=$(grep -E '^unlock_time' "$conf" | awk -F= '{print $2}' | xargs)
    
    if [[ "$deny" == "5" && "$unlock" == "120" ]]; then
        print_result "U-03" "High" "Account lockout threshold" "PASS" "deny=5, unlock=120s"
    else
        print_result "U-03" "High" "Account lockout threshold" "FAIL" "deny=$deny, unlock=$unlock"
    fi
}

verify_u04() {
    if [[ ! -f /etc/shadow ]]; then
        print_result "U-04" "High" "Password file protection (shadow)" "FAIL" "/etc/shadow not found"
        return
    fi
    
    local non_x=$(grep -v '^[^:]*:x:' /etc/passwd | grep -v '^[^:]*:\*:' | grep -v '^[^:]*:!:' | grep -v '^[^:]*:!!:' | wc -l)
    
    if [[ "$non_x" -eq 0 ]]; then
        print_result "U-04" "High" "Password file protection (shadow)" "PASS" "All accounts use shadow"
    else
        print_result "U-04" "High" "Password file protection (shadow)" "FAIL" "$non_x accounts without shadow"
    fi
}

verify_u44() {
    local count=$(awk -F: '$3==0 && $1!="root"' /etc/passwd | wc -l)
    
    if [[ "$count" -eq 0 ]]; then
        print_result "U-44" "Med" "Prohibit UID 0 except root" "PASS" "Only root has UID=0"
    else
        local users=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ',' | sed 's/,$//')
        print_result "U-44" "Med" "Prohibit UID 0 except root" "FAIL" "$count accounts: $users"
    fi
}

verify_u45() {
    local su_bin="/usr/bin/su"
    local pam_su="/etc/pam.d/su"
    
    if [[ ! -f "$su_bin" ]]; then
        print_result "U-45" "Low" "Restrict su command" "WARN" "su binary not found"
        return
    fi
    
    local su_perm=$(stat -c '%a %U:%G' "$su_bin")
    local pam_wheel=$(grep -E 'pam_wheel\.so.*use_uid' "$pam_su" 2>/dev/null)
    
    if [[ "$su_perm" == "4750 root:wheel" ]] && [[ -n "$pam_wheel" ]]; then
        print_result "U-45" "Low" "Restrict su command" "PASS" "4750 root:wheel + pam_wheel"
    else
        print_result "U-45" "Low" "Restrict su command" "FAIL" "Perm: $su_perm, PAM: ${pam_wheel:+OK}"
    fi
}

verify_u46() {
    local conf="/etc/login.defs"
    if [[ ! -f "$conf" ]]; then
        print_result "U-46" "Med" "Password minimum length" "FAIL" "login.defs not found"
        return
    fi
    
    local minlen=$(grep -E '^PASS_MIN_LEN' "$conf" | awk '{print $2}')
    
    if [[ "$minlen" -ge 8 ]]; then
        print_result "U-46" "Med" "Password minimum length" "PASS" "PASS_MIN_LEN=$minlen"
    else
        print_result "U-46" "Med" "Password minimum length" "FAIL" "PASS_MIN_LEN=${minlen:-not set}"
    fi
}

verify_u47() {
    local conf="/etc/login.defs"
    if [[ ! -f "$conf" ]]; then
        print_result "U-47" "Med" "Password maximum age" "FAIL" "login.defs not found"
        return
    fi
    
    local maxdays=$(grep -E '^PASS_MAX_DAYS' "$conf" | awk '{print $2}')
    
    if [[ "$maxdays" == "90" ]]; then
        print_result "U-47" "Med" "Password maximum age" "PASS" "PASS_MAX_DAYS=90"
    else
        print_result "U-47" "Med" "Password maximum age" "FAIL" "PASS_MAX_DAYS=${maxdays:-not set}"
    fi
}

verify_u48() {
    local conf="/etc/login.defs"
    if [[ ! -f "$conf" ]]; then
        print_result "U-48" "Med" "Password minimum age" "FAIL" "login.defs not found"
        return
    fi
    
    local mindays=$(grep -E '^PASS_MIN_DAYS' "$conf" | awk '{print $2}')
    
    if [[ "$mindays" == "1" ]]; then
        print_result "U-48" "Med" "Password minimum age" "PASS" "PASS_MIN_DAYS=1"
    else
        print_result "U-48" "Med" "Password minimum age" "FAIL" "PASS_MIN_DAYS=${mindays:-not set}"
    fi
}

verify_u49() {
    print_result "U-49" "Low" "Remove unnecessary accounts" "INFO" "Manual review required"
}

verify_u50() {
    local root_members=$(getent group root | cut -d: -f4)
    [[ -z "$root_members" ]] && root_members="(none)"
    
    if [[ "$root_members" == "(none)" ]] || [[ "$root_members" == "root" ]]; then
        print_result "U-50" "Low" "Minimize admin group members" "PASS" "root group: ${root_members}"
    else
        print_result "U-50" "Low" "Minimize admin group members" "INFO" "root group: $root_members"
    fi
}

verify_u51() {
    local nogid_count=0
    while IFS=: read -r user x uid gid rest; do
        getent group "$gid" >/dev/null 2>&1 || ((nogid_count++))
    done < /etc/passwd
    
    if [[ "$nogid_count" -eq 0 ]]; then
        print_result "U-51" "Low" "Prohibit non-existent GID" "PASS" "All GIDs exist"
    else
        print_result "U-51" "Low" "Prohibit non-existent GID" "FAIL" "$nogid_count accounts with invalid GID"
    fi
}

verify_u52() {
    local dup_count=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | wc -l)
    
    if [[ "$dup_count" -eq 0 ]]; then
        print_result "U-52" "Med" "Prohibit duplicate UID" "PASS" "No duplicate UIDs"
    else
        print_result "U-52" "Med" "Prohibit duplicate UID" "FAIL" "$dup_count duplicate UID values"
    fi
}

verify_u53() {
    local count=$(awk -F: '$1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $3<1000 && $7 ~ /(bash|sh)$/ && $7 !~ /(nologin|false)/ {print $1}' /etc/passwd | wc -l)
    
    if [[ "$count" -eq 0 ]]; then
        print_result "U-53" "Low" "Check user shell" "PASS" "All system accounts use nologin/false"
    else
        local users=$(awk -F: '$1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $3<1000 && $7 ~ /(bash|sh)$/ && $7 !~ /(nologin|false)/ {print $1}' /etc/passwd | tr '\n' ',' | sed 's/,$//')
        print_result "U-53" "Low" "Check user shell" "FAIL" "$count accounts: $users"
    fi
}

verify_u54() {
    local f="/etc/profile.d/session_timeout.sh"
    
    if [[ -f "$f" ]]; then
        local tmout=$(grep 'TMOUT' "$f" | grep -v '^#' | awk -F= '{print $2}')
        if [[ "$tmout" == "600" ]]; then
            print_result "U-54" "Low" "Session timeout setting" "PASS" "TMOUT=600"
        else
            print_result "U-54" "Low" "Session timeout setting" "FAIL" "TMOUT=${tmout:-not set}"
        fi
    else
        print_result "U-54" "Low" "Session timeout setting" "FAIL" "session_timeout.sh not found"
    fi
}

###############################################################################
# FILE AND DIRECTORY MANAGEMENT VERIFICATION
###############################################################################

verify_u05() {
    local root_home=$(getent passwd root | cut -d: -f6)
    
    if [[ -d "$root_home" ]]; then
        local perm=$(stat -c '%a %U:%G' "$root_home")
        if [[ "$perm" == "700 root:root" ]] || [[ "$perm" == "750 root:root" ]]; then
            print_result "U-05" "High" "root home directory permissions" "PASS" "$perm"
        else
            print_result "U-05" "High" "root home directory permissions" "FAIL" "$perm (expected: 700 root:root)"
        fi
    else
        print_result "U-05" "High" "root home directory permissions" "WARN" "root home not found"
    fi
}

verify_u06() {
    print_result "U-06" "High" "File and directory ownership" "INFO" "Manual review required"
}

verify_u07() {
    if [[ -f /etc/passwd ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/passwd)
        if [[ "$perm" == "644 root:root" ]]; then
            print_result "U-07" "High" "/etc/passwd permissions" "PASS" "644 root:root"
        else
            print_result "U-07" "High" "/etc/passwd permissions" "FAIL" "$perm (expected: 644 root:root)"
        fi
    else
        print_result "U-07" "High" "/etc/passwd permissions" "FAIL" "/etc/passwd not found"
    fi
}

verify_u08() {
    if [[ -f /etc/shadow ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/shadow)
        if [[ "$perm" == "400 root:root" ]] || [[ "$perm" == "000 root:root" ]]; then
            print_result "U-08" "High" "/etc/shadow permissions" "PASS" "$perm"
        else
            print_result "U-08" "High" "/etc/shadow permissions" "FAIL" "$perm (expected: 400 root:root)"
        fi
    else
        print_result "U-08" "High" "/etc/shadow permissions" "FAIL" "/etc/shadow not found"
    fi
}

verify_u09() {
    if [[ -f /etc/hosts ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/hosts)
        if [[ "$perm" == "600 root:root" ]] || [[ "$perm" == "644 root:root" ]]; then
            print_result "U-09" "High" "/etc/hosts permissions" "PASS" "$perm"
        else
            print_result "U-09" "High" "/etc/hosts permissions" "FAIL" "$perm (expected: 600 root:root)"
        fi
    else
        print_result "U-09" "High" "/etc/hosts permissions" "WARN" "/etc/hosts not found"
    fi
}

verify_u10() {
    local files=("/etc/inetd.conf" "/etc/xinetd.conf")
    local found=0
    
    for f in "${files[@]}"; do
        if [[ -f "$f" ]]; then
            found=1
            local perm=$(stat -c '%a %U:%G' "$f")
            if [[ "$perm" == "600 root:root" ]]; then
                print_result "U-10" "High" "/etc/(x)inetd.conf permissions" "PASS" "$f: $perm"
            else
                print_result "U-10" "High" "/etc/(x)inetd.conf permissions" "FAIL" "$f: $perm"
            fi
            return
        fi
    done
    
    if [[ "$found" -eq 0 ]]; then
        print_result "U-10" "High" "/etc/(x)inetd.conf permissions" "INFO" "Files not present (OK for systemd)"
    fi
}

verify_u11() {
    local conf="/etc/rsyslog.conf"
    
    if [[ -f "$conf" ]]; then
        local perm=$(stat -c '%a %U:%G' "$conf")
        local perm_num=$(stat -c '%a' "$conf")
        if [[ "$perm_num" -le 640 ]] && [[ "$perm" =~ root:root ]]; then
            print_result "U-11" "High" "/etc/syslog.conf permissions" "PASS" "$perm"
        else
            print_result "U-11" "High" "/etc/syslog.conf permissions" "FAIL" "$perm (expected: ≤640 root)"
        fi
    else
        print_result "U-11" "High" "/etc/syslog.conf permissions" "WARN" "rsyslog.conf not found"
    fi
}

verify_u12() {
    if [[ -f /etc/services ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/services)
        local perm_num=$(stat -c '%a' /etc/services)
        if [[ "$perm_num" -le 644 ]] && [[ "$perm" =~ root:root ]]; then
            print_result "U-12" "High" "/etc/services permissions" "PASS" "$perm"
        else
            print_result "U-12" "High" "/etc/services permissions" "FAIL" "$perm (expected: ≤644 root)"
        fi
    else
        print_result "U-12" "High" "/etc/services permissions" "WARN" "/etc/services not found"
    fi
}

verify_u13() {
    print_result "U-13" "High" "SUID/SGID/Sticky bit files" "INFO" "Manual review required"
}

verify_u14() {
    print_result "U-14" "High" "User/system startup file permissions" "INFO" "Manual review required"
}

verify_u15() {
    print_result "U-15" "High" "World writable files" "INFO" "Manual review required"
}

verify_u16() {
    print_result "U-16" "High" "Device files in /dev" "INFO" "Manual review required"
}

verify_u17() {
    local files=("/etc/hosts.equiv" "/.rhosts")
    local found=""
    
    for f in "${files[@]}"; do
        if [[ -f "$f" ]]; then
            found="${found}${f},"
        fi
    done
    
    if [[ -z "$found" ]]; then
        print_result "U-17" "High" "Disable hosts.equiv/.rhosts" "PASS" "Files not present"
    else
        found=$(echo "$found" | sed 's/,$//')
        print_result "U-17" "High" "Disable hosts.equiv/.rhosts" "FAIL" "Found: $found"
    fi
}

verify_u18() {
    local status="INFO"
    local value=""
    
    if [[ -f /etc/hosts.deny ]]; then
        local deny_lines=$(grep -v '^#' /etc/hosts.deny | grep -v '^$' | wc -l)
        value="hosts.deny: ${deny_lines} rules"
    else
        value="hosts.deny: not present"
    fi
    
    if command -v firewall-cmd >/dev/null 2>&1; then
        local fw_state=$(firewall-cmd --state 2>/dev/null || echo "inactive")
        value="${value}, firewalld: ${fw_state}"
    fi
    
    print_result "U-18" "High" "Access IP and port restriction" "$status" "$value"
}

verify_u55() {
    if [[ -f /etc/hosts.lpd ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/hosts.lpd)
        if [[ "$perm" == "600 root:root" ]]; then
            print_result "U-55" "Low" "hosts.lpd file permissions" "PASS" "600 root:root"
        else
            print_result "U-55" "Low" "hosts.lpd file permissions" "FAIL" "$perm (expected: 600 root:root)"
        fi
    else
        print_result "U-55" "Low" "hosts.lpd file permissions" "PASS" "File not present (OK)"
    fi
}

verify_u56() {
    local conf="/etc/profile"
    
    if [[ -f "$conf" ]]; then
        if grep -q '^umask 022' "$conf" || grep -q '^umask 022' /etc/profile.d/*.sh 2>/dev/null; then
            print_result "U-56" "Med" "UMASK setting" "PASS" "umask 022"
        else
            print_result "U-56" "Med" "UMASK setting" "FAIL" "umask 022 not found"
        fi
    else
        print_result "U-56" "Med" "UMASK setting" "WARN" "/etc/profile not found"
    fi
}

verify_u57() {
    local bad_count=0
    
    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ "$home" == "/" || -z "$home" ]] && continue
        [[ ! -d "$home" ]] && continue
        
        local info=$(stat -c '%a %U:%G' "$home")
        local perms=$(echo "$info" | awk '{print $1}')
        local owner=$(echo "$info" | awk '{print $2}')
        
        if [[ "$owner" != "$user:$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
            ((bad_count++))
        fi
    done < /etc/passwd
    
    if [[ "$bad_count" -eq 0 ]]; then
        print_result "U-57" "Med" "Home directory ownership/permissions" "PASS" "All proper"
    else
        print_result "U-57" "Med" "Home directory ownership/permissions" "FAIL" "$bad_count homes need adjustment"
    fi
}

verify_u58() {
    local nohome_count=0
    
    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ "$home" == "/" || -z "$home" ]] && continue
        
        if [[ ! -d "$home" ]]; then
            ((nohome_count++))
        fi
    done < /etc/passwd
    
    if [[ "$nohome_count" -eq 0 ]]; then
        print_result "U-58" "Med" "Home directory existence" "PASS" "All homes exist"
    else
        print_result "U-58" "Med" "Home directory existence" "FAIL" "$nohome_count accounts without home"
    fi
}

verify_u59() {
    print_result "U-59" "Low" "Hidden files and directories" "INFO" "Manual review required"
}

###############################################################################
# SERVICE MANAGEMENT VERIFICATION
###############################################################################

verify_u19() {
    local status="PASS"
    local value="Service not running"
    
    if ps -ef | grep -v grep | grep -q finger; then
        status="FAIL"
        value="finger process running"
    fi
    
    if [[ -f /etc/inetd.conf ]] && grep -v '^#' /etc/inetd.conf | grep -q finger; then
        status="FAIL"
        value="Enabled in inetd.conf"
    fi
    
    print_result "U-19" "High" "Disable Finger service" "$status" "$value"
}

verify_u20() {
    local status="PASS"
    local value="FTP not in use"
    
    local ftp_proc=$(ps -ef | egrep 'vsftpd|proftpd' | egrep -v grep | wc -l)
    
    if [[ "$ftp_proc" -gt 0 ]]; then
        local vsftpd_conf=""
        [[ -f /etc/vsftpd/vsftpd.conf ]] && vsftpd_conf="/etc/vsftpd/vsftpd.conf"
        [[ -f /etc/vsftpd.conf ]] && vsftpd_conf="/etc/vsftpd.conf"
        
        if [[ -n "$vsftpd_conf" ]]; then
            local anon=$(grep '^anonymous_enable' "$vsftpd_conf" | tail -1)
            if echo "$anon" | grep -qi "=NO"; then
                status="PASS"
                value="Anonymous FTP disabled"
            else
                status="FAIL"
                value="Anonymous FTP allowed"
            fi
        else
            status="WARN"
            value="FTP running, config not checked"
        fi
    fi
    
    print_result "U-20" "High" "Disable Anonymous FTP" "$status" "$value"
}

verify_u21() {
    local services=("rsh" "rlogin" "rexec")
    local found=""
    local status="PASS"
    
    for svc in "${services[@]}"; do
        if ps -ef | grep -v grep | grep -q "$svc"; then
            found="${found}${svc},"
            status="FAIL"
        fi
    done
    
    [[ -z "$found" ]] && found="None"
    [[ "$found" != "None" ]] && found=$(echo "$found" | sed 's/,$//')
    
    print_result "U-21" "High" "Disable r-commands service" "$status" "$found"
}

verify_u22() {
    local cron_files=("/etc/crontab" "/etc/cron.allow" "/etc/cron.deny")
    local bad_count=0
    
    for f in "${cron_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm=$(stat -c '%a' "$f")
        local owner=$(stat -c '%U:%G' "$f")
        
        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((bad_count++))
        fi
    done
    
    if [[ "$bad_count" -eq 0 ]]; then
        print_result "U-22" "High" "cron file permissions" "PASS" "All proper"
    else
        print_result "U-22" "High" "cron file permissions" "FAIL" "$bad_count files need adjustment"
    fi
}

verify_u23() {
    local services=("echo" "discard" "daytime" "chargen")
    local found=""
    local status="PASS"
    
    # Check xinetd/inetd configuration first
    local xinetd_echo=0
    if [[ -d /etc/xinetd.d ]]; then
        for svc in "${services[@]}"; do
            if [[ -f "/etc/xinetd.d/$svc" ]]; then
                if grep -q 'disable.*=.*no' "/etc/xinetd.d/$svc" 2>/dev/null; then
                    found="${found}${svc}(xinetd),"
                    status="FAIL"
                    xinetd_echo=1
                fi
            fi
        done
    fi
    
    # Check inetd.conf
    if [[ -f /etc/inetd.conf ]]; then
        for svc in "${services[@]}"; do
            if grep -v '^#' /etc/inetd.conf | grep -qw "$svc"; then
                found="${found}${svc}(inetd),"
                status="FAIL"
            fi
        done
    fi
    
    # Only check processes if xinetd/inetd services are enabled
    # Avoid false positives from shell echo commands
    if [[ "$xinetd_echo" -eq 0 ]]; then
        for svc in "${services[@]}"; do
            # More specific process check - avoid shell commands
            if ps -ef | grep -v grep | grep -w "in\.${svc}d\|${svc}d" | grep -v bash | grep -v sh; then
                found="${found}${svc}(proc),"
                status="FAIL"
            fi
        done
    fi
    
    [[ -z "$found" ]] && found="None"
    [[ "$found" != "None" ]] && found=$(echo "$found" | sed 's/,$//')
    
    print_result "U-23" "High" "Disable DoS vulnerable services" "$status" "$found"
}

verify_u24() {
    local nfs_running=$(systemctl is-active nfs-server 2>/dev/null || echo "inactive")
    
    if [[ "$nfs_running" == "inactive" ]]; then
        print_result "U-24" "High" "Disable NFS service" "PASS" "NFS not running"
    else
        print_result "U-24" "High" "Disable NFS service" "INFO" "NFS running (may be required)"
    fi
}

verify_u25() {
    if [[ -f /etc/exports ]]; then
        if grep -v '^#' /etc/exports | grep -q '\*'; then
            print_result "U-25" "High" "NFS access control" "FAIL" "Export to everyone (*)"
        elif grep -v '^#' /etc/exports | grep -q 'no_root_squash'; then
            print_result "U-25" "High" "NFS access control" "FAIL" "no_root_squash in use"
        else
            print_result "U-25" "High" "NFS access control" "PASS" "NFS configured safely"
        fi
    else
        print_result "U-25" "High" "NFS access control" "PASS" "/etc/exports not present"
    fi
}

verify_u26() {
    local autofs_proc=$(ps -ef | grep -v grep | grep -E 'automount|autofs' | wc -l)
    
    if [[ "$autofs_proc" -eq 0 ]]; then
        print_result "U-26" "High" "Remove automountd" "PASS" "automountd not running"
    else
        print_result "U-26" "High" "Remove automountd" "FAIL" "automountd is running"
    fi
}

verify_u27() {
    local rpc_proc=$(ps -ef | egrep 'rpcbind|portmap' | egrep -v grep | wc -l)
    
    if [[ "$rpc_proc" -eq 0 ]]; then
        print_result "U-27" "High" "Check RPC service" "PASS" "RPC not running"
    else
        print_result "U-27" "High" "Check RPC service" "INFO" "$rpc_proc processes (may be required)"
    fi
}

verify_u28() {
    local nis_proc=$(ps -ef | egrep 'ypserv|ypbind' | egrep -v grep | wc -l)
    
    if [[ "$nis_proc" -eq 0 ]]; then
        print_result "U-28" "High" "Check NIS/NIS+" "PASS" "NIS not running"
    else
        print_result "U-28" "High" "Check NIS/NIS+" "FAIL" "$nis_proc processes running"
    fi
}

verify_u29() {
    local services=("tftp" "talk" "ntalk")
    local found=""
    local status="PASS"
    
    for svc in "${services[@]}"; do
        if ps -ef | grep -v grep | grep -q "$svc"; then
            found="${found}${svc},"
            status="FAIL"
        fi
    done
    
    [[ -z "$found" ]] && found="None"
    [[ "$found" != "None" ]] && found=$(echo "$found" | sed 's/,$//')
    
    print_result "U-29" "High" "Disable tftp, talk service" "$status" "$found"
}

verify_u30() {
    local mta_proc=$(ps -ef | egrep 'sendmail|postfix' | egrep -v grep | wc -l)
    
    if [[ "$mta_proc" -eq 0 ]]; then
        print_result "U-30" "High" "Check Sendmail version" "PASS" "Sendmail not in use"
    else
        print_result "U-30" "High" "Check Sendmail version" "INFO" "MTA running (verify version manually)"
    fi
}

verify_u31() {
    if [[ -f /etc/mail/sendmail.cf ]]; then
        if grep -v '^#' /etc/mail/sendmail.cf | grep -q 'Relaying denied'; then
            print_result "U-31" "High" "Restrict spam mail relay" "PASS" "Relay restriction configured"
        else
            print_result "U-31" "High" "Restrict spam mail relay" "FAIL" "Relay restriction not found"
        fi
    else
        print_result "U-31" "High" "Restrict spam mail relay" "PASS" "sendmail.cf not present"
    fi
}

verify_u32() {
    if [[ -f /etc/mail/sendmail.cf ]]; then
        if grep -v '^#' /etc/mail/sendmail.cf | grep 'PrivacyOptions' | grep -q 'restrictqrun'; then
            print_result "U-32" "High" "Prevent user Sendmail execution" "PASS" "restrictqrun configured"
        else
            print_result "U-32" "High" "Prevent user Sendmail execution" "FAIL" "restrictqrun not found"
        fi
    else
        print_result "U-32" "High" "Prevent user Sendmail execution" "PASS" "sendmail.cf not present"
    fi
}

verify_u33() {
    local dns_proc=$(ps -ef | grep -v grep | grep named | wc -l)
    
    if [[ "$dns_proc" -eq 0 ]]; then
        print_result "U-33" "High" "DNS security version patch" "PASS" "DNS not in use"
    else
        print_result "U-33" "High" "DNS security version patch" "INFO" "DNS running (verify version manually)"
    fi
}

verify_u34() {
    if [[ -f /etc/named.conf ]]; then
        if grep -v '^#' /etc/named.conf | grep -q 'allow-transfer.*any'; then
            print_result "U-34" "High" "DNS Zone Transfer setting" "FAIL" "Zone transfer open to any"
        else
            print_result "U-34" "High" "DNS Zone Transfer setting" "PASS" "Zone transfer restricted"
        fi
    else
        print_result "U-34" "High" "DNS Zone Transfer setting" "PASS" "named.conf not present"
    fi
}

verify_u60() {
    local ssh_proc=$(ps -ef | grep -v grep | grep sshd | wc -l)
    
    if [[ "$ssh_proc" -gt 0 ]]; then
        print_result "U-60" "Med" "Allow SSH remote access" "PASS" "SSH service running"
    else
        print_result "U-60" "Med" "Allow SSH remote access" "WARN" "SSH not running"
    fi
}

verify_u61() {
    local ftp_proc=$(ps -ef | egrep 'vsftpd|proftpd' | egrep -v grep | wc -l)
    
    if [[ "$ftp_proc" -eq 0 ]]; then
        print_result "U-61" "Low" "Check FTP service" "PASS" "FTP not running"
    else
        print_result "U-61" "Low" "Check FTP service" "INFO" "FTP running (verify configuration)"
    fi
}

verify_u62() {
    if getent passwd ftp >/dev/null 2>&1; then
        local ftp_shell=$(getent passwd ftp | cut -d: -f7)
        if [[ "$ftp_shell" == "/bin/false" ]] || [[ "$ftp_shell" == "/sbin/nologin" ]]; then
            print_result "U-62" "Med" "FTP account shell restriction" "PASS" "ftp: $ftp_shell"
        else
            print_result "U-62" "Med" "FTP account shell restriction" "FAIL" "ftp: $ftp_shell"
        fi
    else
        print_result "U-62" "Med" "FTP account shell restriction" "PASS" "ftp account not present"
    fi
}

verify_u63() {
    local ftp_files=("/etc/ftpusers" "/etc/vsftpd/ftpusers" "/etc/vsftpd/user_list")
    local bad_count=0
    
    for f in "${ftp_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm=$(stat -c '%a' "$f")
        local owner=$(stat -c '%U:%G' "$f")
        
        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((bad_count++))
        fi
    done
    
    if [[ "$bad_count" -eq 0 ]]; then
        print_result "U-63" "Low" "FTPusers file permissions" "PASS" "All proper"
    else
        print_result "U-63" "Low" "FTPusers file permissions" "FAIL" "$bad_count files need adjustment"
    fi
}

verify_u64() {
    local ftp_files=("/etc/ftpusers" "/etc/vsftpd/ftpusers" "/etc/vsftpd/user_list")
    local root_blocked=0
    local total_files=0
    
    for f in "${ftp_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        ((total_files++))
        if grep -q '^root$' "$f" 2>/dev/null; then
            ((root_blocked++))
        fi
    done
    
    if [[ "$total_files" -eq 0 ]]; then
        print_result "U-64" "Med" "FTPusers file configuration" "PASS" "No FTP config files (OK)"
    elif [[ "$root_blocked" -gt 0 ]]; then
        print_result "U-64" "Med" "FTPusers file configuration" "PASS" "root FTP access blocked"
    else
        print_result "U-64" "Med" "FTPusers file configuration" "FAIL" "root not in ftpusers"
    fi
}

verify_u65() {
    local at_files=("/etc/at.allow" "/etc/at.deny")
    local bad_count=0
    
    for f in "${at_files[@]}"; do
        [[ ! -f "$f" ]] && continue
        local perm=$(stat -c '%a' "$f")
        local owner=$(stat -c '%U:%G' "$f")
        
        if [[ "$owner" != "root:root" ]] || [[ "$perm" -gt 640 ]]; then
            ((bad_count++))
        fi
    done
    
    if [[ "$bad_count" -eq 0 ]]; then
        print_result "U-65" "Med" "at file permissions" "PASS" "All proper"
    else
        print_result "U-65" "Med" "at file permissions" "FAIL" "$bad_count files need adjustment"
    fi
}

verify_u66() {
    local snmp_proc=$(ps -ef | grep -v grep | grep snmpd | wc -l)
    
    if [[ "$snmp_proc" -eq 0 ]]; then
        print_result "U-66" "Med" "Check SNMP service operation" "PASS" "SNMP not running"
    else
        print_result "U-66" "Med" "Check SNMP service operation" "INFO" "SNMP running (verify necessity)"
    fi
}

verify_u67() {
    if [[ -f /etc/snmp/snmpd.conf ]]; then
        if grep -v '^#' /etc/snmp/snmpd.conf | grep -qE 'public|private'; then
            print_result "U-67" "Med" "SNMP community string complexity" "FAIL" "Default community string found"
        else
            print_result "U-67" "Med" "SNMP community string complexity" "PASS" "No default community string"
        fi
    else
        print_result "U-67" "Med" "SNMP community string complexity" "PASS" "snmpd.conf not present"
    fi
}

verify_u68() {
    local banner_files=("/etc/motd" "/etc/issue.net")
    local missing=""
    local status="PASS"
    
    for f in "${banner_files[@]}"; do
        if [[ ! -f "$f" ]] || [[ ! -s "$f" ]]; then
            missing="${missing}$(basename $f),"
            status="FAIL"
        fi
    done
    
    [[ -z "$missing" ]] && missing="All configured"
    [[ "$missing" != "All configured" ]] && missing=$(echo "$missing" | sed 's/,$//')
    
    print_result "U-68" "Low" "Provide warning message on logon" "$status" "$missing"
}

verify_u69() {
    if [[ -f /etc/exports ]]; then
        local perm=$(stat -c '%a %U:%G' /etc/exports)
        if [[ "$perm" == "644 root:root" ]]; then
            print_result "U-69" "Med" "NFS config file access restriction" "PASS" "644 root:root"
        else
            print_result "U-69" "Med" "NFS config file access restriction" "FAIL" "$perm (expected: 644 root:root)"
        fi
    else
        print_result "U-69" "Med" "NFS config file access restriction" "PASS" "/etc/exports not present"
    fi
}

verify_u70() {
    if [[ -f /etc/mail/sendmail.cf ]]; then
        local privacy=$(grep -v '^#' /etc/mail/sendmail.cf | grep 'PrivacyOptions')
        if echo "$privacy" | grep -q 'noexpn' && echo "$privacy" | grep -q 'novrfy'; then
            print_result "U-70" "Med" "Restrict expn, vrfy commands" "PASS" "noexpn, novrfy configured"
        else
            print_result "U-70" "Med" "Restrict expn, vrfy commands" "FAIL" "PrivacyOptions incomplete"
        fi
    else
        print_result "U-70" "Med" "Restrict expn, vrfy commands" "PASS" "sendmail.cf not present"
    fi
}

###############################################################################
# PATCH MANAGEMENT VERIFICATION
###############################################################################

verify_u42() {
    if ! command -v dnf >/dev/null 2>&1; then
        print_result "U-42" "High" "Apply latest security patches" "WARN" "dnf not found"
        return
    fi
    
    local tmp="/tmp/.hardening_dnf_security_check"
    dnf check-update --security -q >"$tmp" 2>&1
    local rc=$?
    
    case "$rc" in
        0)
            print_result "U-42" "High" "Apply latest security patches" "PASS" "No security updates available"
            ;;
        100)
            local sec_count=$(grep -Ev '^(Last metadata|$)' "$tmp" | wc -l)
            print_result "U-42" "High" "Apply latest security patches" "FAIL" "${sec_count} security updates available"
            ;;
        *)
            print_result "U-42" "High" "Apply latest security patches" "WARN" "Failed to check (exit $rc)"
            ;;
    esac
}

###############################################################################
# LOG MANAGEMENT VERIFICATION
###############################################################################

verify_u43() {
    local status="PASS"
    local value=""
    
    if [[ -f /var/log/wtmp ]] && [[ -s /var/log/wtmp ]]; then
        value="wtmp: OK"
    else
        status="FAIL"
        value="wtmp: missing/empty"
    fi
    
    if [[ -f /var/log/secure ]] && [[ -s /var/log/secure ]]; then
        value="$value, secure: OK"
    else
        status="FAIL"
        value="$value, secure: missing/empty"
    fi
    
    print_result "U-43" "High" "Regular log review and reporting" "$status" "$value"
}

verify_u72() {
    local svc_status="FAIL"
    
    if systemctl is-active rsyslog >/dev/null 2>&1; then
        svc_status="PASS"
    fi
    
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
    for rule in "${rules[@]}"; do
        local found=0
        for p in "${search_paths[@]}"; do
            if [[ -f "$p" ]]; then
                grep -qF "$rule" "$p" && found=1 && break
            elif [[ -d "$p" ]]; then
                grep -R -qF "$rule" "$p" && found=1 && break
            fi
        done
        [[ "$found" -eq 0 ]] && ((missing++))
    done
    
    if [[ "$svc_status" == "PASS" ]] && [[ "$missing" -eq 0 ]]; then
        print_result "U-72" "Low" "System logging per policy" "PASS" "rsyslog active, all rules configured"
    else
        print_result "U-72" "Low" "System logging per policy" "FAIL" "rsyslog: $svc_status, missing: $missing rules"
    fi
}

###############################################################################
# MAIN EXECUTION
###############################################################################

main() {
    clear
    
    echo
    echo -e "${BOLD}${BLUE}╔════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${BLUE}║                                                                                                                                                                    ║${NC}"
    echo -e "${BOLD}${BLUE}║                                            RHEL 9.4 Security Hardening Verification Report                                                                         ║${NC}"
    echo -e "${BOLD}${BLUE}║                                                                                                                                                                    ║${NC}"
    echo -e "${BOLD}${BLUE}╚════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════╝${NC}"
    echo
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname : $(hostname)"
    echo "Kernel   : $(uname -r)"
    echo
    
    # Account Management
    print_section_header "Account Management"
    print_table_header
    verify_u01
    verify_u02
    verify_u03
    verify_u04
    verify_u44
    verify_u45
    verify_u46
    verify_u47
    verify_u48
    verify_u49
    verify_u50
    verify_u51
    verify_u52
    verify_u53
    verify_u54
    
    # File and Directory Management
    print_section_header "File and Directory Management"
    print_table_header
    verify_u05
    verify_u06
    verify_u07
    verify_u08
    verify_u09
    verify_u10
    verify_u11
    verify_u12
    verify_u13
    verify_u14
    verify_u15
    verify_u16
    verify_u17
    verify_u18
    verify_u55
    verify_u56
    verify_u57
    verify_u58
    verify_u59
    
    # Service Management
    print_section_header "Service Management"
    print_table_header
    verify_u19
    verify_u20
    verify_u21
    verify_u22
    verify_u23
    verify_u24
    verify_u25
    verify_u26
    verify_u27
    verify_u28
    verify_u29
    verify_u30
    verify_u31
    verify_u32
    verify_u33
    verify_u34
    verify_u60
    verify_u61
    verify_u62
    verify_u63
    verify_u64
    verify_u65
    verify_u66
    verify_u67
    verify_u68
    verify_u69
    verify_u70
    
    # Patch Management
    print_section_header "Patch Management"
    print_table_header
    verify_u42
    
    # Log Management
    print_section_header "Log Management"
    print_table_header
    verify_u43
    verify_u72
    
    # Summary
    echo
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}${BLUE}  SUMMARY${NC}"
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    local total=$((PASS_COUNT + FAIL_COUNT + WARN_COUNT + INFO_COUNT))
    printf "  ${GREEN}✓ PASS${NC}: %-3d items\n" "$PASS_COUNT"
    printf "  ${RED}✗ FAIL${NC}: %-3d items\n" "$FAIL_COUNT"
    printf "  ${YELLOW}⚠ WARN${NC}: %-3d items\n" "$WARN_COUNT"
    printf "  ${BLUE}ℹ INFO${NC}: %-3d items\n" "$INFO_COUNT"
    echo "  ─────────────────"
    printf "  Total: %d items\n" "$total"
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo
    
    if [[ "$FAIL_COUNT" -gt 0 ]]; then
        echo -e "${RED}${BOLD}⚠ WARNING: $FAIL_COUNT security items failed verification!${NC}"
        echo "Please review the failed items and apply appropriate hardening measures."
        echo
    elif [[ "$WARN_COUNT" -gt 0 ]]; then
        echo -e "${YELLOW}${BOLD}ℹ NOTICE: $WARN_COUNT items need attention.${NC}"
        echo
    else
        echo -e "${GREEN}${BOLD}✓ All security checks passed!${NC}"
        echo
    fi
}

# Run verification
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
