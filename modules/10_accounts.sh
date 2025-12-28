#!/bin/bash
# Account Management Hardening Module (RHEL 9.4)
# Target U: U-01~U-04, U-44~U-54
#   U-01: PermitRootLogin no
#   U-02/U-46: pwquality minlen=8, l/u/d/o credit=-1, retry=3
#   U-03: faillock deny=5, unlock_time=120, fail_interval=120
#   U-04: passwd/shadow alignment & shadow usage
#   U-46/47/48: PASS_MIN_LEN=8, PASS_MAX_DAYS=90, PASS_MIN_DAYS=1, PASS_WARN_AGE=7
#   U-54: TMOUT=600

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

################ Common helper ################

show_before_after_and_ask() {
    # $1: Title (U-xx description), $2: current value string, $3: target value string
    local title="$1"
    local current="$2"
    local target="$3"

    echo
    echo "[$title]"
    echo "  - Current : $current"
    echo "  - Target  : $target"
    if ask_yes_no "Apply this change?"; then
        return 0
    else
        log "$title: user skipped this change (keep current state)"
        return 1
    fi
}

################ U-01 ################
# Disable direct SSH login for root
######################################

harden_u01_root_remote_ssh() {
    echo
    echo "[U-01: Disable direct SSH login for root (PermitRootLogin no)]"

    local cfg="/etc/ssh/sshd_config"

    if [[ ! -f "$cfg" ]]; then
        warn "U-01: $cfg not found → OpenSSH server not installed or different path"
        return
    fi

    # Read from config (excluding comments)
    local current_value
    current_value=$(grep -i '^[[:space:]]*PermitRootLogin' "$cfg" | tail -n1 | awk '{print $2}')
    
    # If not set, typically defaults to yes/prohibit-password
    [[ -z "$current_value" ]] && current_value="(no explicit value, default in effect)"

    # Already 'no' → nothing to do
    if [[ "$current_value" == "no" ]]; then
        log "U-01: PermitRootLogin is already set to no → no change needed"
        return
    fi

    local current="PermitRootLogin=${current_value}"
    local target="PermitRootLogin no"

    if ! show_before_after_and_ask "U-01: Disable root SSH login" "$current" "$target"; then
        return
    fi

    backup_file "$cfg"

    # If there is a PermitRootLogin line, replace it; otherwise append
    if grep -qi '^[[:space:]]*#\{0,1\}[[:space:]]*PermitRootLogin' "$cfg"; then
        sed -ri 's/^[[:space:]]*#\{0,1\}[[:space:]]*PermitRootLogin[[:space:]].*/PermitRootLogin no/' "$cfg"
    else
        {
            echo ""
            echo "# Hardening: disable direct root SSH login"
            echo "PermitRootLogin no"
        } >> "$cfg"
    fi

    log "U-01: Applied PermitRootLogin no in $cfg"

    if systemctl reload sshd 2>/dev/null; then
        log "U-01: sshd reload succeeded"
    else
        warn "U-01: sshd reload failed (check: systemctl status sshd)"
    fi
}

################ U-02 / U-46 ################
# Password complexity / minimum length (pwquality)
##################################################

harden_u02_u46_pwquality() {
    local conf="/etc/security/pwquality.conf"
    local pam_sys="/etc/pam.d/system-auth"
    local pam_pwd="/etc/pam.d/password-auth"
    local login_defs="/etc/login.defs"
    
    [[ ! -f "$conf" ]] && { warn "U-02/U-46: $conf not found (libpwquality might be missing)"; return; }

    # Read current values from pwquality.conf
    local cur_minlen cur_l cur_u cur_d cur_o cur_retry
    cur_minlen=$(grep -E '^[[:space:]]*minlen' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_l=$(grep -E '^[[:space:]]*lcredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_u=$(grep -E '^[[:space:]]*ucredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_d=$(grep -E '^[[:space:]]*dcredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_o=$(grep -E '^[[:space:]]*ocredit' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_retry=$(grep -E '^[[:space:]]*retry' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)

    # Read current PASS_MIN_LEN from login.defs
    local cur_pass_min_len=""
    if [[ -f "$login_defs" ]]; then
        cur_pass_min_len=$(grep -E '^[[:space:]]*PASS_MIN_LEN' "$login_defs" | tail -n1 | awk '{print $2}' | xargs)
    fi

    [[ -z "$cur_minlen" ]] && cur_minlen="(not set)"
    [[ -z "$cur_l" ]] && cur_l="(not set)"
    [[ -z "$cur_u" ]] && cur_u="(not set)"
    [[ -z "$cur_d" ]] && cur_d="(not set)"
    [[ -z "$cur_o" ]] && cur_o="(not set)"
    [[ -z "$cur_retry" ]] && cur_retry="(not set)"
    [[ -z "$cur_pass_min_len" ]] && cur_pass_min_len="(not set)"

    local current="pwquality: minlen=${cur_minlen}, l/u/d/o=${cur_l}/${cur_u}/${cur_d}/${cur_o}, retry=${cur_retry} | login.defs: PASS_MIN_LEN=${cur_pass_min_len}"
    local target="pwquality: minlen=8, l/u/d/o=-1/-1/-1/-1, retry=3 | login.defs: PASS_MIN_LEN=8"

    # Check if already matches target
    local pwq_ok=false
    local login_defs_ok=false
    
    if [[ "$cur_minlen" == "8" && "$cur_l" == "-1" && "$cur_u" == "-1" && "$cur_d" == "-1" && "$cur_o" == "-1" && "$cur_retry" == "3" ]]; then
        pwq_ok=true
    fi
    
    if [[ "$cur_pass_min_len" == "8" ]] || [[ "$cur_pass_min_len" =~ ^[8-9]$|^[1-9][0-9]+$ ]]; then
        login_defs_ok=true
    fi

    if $pwq_ok && $login_defs_ok; then
        log "U-02/U-46: password policy already matches guide → no change needed"
        return
    fi

    # Avoid double-applying
    if grep -qF "# U-02/U-46: password complexity policy (hardening)" "$conf" && \
       [[ -f "$login_defs" ]] && grep -qF "# U-02/U-46: password minimum length (hardening)" "$login_defs"; then
        log "U-02/U-46: hardening policy markers found, likely already applied → skip"
        return
    fi

    if ! show_before_after_and_ask "U-02/U-46: Password complexity policy (pwquality & login.defs)" "$current" "$target"; then
        return
    fi

    # Update pwquality.conf
    if ! $pwq_ok; then
        backup_file "$conf"

        set_pwq() {
            local key="$1" val="$2"
            if grep -q "^[[:space:]]*$key" "$conf"; then
                sed -i "s/^[[:space:]]*$key.*/$key = $val/" "$conf"
            else
                echo "$key = $val" >> "$conf"
            fi
        }

        echo "# U-02/U-46: password complexity policy (hardening)" >> "$conf"
        set_pwq "minlen" "8"
        set_pwq "dcredit" "-1"
        set_pwq "ucredit" "-1"
        set_pwq "lcredit" "-1"
        set_pwq "ocredit" "-1"
        set_pwq "retry" "3"

        log "U-02/U-46: Updated $conf"
    fi

    # Update login.defs
    if ! $login_defs_ok && [[ -f "$login_defs" ]]; then
        backup_file "$login_defs"
        
        if grep -q "^[[:space:]]*PASS_MIN_LEN" "$login_defs"; then
            sed -i "s/^[[:space:]]*PASS_MIN_LEN.*/PASS_MIN_LEN    8/" "$login_defs"
        else
            echo -e "\n# U-02/U-46: password minimum length (hardening)\nPASS_MIN_LEN    8" >> "$login_defs"
        fi
        
        log "U-02/U-46: Updated $login_defs → PASS_MIN_LEN=8"
    fi

    # Add retry option to PAM
    for pam_file in "$pam_sys" "$pam_pwd"; do
        if [[ -f "$pam_file" ]]; then
            if grep -q "pam_pwquality.so.*retry=" "$pam_file"; then
                log "U-02/U-46: retry option already present in $pam_file"
            else
                backup_file "$pam_file"
                sed -i 's/\(pam_pwquality.so[[:space:]]*local_users_only\)/\1 retry=3/' "$pam_file"
                log "U-02/U-46: added retry=3 option to $pam_file"
            fi
        fi
    done

    log "U-02/U-46: Password policy hardening completed"
}

################ U-03 ################
# Account lock policy (faillock)
######################################

harden_u03_faillock() {
    local conf="/etc/security/faillock.conf"
    [[ ! -f "$conf" ]] && { warn "U-03: $conf not found"; return; }

    local cur_deny cur_unlock cur_interval cur_root
    cur_deny=$(grep -E '^[[:space:]]*deny' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_unlock=$(grep -E '^[[:space:]]*unlock_time' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_interval=$(grep -E '^[[:space:]]*fail_interval' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)
    cur_root=$(grep -E '^[[:space:]]*even_deny_root' "$conf" | tail -n1 | awk -F= '{print $2}' | xargs)

    [[ -z "$cur_deny" ]] && cur_deny="(not set)"
    [[ -z "$cur_unlock" ]] && cur_unlock="(not set)"
    [[ -z "$cur_interval" ]] && cur_interval="(not set)"
    [[ -z "$cur_root" ]] && cur_root="(not set)"

    local current="deny=${cur_deny}, unlock_time=${cur_unlock}, fail_interval=${cur_interval}, even_deny_root=${cur_root}"
    local target="deny=5, unlock_time=120, fail_interval=120, even_deny_root=no"

    if [[ "$cur_deny" == "5" && "$cur_unlock" == "120" && "$cur_interval" == "120" && "$cur_root" == "no" ]]; then
        log "U-03: faillock policy already matches guide → no change needed"
        return
    fi

    if ! show_before_after_and_ask "U-03: Account lock policy (faillock)" "$current" "$target"; then
        return
    fi

    backup_file "$conf"

    set_fail() {
        local key="$1" val="$2"
        if grep -q "^[[:space:]]*$key" "$conf"; then
            sed -i "s/^[[:space:]]*$key.*/$key = $val/" "$conf"
        else
            echo "$key = $val" >> "$conf"
        fi
    }

    set_fail "deny" "5"
    set_fail "unlock_time" "120"
    set_fail "fail_interval" "120"
    if ! grep -q "^[[:space:]]*even_deny_root" "$conf"; then
        echo "even_deny_root = no" >> "$conf"
    else
        sed -i 's/^[[:space:]]*even_deny_root.*/even_deny_root = no/' "$conf"
    fi

    log "U-03: Updated $conf → $target"
}

################ U-04 ################
# Protect password files (passwd/shadow, enable shadow)
#######################################################

harden_u04_shadow_password() {
    # Step 1: Ensure /etc/shadow exists
    if [[ ! -f /etc/shadow ]]; then
        warn "U-04: /etc/shadow does not exist"
        
        if ! show_before_after_and_ask "U-04: Enable shadow password" "No shadow file (weak)" "Enable shadow password with pwconv"; then
            return
        fi
        
        log "U-04: running pwconv to enable shadow password"
        pwconv
        
        if [[ -f /etc/shadow ]]; then
            log "U-04: shadow password successfully enabled"
        else
            warn "U-04: /etc/shadow not created even after pwconv"
            return 1
        fi
    else
        log "U-04: /etc/shadow exists"
    fi

    # Step 2: Ensure second field in /etc/passwd is 'x' (or disabled)
    local non_shadow_users
    non_shadow_users=$(grep -v '^[^:]*:x:' /etc/passwd | grep -v '^[^:]*:\*:' | grep -v '^[^:]*:!:' | grep -v '^[^:]*:!!:' | cut -d: -f1)
    
    if [[ -n "$non_shadow_users" ]]; then
        warn "U-04: Found accounts not using shadow (no 'x' in passwd second field)"
        
        if ! show_before_after_and_ask "U-04: Apply shadow password policy" "Some accounts do not use shadow" "Apply shadow to all accounts via pwconv"; then
            return
        fi
        
        log "U-04: running pwconv"
        pwconv
        log "U-04: shadow password policy applied"
    else
        log "U-04: All accounts already use shadow password ('x' in second field) → OK"
    fi
}

################ U-46/U-47/U-48 ################
# Password policy via /etc/login.defs
###############################################

harden_u46_u47_u48_login_defs() {
    local conf="/etc/login.defs"
    [[ ! -f "$conf" ]] && { warn "U-46/U-47/U-48: $conf not found"; return; }

    local cur_minlen cur_max cur_min cur_warn
    cur_minlen=$(grep -E '^[[:space:]]*PASS_MIN_LEN' "$conf" | tail -n1 | awk '{print $2}')
    cur_max=$(grep -E '^[[:space:]]*PASS_MAX_DAYS' "$conf" | tail -n1 | awk '{print $2}')
    cur_min=$(grep -E '^[[:space:]]*PASS_MIN_DAYS' "$conf" | tail -n1 | awk '{print $2}')
    cur_warn=$(grep -E '^[[:space:]]*PASS_WARN_AGE' "$conf" | tail -n1 | awk '{print $2}')

    [[ -z "$cur_minlen" ]] && cur_minlen="(not set)"
    [[ -z "$cur_max" ]] && cur_max="(not set)"
    [[ -z "$cur_min" ]] && cur_min="(not set)"
    [[ -z "$cur_warn" ]] && cur_warn="(not set)"

    local current="MIN_LEN=${cur_minlen}, MAX_DAYS=${cur_max}, MIN_DAYS=${cur_min}, WARN_AGE=${cur_warn}"
    local target="MIN_LEN=8, MAX_DAYS=90, MIN_DAYS=1, WARN_AGE=7"

    if [[ "$cur_minlen" == "8" && "$cur_max" == "90" && "$cur_min" == "1" && "$cur_warn" == "7" ]]; then
        log "U-46/U-47/U-48: login.defs already matches guide → no change needed"
        return
    fi

    if ! show_before_after_and_ask "U-46/U-47/U-48: /etc/login.defs password policy" "$current" "$target"; then
        return
    fi

    backup_file "$conf"

    set_def() {
        local key="$1" val="$2"
        if grep -q "^[[:space:]]*$key" "$conf"; then
            sed -i "s/^[[:space:]]*$key.*/$key    $val/" "$conf"
        else
            echo "$key    $val" >> "$conf"
        fi
    }

    set_def "PASS_MIN_LEN"  "8"
    set_def "PASS_MAX_DAYS" "90"
    set_def "PASS_MIN_DAYS" "1"
    set_def "PASS_WARN_AGE" "7"

    log "U-46/U-47/U-48: Updated $conf → $target"

    echo
    echo "▶ Password aging policy summary:"
    echo "  - PASS_MIN_LEN=8   : Minimum password length (also enforced by pwquality)"
    echo "  - PASS_MAX_DAYS=90 : Password expires after 90 days (U-47)"
    echo "  - PASS_MIN_DAYS=1  : Cannot change password within 1 day after change (U-48)"
    echo "  - PASS_WARN_AGE=7  : Warning starts 7 days before expiration"
    echo
    echo "  ※ These settings apply to NEW accounts automatically"
    echo "  ※ Existing accounts require chage command to apply"
    echo

    if ask_yes_no "Apply chage(-M 90 -m 1 -W 7) to existing local users (UID>=1000)?"; then
        awk -F: '$3>=1000 && $1!="nfsnobody" {print $1}' /etc/passwd | while read -r user; do
            chage -M 90 -m 1 -W 7 "$user" 2>/dev/null || true
        done
        log "U-47/U-48: chage policy applied to existing local user accounts"
    else
        log "U-47/U-48: chage not applied to existing users (policy will apply to new accounts only)"
    fi
}

################ U-44 ################
# Non-root UID=0 accounts
######################################

harden_u44_uid0_accounts() {
    # Detect UID=0 with username != root
    local lines
    lines=$(awk -F: '$3==0 && $1!="root"' /etc/passwd)

        # Show current UID information for context
    echo
    echo "Current UID ranges on this system:"
    echo "  - System accounts: 0-999"
    echo "  - Regular users: 1000+ (recommended for new UIDs)"
    echo "  - Current max UID: $(awk -F: '{print $3}' /etc/passwd | sort -n | tail -1)"
    echo

    if [[ -z "$lines" ]]; then
        log "U-44: No UID=0 accounts other than root → OK"
        return
    fi

    echo
    echo "[U-44: UID=0 accounts other than root]"
    echo "$lines"
    echo "※ It is recommended to change these accounts' UID to >= 1000 (usermod -u)."
    echo "※ RHEL/CentOS 7+ typically uses 1000+ for normal users."

    if ! ask_yes_no "Proceed to change these UID=0 accounts one by one? (You will be asked per account)"; then
        log "U-44: Only listed UID=0 accounts, no change performed"
        return
    fi

    echo "$lines" | while IFS=: read -r user x uid gid comment home shell; do
        [[ -z "$user" ]] && continue
        echo
        echo "Account: $user (current UID=0)"
        echo "  Home: $home"
        
        read -rp "  → Enter new UID (e.g. 2002, leave empty to skip this account): " newuid
        if [[ -z "$newuid" ]]; then
            log "U-44: Skipped UID change for account $user"
            continue
        fi

        # Validate UID
        if ! [[ "$newuid" =~ ^[0-9]+$ ]] || [[ "$newuid" -lt 1000 ]]; then
            warn "U-44: Invalid UID ($newuid). Must be >= 1000."
            continue
        fi

        # Check UID collision
        if awk -F: -v uid="$newuid" '$3==uid' /etc/passwd | grep -q .; then
            warn "U-44: UID $newuid is already in use"
            continue
        fi

        backup_file /etc/passwd
        backup_file /etc/shadow

        # Change UID
        if usermod -u "$newuid" "$user" 2>/dev/null; then
            log "U-44: Changed UID for $user from 0 to $newuid"
            
            # Fix ownership under home
            if [[ -d "$home" ]]; then
                echo "  → Updating ownership of files in $home ..."
                find "$home" -uid 0 -exec chown "$newuid" {} \; 2>/dev/null
                log "U-44: Ownership under $home updated"
            fi
            
            # Optional: search entire system
            read -rp "  → Search entire system for UID=0 files owned by $user and fix them? (y/n, can be slow): " search_all
            if [[ "$search_all" =~ ^[Yy] ]]; then
                echo "  → Searching the entire filesystem (this may take a while)..."
                find / -uid 0 -user "$user" -exec chown "$newuid" {} \; 2>/dev/null
                log "U-44: System-wide UID=0 ownership for $user updated"
            fi
        else
            warn "U-44: Failed to change UID for $user (processes may be running)"
            warn "U-44: Manual adjustment in /etc/passwd may be required"
        fi
    done

}

################ U-45 ################
# Restrict su: only wheel group (pam_wheel + su 4750)
#####################################################

harden_u45_su_restriction() {
    local su_bin="/usr/bin/su"
    local pam_su="/etc/pam.d/su"

    # Current state
    local cur_su=""
    if [[ -f "$su_bin" ]]; then
        cur_su=$(stat -c '%a %U:%G' "$su_bin")
    else
        cur_su="(su binary not found)"
    fi
    local cur_pam_line=""
    if [[ -f "$pam_su" ]]; then
        cur_pam_line=$(grep -E 'pam_wheel.so' "$pam_su" | grep -E 'auth[[:space:]]+required' | grep -E 'use_uid' | head -n1)
        [[ -z "$cur_pam_line" ]] && cur_pam_line="(no pam_wheel configuration)"
    else
        cur_pam_line="(PAM su config file not found)"
    fi

    # Already in desired state
    if [[ "$cur_su" == "4750 root:wheel" ]] && [[ "$cur_pam_line" != "(no pam_wheel configuration)" ]]; then
        log "U-45: su is already 4750 root:wheel and pam_wheel(use_uid) is configured → no change needed"
        return
    fi

    local current="su permissions=${cur_su}, PAM=${cur_pam_line}"
    local target="su → setuid root, group wheel, mode 4750 / PAM → pam_wheel.so use_uid"

    if ! show_before_after_and_ask "U-45: Restrict su (only wheel group)" "$current" "$target"; then
        return
    fi

    # Ensure wheel group exists
    if ! getent group wheel >/dev/null 2>&1; then
        if ask_yes_no "Group 'wheel' does not exist. Create it now?"; then
            groupadd wheel && log "U-45: 'wheel' group created" || warn "U-45: Failed to create 'wheel' group"
        else
            warn "U-45: 'wheel' group missing → cannot fully enforce su restriction"
            return
        fi
    fi

    # Adjust su permissions
    if [[ -f "$su_bin" ]]; then
        backup_file "$su_bin"
        chgrp wheel "$su_bin" 2>/dev/null || warn "U-45: Failed to chgrp wheel $su_bin"
        chmod 4750 "$su_bin" 2>/dev/null || warn "U-45: Failed to chmod 4750 $su_bin"
        log "U-45: Set $su_bin to setuid root, group wheel, mode 4750"
    else
        warn "U-45: $su_bin not found"
    fi

    # PAM configuration
    if [[ -f "$pam_su" ]]; then
        backup_file "$pam_su"
        # pam_rootok
        if ! grep -q "pam_rootok.so" "$pam_su"; then
            echo "auth sufficient pam_rootok.so" >> "$pam_su"
        fi
        # pam_wheel
        if ! grep -q "pam_wheel.so" "$pam_su"; then
            echo "auth required pam_wheel.so use_uid" >> "$pam_su"
        else
            sed -i 's/^[#[:space:]]*auth[[:space:]].*pam_wheel.*/auth required pam_wheel.so use_uid/' "$pam_su"
        fi
        log "U-45: Added pam_rootok and pam_wheel(use_uid) to $pam_su"
    else
        warn "U-45: $pam_su not found – PAM su configuration must be adjusted manually"
    fi

    log "U-45: su restriction applied (only wheel group can use su; add users to wheel separately as needed)"
}

################ U-49 / U-50 / U-51 / U-52 ################
# On-screen summary (no separate report file)
##########################################################

report_u49_u50_u51_u52_accounts_groups() {
    echo
    echo "[U-49/U-50/U-51/U-52: Account/Group summary]"

    echo "- Members of group 'root':"
    getent group root || echo "  (root group information not found)"

    echo
    echo "- UID=0 accounts (excluding root):"
    awk -F: '$3==0 && $1!="root"' /etc/passwd || echo "  (none)"

    echo
    echo "▶ Duplicate UIDs:"
    local dup_check=$(awk -F: '{print $3":"$1}' /etc/passwd | sort -n | \
        awk -F: 'prev==$1 {if(!found[prev]) {print "  UID " prev ":"; print "    - " prev_name; found[prev]=1} print "    - " $2} {prev=$1; prev_name=$2}')

    if [[ -n "$dup_check" ]]; then
        echo "$dup_check"
        echo
        echo "  ※ Each UID should be unique for security and accountability"
        echo "  ※ To fix: usermod -u <new_UID> <username>"
        echo "  ※ After UID change, update file ownership:"
        echo "     find /home/<username> -uid <old_UID> -exec chown <username> {} \;"
    else
        echo "  ✓ No duplicate UIDs found"
    fi
    
    echo
    echo "- Accounts using non-existing GID:"
    awk -F: '{print $1":"$4}' /etc/passwd | while IFS=: read -r user gid; do
        getent group "$gid" >/dev/null 2>&1 || echo "  User $user → GID $gid (no such group)"
    done

    echo
    echo "▶ User-defined groups (GID >= 1000) with no members:"
    awk -F: '$3>=1000 {print $1":"$3}' /etc/group | while IFS=: read -r gname gid; do
        local primary=$(awk -F: -v gid="$gid" '$4==gid {print $1}' /etc/passwd)
        local supp=$(getent group "$gname" | cut -d: -f4)
        
        if [[ -z "$primary" && -z "$supp" ]]; then
            echo "  - $gname (GID: $gid)"
        fi
    done || echo "  ✓ All user groups have members"
    
    echo
    echo "  ※ Review these groups - may be unnecessary or reserved for future use"
    echo "  ※ Check files: find / -group <groupname> 2>/dev/null"

    log "U-49~U-52: Printed account/group anomalies summary to screen (no separate report file)"
}

################ U-49: Unnecessary Account Removal ################

harden_u49_unnecessary_accounts() {
    echo
    echo "[U-49: Unnecessary account removal check]"
    
    # 1. Check for common default accounts that may be unnecessary
    echo
    echo "▶ Common default system accounts check:"
    local default_accounts=("lp" "uucp" "nuucp" "games" "news" "gopher")
    local found_defaults=""
    
    for acct in "${default_accounts[@]}"; do
        if getent passwd "$acct" >/dev/null 2>&1; then
            found_defaults+="$acct "
            echo "  - $acct: exists"
        fi
    done
    
    if [[ -z "$found_defaults" ]]; then
        echo "  ✓ No common unnecessary default accounts found"
    else
        echo
        echo "  ※ Found default accounts: $found_defaults"
        echo "  ※ These are typically unused on modern systems"
    fi
    
    # 2. Check accounts that never logged in
    echo
    echo "▶ Accounts that have never logged in:"
    if command -v lastlog &>/dev/null; then
        never_logged=$(lastlog | grep "Never logged in" | awk '{print $1}' | grep -v "^Username$" || echo "")
        
        if [[ -n "$never_logged" ]]; then
            # Filter out system accounts (UID < 1000)
            echo "$never_logged" | while read acct; do
                uid=$(id -u "$acct" 2>/dev/null)
                if [[ $uid -ge 1000 ]]; then
                    echo "  - $acct (UID: $uid)"
                fi
            done
        else
            echo "  ✓ All user accounts have login history"
        fi
    else
        echo "  - lastlog command not available"
    fi
    
    # 3. Check accounts inactive for 90+ days
    echo
    echo "▶ Accounts inactive for 90+ days:"
    if command -v lastlog &>/dev/null; then
        # Note: lastlog -t shows users who logged in within N days
        # We need to parse the output to find old logins
        local ninety_days_ago=$(date -d "90 days ago" +%s 2>/dev/null || date -v-90d +%s 2>/dev/null)
        
        awk -F: '$3>=1000 && $1!="nfsnobody" {print $1}' /etc/passwd | while read user; do
            last_login=$(lastlog -u "$user" 2>/dev/null | tail -1 | awk '{$1=""; print $0}')
            if echo "$last_login" | grep -q "Never logged in"; then
                continue  # Already reported above
            elif [[ -n "$last_login" ]] && ! echo "$last_login" | grep -q "**Never"; then
                # Check if login date is older than 90 days (this is a simplified check)
                echo "  - $user: $last_login"
            fi
        done | head -10
    else
        echo "  - lastlog command not available"
    fi
    
    # 4. Check locked accounts
    echo
    echo "▶ Locked accounts:"
    if command -v passwd &>/dev/null; then
        locked=$(passwd -S -a 2>/dev/null | grep " L " | awk '{print $1}' || echo "")
        if [[ -n "$locked" ]]; then
            echo "$locked" | while read acct; do
                uid=$(id -u "$acct" 2>/dev/null)
                if [[ $uid -ge 1000 ]]; then
                    echo "  - $acct (UID: $uid) - locked"
                fi
            done
        else
            echo "  ✓ No locked user accounts found"
        fi
    fi
    
    # Option to remove never-logged-in accounts
    echo
    if [[ -n "$never_logged" ]]; then
        echo "▶ Review never-logged-in accounts:"
        echo "$never_logged" | while read acct; do
            uid=$(id -u "$acct" 2>/dev/null)
            if [[ $uid -ge 1000 ]]; then
                echo
                echo "Account: $acct (UID: $uid, never logged in)"
                if ask_yes_no "  Remove this account?"; then
                    backup_file /etc/passwd
                    if userdel -r "$acct" 2>/dev/null; then
                        log "U-49: Removed never-logged-in account '$acct'"
                    else
                        userdel "$acct" 2>/dev/null && log "U-49: Removed account '$acct' (home kept)"
                    fi
                fi
            fi
        done
    fi
    
    log "U-49: Unnecessary account review completed"
}

################ U-53 ################
# Assign nologin to system accounts
#####################################

harden_u53_system_account_shells() {
    # Exclude root, sync, shutdown, halt, and look for UID<1000 with login shells
    local candidates
    candidates=$(awk -F: '
        $1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" &&
        $3<1000 &&
        $7 ~ /(bash|sh)$/ &&
        $7 !~ /(nologin|false)/ {
            print $1":"$7
        }' /etc/passwd)

    if [[ -z "$candidates" ]]; then
        log "U-53: No system accounts with login shells (or already nologin/false) → OK"
        return
    fi

    echo
    echo "[U-53: System accounts with login shells]"
    echo "$candidates"
    echo "※ It is recommended to change these shells to /sbin/nologin."

    if ! ask_yes_no "Change these system accounts' shells to /sbin/nologin one by one?"; then
        log "U-53: Only listing candidates, no changes performed"
        return
    fi

    echo "$candidates" | while IFS=: read -r user shell; do
        [[ -z "$user" ]] && continue
        echo
        echo "Account: $user (current shell=${shell})"
        if ask_yes_no "  → Change this account's shell to /sbin/nologin?"; then
            backup_file /etc/passwd
            usermod -s /sbin/nologin "$user" 2>/dev/null && \
                log "U-53: Changed shell of $user to /sbin/nologin" || \
                warn "U-53: Failed to change shell for $user, manual check required"
        else
            log "U-53: Skipped shell change for $user"
        fi
    done
}

################ U-54 ################
# Session Timeout (TMOUT=600)
######################################

set_u54_session_timeout() {
    local f="/etc/profile.d/session_timeout.sh"
    local cur="(not set)"

    if [[ -f "$f" ]]; then
        cur=$(grep -E 'TMOUT' "$f" | head -n1 | xargs)
        [[ -z "$cur" ]] && cur="(file exists, but TMOUT line is missing)"
    fi

    local current="$cur"
    local target="TMOUT=600, export TMOUT (log out shells after 10 minutes of inactivity)"

    if [[ "$cur" == "TMOUT=600" ]]; then
        log "U-54: Session timeout already set to TMOUT=600 → no change needed"
        return
    fi

    if ! show_before_after_and_ask "U-54: Session Timeout (TMOUT=600)" "$current" "$target"; then
        return
    fi

    backup_file "$f"

    cat > "$f" << 'EOF'
# U-54: Session Timeout (10 minutes)
TMOUT=600
export TMOUT
EOF

    chmod 644 "$f"
    log "U-54: Created/updated /etc/profile.d/session_timeout.sh → TMOUT=600"
}

################ Run entire module ################

run_accounts_hardening() {
    log "===== Account Management Hardening Start (U-01~U-04, U-44~U-54) ====="
    check_rhel9

    # Password, lock, shadow, login.defs
    harden_u01_root_remote_ssh
    harden_u02_u46_pwquality
    harden_u03_faillock
    harden_u04_shadow_password
    harden_u46_u47_u48_login_defs

    # Special UID / su restriction / account & group summary / system shells / timeout
    harden_u44_uid0_accounts
    harden_u45_su_restriction
    report_u49_u50_u51_u52_accounts_groups
    harden_u49_unnecessary_accounts
    harden_u53_system_account_shells
    set_u54_session_timeout

    log "===== Account Management Hardening End ====="
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_accounts_hardening
fi
