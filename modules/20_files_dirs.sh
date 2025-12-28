#!/bin/bash
# File/Directory Hardening Module (RHEL 9.4)
# Target U items (core):
#  - U-05: root home, PATH configuration
#  - U-07: /etc/passwd owner and permissions (root, 644)
#  - U-08: /etc/shadow owner and permissions (root, 400)
#  - U-09: /etc/hosts owner and permissions (root, 600)
#  - U-12: /etc/services owner and permissions (root, 644)
#  - U-13: SUID/SGID files (report – handled in verify module)
#  - U-15: world-writable files (report – handled in verify module)
#  - U-16: abnormal files in /dev (report – handled in verify module)
#  - U-17: Disable hosts.equiv and .rhosts (prefer removal)
#  - U-55: Remove hosts.lpd or set 600 root
#  - U-56: umask 022 (set in /etc/profile)
#  - U-57: home directory owner/permission (owner=user, remove o-w)
#  - U-58: home directory existence check (create/remove is manual)
#  - U-59: dot files/dirs summary (delete manually if needed)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

################ Common Helper ################

show_before_after_and_ask() {
    # $1: title, $2: current state string, $3: target state string
    local title="$1"
    local current="$2"
    local target="$3"

    echo
    echo "[$title]"
    echo "  - Current : $current"
    echo "  - Target  : $target"
    if ask_yes_no "Apply this change? [y/N]: "; then
        return 0
    else
        log "$title: user skipped change (keeping current state)"
        return 1
    fi
}

################ U-05 ################
# root home directory permissions & PATH (guideline: remove '.' from PATH)
#######################################

harden_u05_root_home_and_path() {
    echo
    echo "[U-05: PATH setting in /etc/profile]"

    local profile="/etc/profile"
    if [[ ! -f "$profile" ]]; then
        warn "U-05: /etc/profile not found"
        return
    fi

    # target line from guide:
    # (before) PATH=.:$PATH:$HOME/bin
    # (after)  PATH=$PATH:$HOME/bin:.
    local current
    current=$(grep '^PATH=.:$PATH:$HOME/bin' "$profile" || true)

    if [[ -z "$current" ]]; then
        log "U-05: target PATH line not found in /etc/profile – nothing to change"
        return
    fi

    local target="PATH=\$PATH:\$HOME/bin:."

    if ! show_before_after_and_ask "U-05: PATH setting" "$current" "$target"; then
        log "U-05: user skipped PATH modification"
        return
    fi

    backup_file "$profile"
    sed -i 's%^PATH=.:$PATH:$HOME/bin%PATH=$PATH:$HOME/bin:.%' "$profile"
    log "U-05: updated PATH line in /etc/profile"
}

################ U-07 ################
# /etc/passwd owner and permission (644 root:root)
######################################

harden_u07_passwd_permission() {
    local file="/etc/passwd"

    if [[ ! -f "$file" ]]; then
        warn "U-07: $file not found"
        return
    fi

    local cur
    cur=$(stat -c '%a %U:%G' "$file")
    local target="644 root:root"

    if [[ "$cur" == "644 root:root" ]]; then
        log "U-07: $file already $target → no change"
        return
    fi

    if ! show_before_after_and_ask "U-07: /etc/passwd owner/permissions" \
        "$file → $cur" "$file → $target"; then
        log "U-07: user skipped change for $file"
        return
    fi

    backup_file "$file"
    chown root:root "$file" 2>/dev/null || warn "U-07: failed to chown $file"
    chmod 644 "$file" 2>/dev/null      || warn "U-07: failed to chmod 644 $file"

    log "U-07: adjusted $file to $target"
}


################ U-08 ################
# /etc/shadow permissions (400 root:root)
#######################################

harden_u08_shadow_permission() {
    if [[ ! -f /etc/shadow ]]; then
        warn "U-08: /etc/shadow not found"
        return
    fi

    local cur
    cur=$(stat -c '%a %U:%G' /etc/shadow)
    local target="400 root:root"

    if [[ "$cur" == "400 root:root" ]]; then
        log "U-08: /etc/shadow already 400 root:root → no change"
        return
    fi

    if show_before_after_and_ask "U-08: /etc/shadow owner/permissions" "/etc/shadow → $cur" "/etc/shadow → $target"; then
        backup_file /etc/shadow
        chown root:root /etc/shadow 2>/dev/null
        chmod 400 /etc/shadow 2>/dev/null
        log "U-08: adjusted /etc/shadow to 400 root:root"
    fi
}

################ U-09 / U-12 / U-55 ################
# Core config file owner/permissions (based on guideline values)
####################################################

harden_u09_u12_u55_core_files() {
    # /etc/hosts (guideline: root, 600)
    if [[ -f /etc/hosts ]]; then
        local cur_hosts
        cur_hosts=$(stat -c '%a %U:%G' /etc/hosts)
        local target_hosts="600 root:root"
        if [[ "$cur_hosts" != "600 root:root" ]]; then
            if show_before_after_and_ask "U-09: /etc/hosts owner/permissions" "/etc/hosts → $cur_hosts" "/etc/hosts → $target_hosts"; then
                backup_file /etc/hosts
                chown root:root /etc/hosts 2>/dev/null
                chmod 600 /etc/hosts 2>/dev/null
                log "U-09: adjusted /etc/hosts to 600 root:root"
            fi
        else
            log "U-09: /etc/hosts already 600 root:root → no change"
        fi
    else
        warn "U-09: /etc/hosts not found"
    fi

    # /etc/services (guideline: root, 644)
    if [[ -f /etc/services ]]; then
        local cur_services
        cur_services=$(stat -c '%a %U:%G' /etc/services)
        local target_services="644 root:root"
        if [[ "$cur_services" != "644 root:root" ]]; then
            if show_before_after_and_ask "U-12: /etc/services owner/permissions" "/etc/services → $cur_services" "/etc/services → $target_services"; then
                backup_file /etc/services
                chown root:root /etc/services 2>/dev/null
                chmod 644 /etc/services 2>/dev/null
                log "U-12: adjusted /etc/services to 644 root:root"
            fi
        else
            log "U-12: /etc/services already 644 root:root → no change"
        fi
    else
        warn "U-12: /etc/services not found"
    fi

    # /etc/hosts.lpd (U-55: remove or 600 root)
    if [[ -f /etc/hosts.lpd ]]; then
        local cur_lpd
        cur_lpd=$(stat -c '%a %U:%G' /etc/hosts.lpd)
        echo
        echo "[U-55: /etc/hosts.lpd status] current: $cur_lpd"
        echo "  - Guideline: preferably remove hosts.lpd, or set owner root and permissions 600 if needed"
        if ask_yes_no "U-55: remove /etc/hosts.lpd file? (recommended) [y/N]: "; then
            backup_file /etc/hosts.lpd
            rm -f /etc/hosts.lpd && log "U-55: removed /etc/hosts.lpd" || warn "U-55: failed to remove /etc/hosts.lpd"
        else
            # If not removed, at least enforce 600 root:root
            local target_lpd="600 root:root"
            if [[ "$cur_lpd" != "600 root:root" ]]; then
                if show_before_after_and_ask "U-55: /etc/hosts.lpd owner/permissions" "/etc/hosts.lpd → $cur_lpd" "/etc/hosts.lpd → $target_lpd"; then
                    backup_file /etc/hosts.lpd
                    chown root:root /etc/hosts.lpd 2>/dev/null
                    chmod 600 /etc/hosts.lpd 2>/dev/null
                    log "U-55: adjusted /etc/hosts.lpd to 600 root:root"
                fi
            else
                log "U-55: /etc/hosts.lpd already 600 root:root → no change"
            fi
        fi
    else
        log "U-55: /etc/hosts.lpd does not exist → treated as normal (Good)"
    fi
}

################ U-11 ################
# syslog/rsyslog config permissions
#######################################

harden_u11_syslog_conf() {
    local syslog_file=""
    
    # RHEL 7+ uses rsyslog.conf
    if [[ -f /etc/rsyslog.conf ]]; then
        syslog_file="/etc/rsyslog.conf"
    elif [[ -f /etc/syslog.conf ]]; then
        syslog_file="/etc/syslog.conf"
    else
        log "U-11: neither /etc/rsyslog.conf nor /etc/syslog.conf found (rsyslog/syslog may be absent)"
        return
    fi

    local cur
    cur=$(stat -c '%a %U:%G' "$syslog_file")
    local target="640 root:root"

    if [[ "$cur" == "640 root:root" ]]; then
        log "U-11: $syslog_file already 640 root:root → no change"
        return
    fi

    if show_before_after_and_ask "U-11: log configuration file owner/permissions" "$syslog_file → $cur" "$syslog_file → $target"; then
        backup_file "$syslog_file"
        chown root:root "$syslog_file" 2>/dev/null
        chmod 640 "$syslog_file" 2>/dev/null
        log "U-11: adjusted $syslog_file to 640 root:root"
    fi
}

# U-13, U-15, U-16 are handled in the verify module (reports)

################ U-14 ################
# Shell/env files in home directories (fix owner and remove o-w)
#######################################

harden_u14_env_files() {
    echo
    echo "[U-14: Home directory environment file check]"

    local fix_list=""
    local env_files=(".profile" ".bashrc" ".bash_profile" ".cshrc" ".kshrc" ".login" ".bash_login" ".bash_logout")

    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ ! -d "$home" ]] && continue

        for envfile in "${env_files[@]}"; do
            local filepath="$home/$envfile"
            [[ ! -f "$filepath" ]] && continue

            local info perms owner
            info=$(stat -c '%a %U:%G' "$filepath")
            perms=$(echo "$info" | awk '{print $1}')
            owner=$(echo "$info" | awk '{print $2}')

            # Owner must be the account, and others must not have write (o-w)
            if [[ "$owner" != "$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
                fix_list+="$user: $filepath → current $info\n"
            fi
        done
    done < /etc/passwd

    if [[ -z "$fix_list" ]]; then
        log "U-14: all environment files have proper owner and no 'other write' (o-w)"
        return
    fi

    echo
    echo "※ Environment files that require owner or o-w permission adjustment:"
    echo -e "$fix_list"

    if ! ask_yes_no "Fix owner to each user and remove 'other write' (o-w) on the above files? [y/N]: "; then
        log "U-14: user skipped automatic environment file adjustments (verification only)"
        return
    fi

    # Apply fixes
    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ ! -d "$home" ]] && continue

        for envfile in "${env_files[@]}"; do
            local filepath="$home/$envfile"
            [[ ! -f "$filepath" ]] && continue

            local info perms owner
            info=$(stat -c '%a %U:%G' "$filepath")
            perms=$(echo "$info" | awk '{print $1}')
            owner=$(echo "$info" | awk '{print $2}')

            if [[ "$owner" != "$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
                backup_file "$filepath"
                
                # Owner
                if [[ "$owner" != "$user" ]]; then
                    chown "$user:$user" "$filepath" 2>/dev/null || warn "U-14: failed to change owner of $filepath"
                fi
                
                # Remove o-w
                chmod o-w "$filepath" 2>/dev/null || warn "U-14: failed to remove 'other write' on $filepath"
                
                log "U-14: $filepath → owner $user, removed 'other write' (o-w)"
            fi
        done
    done < /etc/passwd

    log "U-14: environment file owner and o-w permission adjustments completed"
}

################ U-17 ################
# $HOME/.rhosts and /etc/hosts.equiv – disable (prefer removal)
#######################################

harden_u17_rhosts_hosts_equiv() {
    local found=0

    # /etc/hosts.equiv
    if [[ -f /etc/hosts.equiv ]]; then
        found=1
        echo
        echo "[U-17] /etc/hosts.equiv exists."
        local perms
        perms=$(stat -c '%a %U:%G' /etc/hosts.equiv)
        echo "  - Current : $perms"
        echo "  - Guideline: preferably disable (remove); if used, owner root, permissions 600, and remove '+' entries"
        if ask_yes_no "  → Remove /etc/hosts.equiv? (recommended) [y/N]: "; then
            backup_file /etc/hosts.equiv
            rm -f /etc/hosts.equiv && log "U-17: removed /etc/hosts.equiv" || warn "U-17: failed to remove /etc/hosts.equiv"
        else
            # If not removed, enforce 600 root:root
            if show_before_after_and_ask "U-17: /etc/hosts.equiv owner/permissions" "/etc/hosts.equiv → $perms" "/etc/hosts.equiv → 600 root:root"; then
                backup_file /etc/hosts.equiv
                chown root:root /etc/hosts.equiv 2>/dev/null
                chmod 600 /etc/hosts.equiv 2>/dev/null
                log "U-17: adjusted /etc/hosts.equiv to 600 root:root (check '+' entries manually)"
            fi
        fi
    fi

    # .rhosts in user home directories
    local rfiles
    rfiles=$(find /home /root -maxdepth 5 -name ".rhosts" 2>/dev/null)
    if [[ -n "$rfiles" ]]; then
        found=1
        echo
        echo "[U-17] .rhosts files found in user home directories:"
        echo "$rfiles"
        echo "  - Guideline: preferably disable (remove); if used, owner=user, permissions 600, and remove '+' entries"
        if ask_yes_no "  → Remove all above .rhosts files? (recommended) [y/N]: "; then
            while read -r f; do
                [[ -z "$f" ]] && continue
                backup_file "$f"
                rm -f "$f" && log "U-17: removed $f" || warn "U-17: failed to remove $f"
            done <<< "$rfiles"
        else
            # If not removed, enforce 600 user:user
            while read -r f; do
                [[ -z "$f" ]] && continue
                local info owner
                info=$(stat -c '%a %U:%G' "$f")
                owner=$(echo "$info" | awk '{print $2}')
                if show_before_after_and_ask "U-17: $f owner/permissions" "$info" "$f → 600 ${owner}:${owner}"; then
                    backup_file "$f"
                    chown "${owner}:${owner}" "$f" 2>/dev/null
                    chmod 600 "$f" 2>/dev/null
                    log "U-17: adjusted $f to 600 ${owner}:${owner} (check '+' entries manually)"
                fi
            done <<< "$rfiles"
        fi
    fi

    if [[ "$found" -eq 0 ]]; then
        log "U-17: no /etc/hosts.equiv nor .rhosts files found → Good"
    fi
}

################ U-18 ################
# well-known ports List
#######################################

harden_u18_report_network_access_controls_and_ports() {
    echo
    echo "[U-18 + Network access control / port report]"

    echo
    echo "▶ TCP Wrapper configuration (/etc/hosts.allow, /etc/hosts.deny):"
    if [[ -f /etc/hosts.deny ]]; then
        echo "  - /etc/hosts.deny (first 10 lines):"
        sed -n '1,10p' /etc/hosts.deny
    else
        echo "  - /etc/hosts.deny not found."
    fi

    if [[ -f /etc/hosts.allow ]]; then
        echo
        echo "  - /etc/hosts.allow (first 10 lines):"
        sed -n '1,10p' /etc/hosts.allow
    else
        echo "  - /etc/hosts.allow not found."
    fi

    echo
    echo "▶ firewalld / iptables / nftables summary:"
    if command -v firewall-cmd >/dev/null 2>&1; then
        echo "  - firewalld state:"
        firewall-cmd --state 2>/dev/null || true
        echo
        echo "  - Active zone configuration:"
        firewall-cmd --list-all 2>/dev/null || true
    elif command -v iptables >/dev/null 2>&1; then
        echo "  - iptables -L (first 30 lines):"
        iptables -L 2>/dev/null | head -n 30 || true
    elif command -v nft >/dev/null 2>&1; then
        echo "  - nft list ruleset (first 50 lines):"
        nft list ruleset 2>/dev/null | head -n 50 || true
    else
        echo "  - firewalld / iptables / nft commands not available (another firewall solution may be used)."
    fi

        echo
    echo "▶ Listening sockets on well-known ports (1–1023):"

    if command -v ss >/dev/null 2>&1; then
        echo "  Proto  Local Address:Port         Port     PID/Program"
        echo "  -----------------------------------------------------------"
        ss -lntup 2>/dev/null | awk '
            NR==1 { next }            # skip header
            $2 !~ /LISTEN/ { next }    # only LISTEN state
            {
                local_addr = $4
                port = local_addr
                sub(/.*:/, "", port)
                if (port+0 >= 1 && port+0 <= 1023) {
                    proc = $NF
                    printf "  %-5s %-24s %-8s %-20s\n", $1, local_addr, port, proc
                }
            }' | head -n 50
    elif command -v netstat >/dev/null 2>&1; then
        echo "  Proto  Local Address:Port         Port     PID/Program"
        echo "  -----------------------------------------------------------"
        netstat -lntup 2>/dev/null | awk '
            NR==1 { next }            # skip header
            /LISTEN/ {
                local_addr = $4
                port = local_addr
                sub(/.*:/, "", port)
                if (port+0 >= 1 && port+0 <= 1023) {
                    proc = $7
                    printf "  %-5s %-24s %-8s %-20s\n", $1, local_addr, port, proc
                }
            }' | head -n 50
    else
        echo "  - Neither ss nor netstat found → cannot report listening ports."
    fi


    echo
    echo "※ Well-known ports (1–1023) can only be bound by root,"
    echo "   but if unused services (e.g. FTP/SMTP) are listening there,"
    echo "   you should disable the service or block the port via firewall."
}


################ U-56 ################
# UMASK setting (guideline: umask 022 + export umask in /etc/profile)
#######################################

harden_u56_umask() {
    local profile="/etc/profile"
    if [[ ! -f "$profile" ]]; then
        warn "U-56: /etc/profile not found"
        return
    fi

    local cur_lines
    cur_lines=$(grep -E '^[[:space:]]*umask[[:space:]]+[0-7]+' "$profile" || true)

    local current
    if [[ -z "$cur_lines" ]]; then
        current="(no umask settings found)"
    else
        current=$(echo "$cur_lines" | sed 's/^/  /')
    fi

    local target="umask 022\nexport umask   (global setting in /etc/profile)"

    # If umask 022 already clearly set, skip
    if echo "$cur_lines" | grep -qE 'umask[[:space:]]+0?22'; then
        log "U-56: umask 022 already present in /etc/profile → no change"
        return
    fi

    if ! show_before_after_and_ask "U-56: default UMASK in /etc/profile" "$current" "$target"; then
        return
    fi

    backup_file "$profile"

    cat >> "$profile" << 'EOF'

# U-56: default umask setting (security guideline)
umask 022
export umask
EOF

    log "U-56: appended 'umask 022; export umask' to /etc/profile"
}

################ U-57 / U-58 ################
# Home directory owner and permissions (owner=user, remove o-w), existence
###############################################

harden_u57_u58_home_dirs() {
    echo
    echo "[U-57/U-58: Home directory existence/owner/permission check]"

    local nohome_list=""
    local fix_list=""

    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ "$home" == "/" || -z "$home" ]] && continue

        if [[ ! -d "$home" ]]; then
            nohome_list+="$user: home directory does not exist ($home)\n"
            continue
        fi

        local info perms owner
        info=$(stat -c '%a %U:%G' "$home")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2":"$3}')

        # Guideline: owner=user, no 'other write'
        if [[ "$owner" != "$user:$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
            fix_list+="$user: $home → current $info\n"
        fi
    done < /etc/passwd

    if [[ -n "$nohome_list" ]]; then
        echo
        echo "※ Accounts without a home directory (U-58; consider removal or creating a home):"
        echo -e "$nohome_list"
        log "U-58: accounts with no home directory detected (see above; handle create/remove manually)"
    fi

    if [[ -z "$fix_list" ]]; then
        log "U-57: all regular user home directories have valid owner and no 'other write' → Good"
        return
    fi

    echo
    echo "※ Home directories requiring owner or o-w permission adjustment:"
    echo -e "$fix_list"

    if ! ask_yes_no "Fix owner to each user and remove 'other write' (o-w) on the above home directories? [y/N]: "; then
        log "U-57: user skipped automatic home directory owner/permission adjustments (verification only)"
        return
    fi

    # Apply fixes
    while IFS=: read -r user x uid gid comment home shell; do
        [[ "$uid" -lt 1000 ]] && continue
        [[ "$user" == "nfsnobody" ]] && continue
        [[ "$user" == "nobody" ]] && continue
        [[ "$home" == "/" || -z "$home" ]] && continue
        [[ ! -d "$home" ]] && continue

        local info perms owner
        info=$(stat -c '%a %U:%G' "$home")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2":"$3}')

        if [[ "$owner" != "$user:$user" ]] || [[ $((perms % 10)) -ge 2 ]]; then
            backup_file "$home"
            # Owner
            if [[ "$owner" != "$user:$user" ]]; then
                chown "$user:$user" "$home" 2>/dev/null || warn "U-57: failed to chown $home to $user:$user"
            fi
            # Remove o-w
            chmod o-w "$home" 2>/dev/null || warn "U-57: failed to remove 'other write' (o-w) on $home"
            log "U-57: $home → owner set to $user:$user, removed 'other write' (o-w)"
        fi
    done < /etc/passwd

    log "U-57: home directory owner and o-w permission adjustments completed (see log/output above for details)"
}

################ U-59: Hidden Files and Directories ################

report_u59_hidden_files() {
    echo
    echo "[U-59: Hidden files and directories check (display only)]"
    echo "※ This is a summary report - manual review and deletion required"
    
    # 1. Hidden files in home directories
    echo
    echo "▶ Hidden files in user home directories:"
    local home_dots=$(find /home -maxdepth 2 -type f -name ".*" 2>/dev/null | head -20)
    if [[ -n "$home_dots" ]]; then
        echo "$home_dots"
        local count=$(find /home -type f -name ".*" 2>/dev/null | wc -l)
        if [[ $count -gt 20 ]]; then
            echo "  ... (showing first 20 of $count files)"
        fi
    else
        echo "  - No hidden files found"
    fi
    
    # 2. Hidden directories in home
    echo
    echo "▶ Hidden directories in user home directories:"
    local home_dot_dirs=$(find /home -maxdepth 2 -type d -name ".*" 2>/dev/null | grep -v "^\.$\|^\.\.$" | head -20)
    if [[ -n "$home_dot_dirs" ]]; then
        echo "$home_dot_dirs"
    else
        echo "  - No hidden directories found"
    fi
    
    # 3. Hidden files in /tmp
    echo
    echo "▶ Hidden files in /tmp (potential risk area):"
    local tmp_dots=$(find /tmp -type f -name ".*" 2>/dev/null | head -20)
    if [[ -n "$tmp_dots" ]]; then
        echo "$tmp_dots"
    else
        echo "  - No hidden files in /tmp"
    fi
    
    # 4. Root home hidden files
    echo
    echo "▶ Hidden files in /root:"
    ls -al /root 2>/dev/null | grep "^-.*\s\." | awk '{print "  " $9}' || echo "  - Cannot access /root or no hidden files"
    
    # 5. Recommendations
    echo
    echo "▶ Review recommendations:"
    echo "  1. Common legitimate hidden files: .bashrc, .bash_profile, .ssh/, .gnupg/"
    echo "  2. Suspicious patterns to check:"
    echo "     - Files with unusual names (random characters, spaces)"
    echo "     - Recently modified hidden files in /tmp"
    echo "     - Hidden executables"
    echo "     - Files owned by unexpected users"
    echo "  3. Manual investigation commands:"
    echo "     find /home -type f -name '.*' -mtime -7   # Modified in last 7 days"
    echo "     find /tmp -type f -name '.*' -executable  # Hidden executables"
    echo "  4. Delete suspicious files manually after verification"
    
    log "U-59: Hidden files and directories summary displayed (manual review required)"
}

################ Run Entire Module ################

run_files_dirs_hardening() {
    log "===== File/Directory Hardening Start (U-05,08,09,11,12,14,17,55,56,57,58) ====="
    check_rhel9

    harden_u05_root_home_and_path
    harden_u07_passwd_permission
    harden_u08_shadow_permission
    harden_u09_u12_u55_core_files
    harden_u11_syslog_conf
    harden_u14_env_files  
    harden_u17_rhosts_hosts_equiv
    harden_u18_report_network_access_controls_and_ports
    harden_u56_umask
    harden_u57_u58_home_dirs
    report_u59_hidden_files

    log "===== File/Directory Hardening End ====="
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_files_dirs_hardening
fi
