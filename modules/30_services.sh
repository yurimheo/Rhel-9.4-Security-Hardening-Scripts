#!/bin/bash
# Service / Network Hardening Module (RHEL 9.4)
#
# Included U items (core):
#  - Legacy network services: U-19, U-20, U-21, U-23, U-26, U-27, U-28, U-29
#  - Schedulers: U-22, U-65
#  - NFS: U-24, U-25, U-69
#  - DNS / Sendmail: U-33, U-34, (U-30~32, U-70: considered safe if sendmail is not used)
#  - Network access control / ports: U-18 + well-known port report

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

################ Common Helper ################

show_before_after_and_ask() {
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

################ Legacy Service Group ################
# inetd/xinetd-based services are rarely used on RHEL 9,
# but we keep checks + optional disable actions for legacy environments.

check_xinetd_inetd_presence() {
    local has_xinetd=0
    [[ -x /usr/sbin/xinetd || -d /etc/xinetd.d ]] && has_xinetd=1

    local has_inetd=0
    [[ -f /etc/inetd.conf ]] && has_inetd=1

    echo "$has_xinetd $has_inetd"
}

######## U-19: Disable Finger service ########

harden_u19_finger() {
    local xinetd inetd
    read xinetd inetd < <(check_xinetd_inetd_presence)

    if [[ "$xinetd" -eq 0 && "$inetd" -eq 0 ]]; then
        log "U-19: No inetd/xinetd-based Finger configuration found → OK"
        return
    fi

    echo
    echo "[U-19: Finger service disable check]"

    local has_finger=0

    if [[ "$inetd" -eq 1 && -f /etc/inetd.conf ]]; then
        local line
        line=$(grep -E '^[[:space:]]*finger[[:space:]]+' /etc/inetd.conf 2>/dev/null || true)
        if [[ -n "$line" ]]; then
            has_finger=1
            echo "  - finger entry in /etc/inetd.conf:"
            echo "    $line"
        else
            echo "  - No finger entry in /etc/inetd.conf"
        fi
    fi

    if [[ "$xinetd" -eq 1 && -d /etc/xinetd.d ]]; then
        local files
        files=$(ls -1 /etc/xinetd.d 2>/dev/null | grep -E "finger" || true)
        if [[ -n "$files" ]]; then
            has_finger=1
            echo "  - Finger-related files in /etc/xinetd.d:"
            echo "$files"
        else
            echo "  - No finger-related files in /etc/xinetd.d"
        fi
    fi

    # If there is no finger-related configuration at all → just pass
    if [[ "$has_finger" -eq 0 ]]; then
        log "U-19: No Finger service configuration found → no action needed, OK"
        return
    fi

    # Only ask when actual Finger settings exist
    if ! ask_yes_no "Disable Finger entries in inetd/xinetd (comment out / set disable = yes)? [y/N]: "; then
        log "U-19: Finger service disabling left for manual handling"
        return
    fi

    if [[ "$inetd" -eq 1 && -f /etc/inetd.conf ]]; then
        backup_file /etc/inetd.conf
        sed -i 's/^[[:space:]]*finger[[:space:]]\+/#&/' /etc/inetd.conf 2>/dev/null || true
        log "U-19: Tried to comment out finger lines in /etc/inetd.conf"
    fi

    if [[ "$xinetd" -eq 1 && -d /etc/xinetd.d ]]; then
        for f in /etc/xinetd.d/*; do
            [[ -f "$f" ]] || continue
            if grep -q "finger" "$f" 2>/dev/null; then
                backup_file "$f"
                if grep -q 'disable' "$f"; then
                    sed -i 's/disable[[:space:]]*=[[:space:]]*no/disable = yes/' "$f"
                else
                    echo -e "\tdisable = yes" >> "$f"
                fi
                log "U-19: Set disable = yes in $f"
            fi
        done
    fi
}

######## U-20, U-60~U-64: FTP-related settings ########

harden_ftp() {
    echo
    echo "========== [U-20: Anonymous FTP Hardening (minimal impact)] =========="

    ############################
    # 1. FTP service status (info only)
    ############################
    echo
    echo "[1] Check FTP service status (vsftpd/proftpd)"

    ftp_ps=$(ps -ef | egrep 'vsftpd|proftpd' | egrep -v 'grep' || true)
    if [[ -z "$ftp_ps" ]]; then
        echo "  - No active vsftpd/proftpd processes found (FTP likely not in use)."
    else
        echo "  - FTP processes running:"
        echo "$ftp_ps"
        echo "    ※ Service stop/disable (systemctl stop/disable) is NOT done automatically."
    fi

    ############################
    # 2. ftp account & login shell (info + recommendation only, no auto change)
    ############################
    echo
    echo "[2] ftp account and login shell status"

    ftp_entry=$(getent passwd ftp || true)
    if [[ -z "$ftp_entry" ]]; then
        echo "  - No ftp account in /etc/passwd (Anonymous FTP account not used)."
    else
        echo "  - ftp account entry: $ftp_entry"
        ftp_shell=$(echo "$ftp_entry" | awk -F: '{print $7}')
        echo "    · Current login shell: $ftp_shell"
        if [[ "$ftp_shell" != "/bin/false" && "$ftp_shell" != "/sbin/nologin" ]]; then
            echo "    → Recommendation: change ftp shell to /bin/false or /sbin/nologin"
            echo "      (e.g. usermod -s /bin/false ftp, not done automatically)."
        else
            echo "    → ftp shell is already a non-login shell (/bin/false or /sbin/nologin) → OK."
        fi
    fi

    ############################
    # 3. vsftpd: enforce anonymous_enable=NO
    ############################
    echo
    echo "[3] Block vsftpd anonymous access (anonymous_enable=NO)"

    local vsftpd_conf=""
    if [[ -f /etc/vsftpd/vsftpd.conf ]]; then
        vsftpd_conf=/etc/vsftpd/vsftpd.conf
    elif [[ -f /etc/vsftpd.conf ]]; then
        vsftpd_conf=/etc/vsftpd.conf
    fi

    if [[ -z "$vsftpd_conf" ]]; then
        echo "  - No vsftpd configuration file found (vsftpd not used or another FTP daemon in use)."
    else
        echo "  - vsftpd configuration file: $vsftpd_conf"

        anon_line=$(grep -E '^[[:space:]]*anonymous_enable' "$vsftpd_conf" || true)
        if [[ -z "$anon_line" ]]; then
            echo "    · No anonymous_enable line found (will add explicit block)."
        else
            echo "    · Current anonymous_enable line: $anon_line"
        fi

        # Backup
        ts=$(date +%Y%m%d%H%M%S)
        backup="${vsftpd_conf}.u20bak.${ts}"
        cp -p "$vsftpd_conf" "$backup"
        echo "    · Backup created: $backup"

        # Force anonymous_enable=NO
        if grep -q '^[[:space:]]*anonymous_enable' "$vsftpd_conf"; then
            sed -i 's/^[[:space:]]*anonymous_enable.*/anonymous_enable=NO/' "$vsftpd_conf"
        else
            echo "" >> "$vsftpd_conf"
            echo "# U-20 hardening: disable anonymous FTP" >> "$vsftpd_conf"
            echo "anonymous_enable=NO" >> "$vsftpd_conf"
        fi

        new_line=$(grep -E '^[[:space:]]*anonymous_enable' "$vsftpd_conf" || true)
        echo "    · After change: $new_line"
        echo "    → Result: anonymous FTP access is blocked."
    fi

    ############################
    # 4. FTP access control file permissions (auto fix: root:root, <=640)
    ############################
    echo
    echo "[4] FTP access control file ownership/permissions check and auto-fix"

    ftp_files=(
        /etc/ftpusers
        /etc/ftpd/ftpusers
        /etc/vsftpd/ftpusers
        /etc/vsftpd/user_list
        /etc/vsftpd.ftpusers
        /etc/vsftpd.user_list
    )

    any_fixed=0
    for f in "${ftp_files[@]}"; do
        [[ -e "$f" ]] || continue
        info=$(stat -c '%n %a %U:%G' "$f")
        perm=$(echo "$info" | awk '{print $2}')
        owner=$(echo "$info" | awk '{print $3}')
        group=$(echo "$info" | awk '{print $4}')

        echo "  - $info"
        if [[ "$owner" == "root" && "$group" == "root" && "$perm" -le 640 ]]; then
            echo "    → Already root:root with permission ${perm} (<=640) → OK."
            continue
        fi

        ts=$(date +%Y%m%d%H%M%S)
        backup="${f}.u20bak.${ts}"
        cp -p "$f" "$backup"
        echo "    · Backup: $backup"

        chown root:root "$f" 2>/dev/null || echo "    ! chown root:root $f failed"
        chmod 640 "$f" 2>/dev/null || echo "    ! chmod 640 $f failed"

        newinfo=$(stat -c '%n %a %U:%G' "$f")
        echo "    · After change: $newinfo"
        any_fixed=1
    done

    if [[ "$any_fixed" -eq 0 ]]; then
        echo "  - No FTP access control files required ownership/permission changes."
    else
        echo "  → Some FTP access control files were adjusted to root:root / 640."
    fi

     ############################
    # 5. U-64: Block root FTP access (ftpusers/user_list)
    ############################
    echo
    echo "[5] Block root FTP access (U-64)"
    
    local ftp_block_files=(
        /etc/ftpusers
        /etc/ftpd/ftpusers
        /etc/vsftpd/ftpusers
        /etc/vsftpd/user_list
        /etc/vsftpd.ftpusers
        /etc/vsftpd.user_list
    )
    
    local any_modified=0
    for f in "${ftp_block_files[@]}"; do
        [[ -e "$f" ]] || continue
        
        # Check if root is already blocked
        if grep -q "^root$" "$f" 2>/dev/null; then
            echo "  - $f: root is already blocked ✓"
        else
            echo "  - $f: root is NOT blocked"
            
            # Backup and add root
            ts=$(date +%Y%m%d%H%M%S)
            backup="${f}.u64bak.${ts}"
            cp -p "$f" "$backup"
            echo "    · Backup: $backup"
            
            echo "root" >> "$f"
            echo "    · Added 'root' to block root FTP access"
            any_modified=1
        fi
    done
    
    # Check ProFTP configuration if exists
    if [[ -f /etc/proftpd.conf ]]; then
        echo
        echo "  - ProFTP configuration found: /etc/proftpd.conf"
        
        rootlogin_line=$(grep -i "^[[:space:]]*RootLogin" /etc/proftpd.conf || true)
        if [[ -z "$rootlogin_line" ]]; then
            echo "    · No RootLogin setting found (default may allow root)"
            echo "    · Adding: RootLogin off"
            
            backup_file /etc/proftpd.conf
            echo "" >> /etc/proftpd.conf
            echo "# U-64: Block root FTP access" >> /etc/proftpd.conf
            echo "RootLogin off" >> /etc/proftpd.conf
            any_modified=1
        elif echo "$rootlogin_line" | grep -qi "RootLogin.*on"; then
            echo "    · Current: $rootlogin_line (ALLOWS root access)"
            echo "    · Changing to: RootLogin off"
            
            backup_file /etc/proftpd.conf
            sed -i 's/^[[:space:]]*RootLogin.*/RootLogin off/' /etc/proftpd.conf
            any_modified=1
        else
            echo "    · Current: $rootlogin_line ✓"
        fi
    fi
    
    if [[ "$any_modified" -eq 1 ]]; then
        echo
        echo "  → FTP root access has been blocked"
        echo "  ※ Restart FTP service if running:"
        echo "     systemctl restart vsftpd"
        echo "     systemctl restart proftpd"
    else
        echo
        echo "  ✓ Root FTP access is already blocked (no changes needed)"
    fi

    echo
    echo "========== [U-20 minimal-impact hardening completed] =========="
}

######## U-21/U-23/U-27/U-28/U-29: Legacy network services report ########

report_legacy_network_services() {
    echo
    echo "[U-21/U-23/U-27/U-28/U-29: Legacy services (rsh/rlogin/rexec/tftp/talk/NIS/RPC, etc.) report]"

    local xinetd inetd
    read xinetd inetd < <(check_xinetd_inetd_presence)

    if [[ "$inetd" -eq 1 ]]; then
        echo "▶ Legacy service candidates in /etc/inetd.conf:"
        grep -E 'rsh|rlogin|rexec|tftp|talk|ntalk|echo|discard|daytime' /etc/inetd.conf 2>/dev/null || echo "  - No such entries."
    else
        echo "▶ /etc/inetd.conf not used (file missing)."
    fi

    if [[ "$xinetd" -eq 1 ]]; then
        echo
        echo "▶ Legacy service candidates in /etc/xinetd.d:"
        ls -1 /etc/xinetd.d 2>/dev/null | egrep "rsh|rlogin|rexec|tftp|talk|ntalk|echo|discard|daytime" || echo "  - No such service definitions."
    else
        echo "▶ /etc/xinetd.d not present (or xinetd not used)."
    fi

    echo
    echo "▶ NIS-related processes (ypserv/ypbind, etc.):"
    ps -ef | egrep "ypserv|ypbind|ypxfrd|rpc.yppasswdd|rpc.ypupdated" | egrep -v "grep" || echo "  - No NIS processes running."

    echo
    echo "▶ NIS-related systemd services:"
    systemctl list-units --type=service --all | grep -E "yp|nis" || echo "  - No NIS-related systemd services found."

    echo
    echo "▶ ypserv service status:"
    if systemctl list-unit-files | grep -q "^ypserv.service"; then
        enabled_status=$(systemctl is-enabled ypserv 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active ypserv 2>/dev/null || echo "inactive")
        echo "  - ypserv.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            echo "    ※ If NIS is not in use, consider disabling ypserv:"
            echo "      systemctl stop ypserv"
            echo "      systemctl disable ypserv"
            echo "      systemctl mask ypserv"
        fi
    else
        echo "  - ypserv.service not found (not installed)."
    fi

    echo
    echo "▶ ypbind service status:"
    if systemctl list-unit-files | grep -q "^ypbind.service"; then
        enabled_status=$(systemctl is-enabled ypbind 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active ypbind 2>/dev/null || echo "inactive")
        echo "  - ypbind.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            echo "    ※ If NIS client is not in use, consider disabling ypbind:"
            echo "      systemctl stop ypbind"
            echo "      systemctl disable ypbind"
            echo "      systemctl mask ypbind"
        fi
    else
        echo "  - ypbind.service not found (not installed)."
    fi

    echo
    echo "▶ RPC-related processes (rpcbind, etc.):"
    ps -ef | egrep "rpcbind|portmap" | egrep -v "grep" || echo "  - No rpcbind/portmap processes running."

    echo
    echo "▶ RPC-related systemd services:"
    systemctl list-units --type=service --all | grep -E "rpc|portmap" || echo "  - No RPC-related systemd services found."

    echo
    echo "▶ rpcbind service status:"
    if systemctl list-unit-files | grep -q "^rpcbind.service"; then
        enabled_status=$(systemctl is-enabled rpcbind 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active rpcbind 2>/dev/null || echo "inactive")
        echo "  - rpcbind.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            echo "    ※ If NFS is not in use, consider disabling rpcbind:"
            echo "      systemctl stop rpcbind rpcbind.socket"
            echo "      systemctl disable rpcbind rpcbind.socket"
            echo "      systemctl mask rpcbind rpcbind.socket"
        fi
    else
        echo "  - rpcbind.service not found (not installed)."
    fi

    echo
    echo "▶ RPC-related sockets:"
    systemctl list-sockets | grep rpc || echo "  - No RPC-related sockets found."

    echo
    echo "▶ Registered RPC services (rpcinfo):"
    if command -v rpcinfo &>/dev/null; then
        rpcinfo -p 2>/dev/null || echo "  - No RPC services registered or rpcbind not running."
    else
        echo "  - rpcinfo command not available."
    fi

    echo
    echo "▶ tftp/talk systemd services:"
    systemctl list-units --type=service --all | grep -E "tftp|talk" || echo "  - No tftp/talk systemd services found."

    echo
    echo "▶ tftp.service status:"
    if systemctl list-unit-files | grep -q "^tftp.service"; then
        enabled_status=$(systemctl is-enabled tftp.service 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active tftp.service 2>/dev/null || echo "inactive")
        echo "  - tftp.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            echo "    ※ If tftp is not in use, consider disabling it:"
            echo "      systemctl stop tftp.service tftp.socket"
            echo "      systemctl disable tftp.service tftp.socket"
            echo "      systemctl mask tftp.service tftp.socket"
        fi
    else
        echo "  - tftp.service not found (not installed)."
    fi

    echo
    echo "▶ tftp.socket status:"
    if systemctl list-unit-files | grep -q "^tftp.socket"; then
        enabled_status=$(systemctl is-enabled tftp.socket 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active tftp.socket 2>/dev/null || echo "inactive")
        echo "  - tftp.socket: enabled=$enabled_status, active=$active_status"
    else
        echo "  - tftp.socket not found (not installed)."
    fi

    log "U-21/U-23/U-26/U-27/U-28/U-29: Legacy service status reported only (no automatic disabling)."
}

################ Scheduler: U-22, U-65 ################

harden_u22_cron() {
    echo
    echo "[U-22: cron command and access control check]"

    local cron_bin="/usr/bin/crontab"
    if [[ -x "$cron_bin" ]]; then
        local info
        info=$(stat -c '%a %U:%G' "$cron_bin")
        echo "  - $cron_bin ownership/permissions: $info"
        echo "    (On RHEL 9, setgid(crontab) is typical, so we do NOT auto-change SUID/permissions to avoid impact.)"
    else
        warn "U-22: $cron_bin not found."
    fi

    local cron_files=(
        "/etc/crontab"
        "/etc/cron.allow"
        "/etc/cron.deny"
    )

    local need_fix=""
    for f in "${cron_files[@]}"; do
        [[ -e "$f" ]] || continue
        local info perms owner group
        info=$(stat -c '%a %U %G' "$f")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2}')
        group=$(echo "$info" | awk '{print $3}')

        if [[ "$owner" != "root" || "$group" != "root" || "$perms" != "640" ]]; then
            need_fix+="$f → current $info\n"
        fi
    done

    if [[ -z "$need_fix" ]]; then
        log "U-22: cron config files (/etc/crontab, cron.allow/deny) have proper owner/permissions."
        return
    fi

    echo
    echo "※ cron-related files requiring ownership/permission adjustment:"
    echo -e "$need_fix"

    if ! ask_yes_no "Set owner to root and permissions to 640 for the above cron files? [y/N]: "; then
        log "U-22: automatic cron file owner/permission adjustments skipped."
        return
    fi

    for f in "${cron_files[@]}"; do
        [[ -e "$f" ]] || continue
        local info perms owner group
        info=$(stat -c '%a %U %G' "$f")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2}')
        group=$(echo "$info" | awk '{print $3}')

        if [[ "$owner" != "root" || "$group" != "root" || "$perms" != "640" ]]; then
            backup_file "$f"
            chown root:root "$f" 2>/dev/null || warn "U-22: failed to chown $f to root:root"
            chmod 640 "$f" 2>/dev/null || warn "U-22: failed to chmod 640 on $f"
            log "U-22: adjusted $f to root:root, 640"
        fi
    done
}

harden_u65_at() {
    echo
    echo "[U-65: at command and at.allow/deny check]"

    local at_bin="/usr/bin/at"
    if [[ -x "$at_bin" ]]; then
        local info
        info=$(stat -c '%a %U:%G' "$at_bin")
        echo "  - $at_bin ownership/permissions: $info"
        echo "    (On RHEL 9, we do NOT auto-change SUID/permissions to avoid service impact.)"
    else
        warn "U-65: $at_bin not found."
    fi

    local at_files=(
        "/etc/at.allow"
        "/etc/at.deny"
    )

    local need_fix=""
    for f in "${at_files[@]}"; do
        [[ -e "$f" ]] || continue
        local info perms owner group
        info=$(stat -c '%a %U %G' "$f")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2}')
        group=$(echo "$info" | awk '{print $3}')

        if [[ "$owner" != "root" || "$group" != "root" || "$perms" != "640" ]]; then
            need_fix+="$f → current $info\n"
        fi
    done

    if [[ -z "$need_fix" ]]; then
        log "U-65: at.allow/at.deny ownership/permissions are proper."
        return
    fi

    echo
    echo "※ at-related files requiring ownership/permission adjustment:"
    echo -e "$need_fix"

    if ! ask_yes_no "Set owner to root and permissions to 640 for the above at files? [y/N]: "; then
        log "U-65: automatic at file owner/permission adjustments skipped."
        return
    fi

    for f in "${at_files[@]}"; do
        [[ -e "$f" ]] || continue
        local info perms owner group
        info=$(stat -c '%a %U %G' "$f")
        perms=$(echo "$info" | awk '{print $1}')
        owner=$(echo "$info" | awk '{print $2}')
        group=$(echo "$info" | awk '{print $3}')

        if [[ "$owner" != "root" || "$group" != "root" || "$perms" != "640" ]]; then
            backup_file "$f"
            chown root:root "$f" 2>/dev/null || warn "U-65: failed to chown $f to root:root"
            chmod 640 "$f" 2>/dev/null || warn "U-65: failed to chmod 640 on $f"
            log "U-65: adjusted $f to root:root, 640"
        fi
    done

    # Check /usr/bin/at permissions (remove SUID if present)
    echo
    echo "▶ /usr/bin/at command permission check:"
    
    if [[ ! -x /usr/bin/at ]]; then
        echo "  - /usr/bin/at not found or not executable"
        log "U-65: /usr/bin/at not present"
        return
    fi
    
    local at_info=$(stat -c '%a %U:%G' /usr/bin/at)
    local at_perms=$(echo "$at_info" | awk '{print $1}')
    local at_owner=$(echo "$at_info" | awk '{print $2}')
    
    echo "  - Current: /usr/bin/at → $at_info"
    
    # Check if SUID is set (4xxx permissions)
    if [[ "${at_perms:0:1}" == "4" ]] || [[ $at_perms -ge 4000 ]]; then
        echo "    ✗ SUID bit is set (security risk)"
        echo "    ※ Recommended: Remove SUID and restrict to 0750"
        
        if ask_yes_no "Remove SUID from /usr/bin/at and set to 0750? [y/N]: "; then
            backup_file /usr/bin/at
            chmod 0750 /usr/bin/at 2>/dev/null || warn "U-65: failed to chmod 0750 /usr/bin/at"
            
            local new_info=$(stat -c '%a %U:%G' /usr/bin/at)
            echo "    · After change: /usr/bin/at → $new_info"
            log "U-65: removed SUID from /usr/bin/at, set to 0750"
        else
            log "U-65: /usr/bin/at SUID removal skipped by user"
        fi
    elif [[ $at_perms -le 750 && "$at_owner" == "root:root" ]]; then
        echo "    ✓ Permissions are appropriate (no SUID, restricted)"
        log "U-65: /usr/bin/at permissions OK"
    else
        echo "    ※ Current permissions may need review"
        echo "    ※ Recommended: chmod 0750 /usr/bin/at"
    fi
}

################ NFS: U-24, U-25, U-69 ################

harden_u24_u25_u69_nfs() {
    echo
    echo "[U-24/U-25/U-69: NFS services and /etc/exports check]"

    echo "▶ NFS-related systemd service units:"
    systemctl list-units --type=service --all | grep -E "nfs-server|nfs-mountd|rpc-statd" || echo "  - No related units found or they are inactive."

    if [[ ! -f /etc/exports ]]; then
        log "U-24/U-25/U-69: /etc/exports not found → NFS server functionality considered unused (OK)."
        return
    fi

    local info perms owner group
    info=$(stat -c '%a %U %G' /etc/exports)
    perms=$(echo "$info" | awk '{print $1}')
    owner=$(echo "$info" | awk '{print $2}')
    group=$(echo "$info" | awk '{print $3}')
    echo
    echo "  - /etc/exports ownership/permissions: $info (recommended: root, 644)"

    if [[ "$owner" == "root" && "$group" == "root" && "$perms" == "644" ]]; then
        log "U-69: /etc/exports already 644 root:root → no change."
    else
        if show_before_after_and_ask "U-69: /etc/exports owner/permissions" "/etc/exports → $info" "/etc/exports → 644 root:root"; then
            backup_file /etc/exports
            chown root:root /etc/exports 2>/dev/null || warn "U-69: failed to chown /etc/exports to root:root"
            chmod 644 /etc/exports 2>/dev/null || warn "U-69: failed to chmod 644 on /etc/exports"
            log "U-69: adjusted /etc/exports to 644 root:root"
        fi
    fi

    echo
    echo "▶ Suspicious patterns in /etc/exports (everyone, no_root_squash, insecure, etc.):"
    grep -E '\*|no_root_squash|insecure' /etc/exports 2>/dev/null || echo "  - No lines containing *, no_root_squash, or insecure."

    log "U-24/U-25: When NFS is used, review everyone shares and no_root_squash/insecure usage manually based on the above output."
}

################ U-26 ################

harden_u26_automountd() {
    ps -ef | grep -E "automountd|autofs" | grep -v grep || {
        log "U-24: automount/autofs not running → OK"
        return
    }

    echo "[U-24: automountd service check]"
    ps -ef | grep -E "automountd|autofs" | grep -v grep

    if ! ask_yes_no "Stop automountd/autofs service? [y/N]: "; then
        log "U-24: user skipped automountd disable"
        return
    fi

    systemctl stop autofs 2>/dev/null
    systemctl disable autofs 2>/dev/null

    log "U-26: automount/autofs service stopped & disabled"
}


################ DNS/Sendmail: U-30~32, U-33, U-34, U-70 ################

report_dns_sendmail_status() {
    echo
    echo "[U-33/U-34: DNS(named) usage and configuration report]"

    ps -ef | grep -E "named" | grep -v "grep" || echo "  - No named process found (DNS server likely not in use)."

    echo
    echo "▶ named systemd service status:"
    if systemctl list-unit-files | grep -q "^named.service"; then
        enabled_status=$(systemctl is-enabled named 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active named 2>/dev/null || echo "inactive")
        echo "  - named.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            # Check BIND Version
            echo
            echo "▶ BIND version check:"
            if command -v named &>/dev/null; then
                bind_version=$(named -v 2>/dev/null | head -1 || echo "version check failed")
                echo "  - $bind_version"
                
                # RPM Package Info
                bind_rpm=$(rpm -q bind 2>/dev/null || echo "bind package not found")
                echo "  - Package: $bind_rpm"
            else
                echo "  - named command not available"
            fi
            
            # Check Security Update
            echo
            echo "▶ BIND security updates check:"
            if command -v dnf &>/dev/null; then
                security_updates=$(dnf updateinfo list --security 2>/dev/null | grep -i bind || echo "")
                if [[ -n "$security_updates" ]]; then
                    echo "  ✗ Security updates available:"
                    echo "$security_updates"
                    echo "    ※ Apply security updates: dnf update bind bind-utils --security"
                else
                    available_updates=$(dnf check-update bind bind-utils 2>/dev/null | grep bind || echo "")
                    if [[ -n "$available_updates" ]]; then
                        echo "  - Updates available (non-security):"
                        echo "$available_updates"
                    else
                        echo "  ✓ No updates available (current version is latest)"
                    fi
                fi
            else
                echo "  - dnf command not available, unable to check updates"
            fi
            
            echo
            echo "▶ named configuration syntax check:"
            if [[ -f /etc/named.conf ]]; then
                if named-checkconf /etc/named.conf 2>&1; then
                    echo "  ✓ /etc/named.conf syntax is valid"
                else
                    echo "  ✗ /etc/named.conf has syntax errors"
                fi
            fi
            
            echo
            echo "    ※ If DNS is not in use, consider disabling it:"
            echo "      systemctl stop named"
            echo "      systemctl disable named"
            echo "      systemctl mask named"
            echo "    ※ If in use, ensure latest security patches are applied:"
            echo "      - Check: https://kb.isc.org/docs/aa-00913 (BIND 9 vulnerabilities)"
            echo "      - Update: dnf update bind bind-utils --security"
        fi
    else
        echo "  - named.service not found (BIND not installed)."
    fi

    if [[ -f /etc/named.conf ]]; then
        echo
        echo "▶ allow-transfer settings in /etc/named.conf:"
        grep -n "allow-transfer" /etc/named.conf || echo "  - No allow-transfer setting found (refer to named docs for default behavior)."

        echo
        echo "▶ zone entries with 'allow-transfer any;' in /etc/named.conf:"
        grep -n "allow-transfer.*any" /etc/named.conf || echo "  - No 'allow-transfer any;' found."
    else
        echo "  - /etc/named.conf not found."
    fi

    log "U-33: DNS(BIND) status, version, and security updates reviewed."

    if [[ -f /etc/named.conf ]]; then
        echo
        echo "▶ allow-transfer settings in /etc/named.conf:"
        grep -n "allow-transfer" /etc/named.conf || echo "  - No allow-transfer setting found (refer to named docs for default behavior)."

        echo
        echo "▶ zone entries with 'allow-transfer any;' in /etc/named.conf:"
        grep -n "allow-transfer.*any" /etc/named.conf || echo "  - No 'allow-transfer any;' found."
    else
        echo "  - /etc/named.conf not found."
    fi

    echo
    echo "[U-30~32/U-70: Sendmail/MTA usage report]"
    ps -ef | egrep "sendmail|postfix" | egrep -v "grep" || echo "  - No sendmail/postfix processes found (MTA likely not in use)."

    echo
    echo "▶ Sendmail systemd service status:"
    if systemctl list-unit-files | grep -q "^sendmail.service"; then
        enabled_status=$(systemctl is-enabled sendmail 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active sendmail 2>/dev/null || echo "inactive")
        echo "  - sendmail.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            echo "    ※ Sendmail version check:"
            sendmail_ver=$(sendmail -d0.1 -bt < /dev/null 2>/dev/null | grep Version || echo "  Version info not available")
            echo "      $sendmail_ver"
            echo "    ※ If sendmail is not in use, consider disabling it:"
            echo "      systemctl stop sendmail"
            echo "      systemctl disable sendmail"
            echo "      systemctl mask sendmail"
            echo "    ※ If in use, ensure latest security patches are applied:"
            echo "      Check http://www.sendmail.org/ or vendor security updates"
        fi
    else
        echo "  - sendmail.service not found (not installed)."
    fi

    echo
    echo "▶ Postfix systemd service status (RHEL 9 default MTA):"
    if systemctl list-unit-files | grep -q "^postfix.service"; then
        enabled_status=$(systemctl is-enabled postfix 2>/dev/null || echo "not-found")
        active_status=$(systemctl is-active postfix 2>/dev/null || echo "inactive")
        echo "  - postfix.service: enabled=$enabled_status, active=$active_status"
        
        if [[ "$enabled_status" == "enabled" || "$active_status" == "active" ]]; then
            postfix_ver=$(postconf mail_version 2>/dev/null | awk '{print $3}' || echo "unknown")
            echo "    · Postfix version: $postfix_ver"
            echo "    ※ If postfix is not in use, consider disabling it:"
            echo "      systemctl stop postfix"
            echo "      systemctl disable postfix"
            echo "      systemctl mask postfix"
            echo "    ※ If in use, ensure latest security patches are applied"
        fi
    else
        echo "  - postfix.service not found (not installed)."
    fi

    echo
    echo "▶ SMTP port (25) listening status:"
    smtp_listen=$(ss -tlnp 2>/dev/null | grep ":25 " || echo "")
    if [[ -n "$smtp_listen" ]]; then
        echo "$smtp_listen"
    else
        echo "  - Port 25 not listening (MTA not active or configured differently)."
    fi

    log "U-30~32/U-70: Sendmail/Postfix status reported; ensure MTA is needed and patched if in use."

    log "U-33/U-34/U-30~32/U-70: Only DNS/Sendmail usage reported; actual patching/relay/expn/vrfy settings should follow your mail/DNS policy."

    echo
    echo "▶ Sendmail relay restriction check:"
    if [[ -f /etc/mail/sendmail.cf ]]; then
        relay_denied=$(grep 'R\$\*' /etc/mail/sendmail.cf | grep "Relaying denied" || echo "")
        if [[ -n "$relay_denied" ]]; then
            echo "  ✓ Relay restriction configured:"
            echo "    $relay_denied"
        else
            echo "  ✗ Relay restriction NOT found in sendmail.cf"
            echo "    ※ Add the following line to /etc/mail/sendmail.cf:"
            echo "      R\$* \$#error \$@ 5.7.1 \$: \"550 Relaying denied\""
        fi
        
        echo
        echo "▶ Sendmail access control file:"
        if [[ -f /etc/mail/access ]]; then
            echo "  - /etc/mail/access exists:"
            cat /etc/mail/access | head -10
            if [[ $(wc -l < /etc/mail/access) -gt 10 ]]; then
                echo "    ... (showing first 10 lines)"
            fi
        else
            echo "  - /etc/mail/access NOT found"
            echo "    ※ Create /etc/mail/access with allowed relay hosts"
        fi
        
        if [[ -f /etc/mail/access.db ]]; then
            access_db_info=$(stat -c '%a %U:%G' /etc/mail/access.db)
            echo "  - /etc/mail/access.db: $access_db_info"
        else
            echo "  - /etc/mail/access.db NOT found"
            echo "    ※ Run: makemap hash /etc/mail/access.db < /etc/mail/access"
        fi
    else
        echo "  - /etc/mail/sendmail.cf not found (sendmail not installed or configured)"
    fi

    echo
    echo "▶ Postfix relay restriction check (RHEL 9 default MTA):"
    if command -v postconf &>/dev/null; then
        relay_restrictions=$(postconf smtpd_relay_restrictions 2>/dev/null || echo "not configured")
        mynetworks=$(postconf mynetworks 2>/dev/null || echo "not configured")
        
        echo "  - smtpd_relay_restrictions: $relay_restrictions"
        echo "  - mynetworks: $mynetworks"
        
        if [[ "$relay_restrictions" == *"reject_unauth_destination"* ]]; then
            echo "  ✓ Postfix relay restriction properly configured"
        else
            echo "  ✗ Postfix relay restriction may need review"
            echo "    ※ Recommended setting in /etc/postfix/main.cf:"
            echo "      smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
        fi
    else
        echo "  - postconf command not available (postfix not installed)"
    fi

    log "U-31: Sendmail/Postfix relay restrictions reviewed; ensure proper relay control is configured."

    echo
    echo "▶ Sendmail PrivacyOptions (restrictqrun) check:"
    if [[ -f /etc/mail/sendmail.cf ]]; then
        privacy_opts=$(grep -v '^ *#' /etc/mail/sendmail.cf | grep 'O PrivacyOptions' || echo "")
        
        if [[ -n "$privacy_opts" ]]; then
            echo "  - Current PrivacyOptions:"
            echo "    $privacy_opts"
            
            if echo "$privacy_opts" | grep -q "restrictqrun"; then
                echo "  ✓ restrictqrun option is configured"
            else
                echo "  ✗ restrictqrun option NOT found"
                echo "    ※ Add restrictqrun to PrivacyOptions in /etc/mail/sendmail.cf:"
                echo "      O PrivacyOptions=authwarnings, novrfy, noexpn, restrictqrun"
            fi
            
            if echo "$privacy_opts" | grep -q "novrfy"; then
                echo "  ✓ novrfy option is configured (VRFY command disabled)"
            else
                echo "  ✗ novrfy option NOT found (VRFY command may be enabled)"
            fi
            
            if echo "$privacy_opts" | grep -q "noexpn"; then
                echo "  ✓ noexpn option is configured (EXPN command disabled)"
            else
                echo "  ✗ noexpn option NOT found (EXPN command may be enabled)"
            fi
        else
            echo "  ✗ PrivacyOptions NOT configured in sendmail.cf"
            echo "    ※ Add the following to /etc/mail/sendmail.cf:"
            echo "      O PrivacyOptions=authwarnings, novrfy, noexpn, restrictqrun"
        fi
    else
        echo "  - /etc/mail/sendmail.cf not found (sendmail not installed or configured)"
    fi

    echo
    echo "▶ Postfix privacy settings check (RHEL 9 default MTA):"
    if command -v postconf &>/dev/null; then
        disable_vrfy=$(postconf disable_vrfy_command 2>/dev/null || echo "not configured")
        smtpd_banner=$(postconf smtpd_banner 2>/dev/null || echo "not configured")
        
        echo "  - disable_vrfy_command: $disable_vrfy"
        if [[ "$disable_vrfy" == "disable_vrfy_command = yes" ]]; then
            echo "  ✓ VRFY command is disabled"
        else
            echo "  ✗ VRFY command may be enabled"
            echo "    ※ Recommended setting in /etc/postfix/main.cf:"
            echo "      disable_vrfy_command = yes"
        fi
        
        echo "  - smtpd_banner: $smtpd_banner"
        if echo "$smtpd_banner" | grep -qiE "postfix|version"; then
            echo "    ※ Consider hiding version information in banner"
        fi
    else
        echo "  - postconf command not available (postfix not installed)"
    fi

    log "U-32: Sendmail/Postfix privacy options reviewed; ensure restrictqrun and novrfy/noexpn are configured."
    echo
    echo "▶ DNS Zone Transfer restriction check (U-34):"
    if [[ -f /etc/named.conf ]]; then
        
        # Check global allow-transfer in options block
        echo "  - Global allow-transfer settings:"
        global_transfer=$(grep -A 20 'options {' /etc/named.conf | grep 'allow-transfer' || echo "")
        
        if [[ -n "$global_transfer" ]]; then
            echo "    $global_transfer"
            
            if echo "$global_transfer" | grep -qE 'allow-transfer.*{.*any.*}'; then
                echo "  ✗ WARNING: allow-transfer is set to 'any' globally"
                echo "    ※ This allows zone transfer from any host - SECURITY RISK"
                echo "    ※ Recommended: Restrict to specific slave DNS servers only"
            elif echo "$global_transfer" | grep -qE 'allow-transfer.*{.*none.*}'; then
                echo "  ✓ allow-transfer is set to 'none' globally (secure default)"
            else
                echo "  ※ allow-transfer is restricted to specific IPs (verify these are correct)"
            fi
        else
            echo "    - No global allow-transfer setting found"
            echo "  ※ Default behavior: zone transfer allowed to all (BIND 9 default)"
            echo "  ※ Recommended: Add 'allow-transfer { none; };' in options block"
        fi
        
        # Check zone-specific allow-transfer settings
        echo
        echo "  - Zone-specific allow-transfer settings:"
        zone_transfers=$(grep -B 3 'allow-transfer' /etc/named.conf | grep -E 'zone|allow-transfer' || echo "")
        
        if [[ -n "$zone_transfers" ]]; then
            echo "$zone_transfers" | while IFS= read -r line; do
                echo "    $line"
            done
        else
            echo "    - No zone-specific allow-transfer settings found"
        fi
        
        # Check for dangerous 'allow-transfer any' patterns
        echo
        echo "  - Checking for insecure 'allow-transfer any' patterns:"
        any_patterns=$(grep -n 'allow-transfer.*any' /etc/named.conf || echo "")
        
        if [[ -n "$any_patterns" ]]; then
            echo "  ✗ CRITICAL: Found 'allow-transfer any' patterns:"
            echo "$any_patterns"
            echo "    ※ This is a security vulnerability - zone data can be transferred to any host"
            echo "    ※ Replace 'any' with specific slave DNS server IPs"
        else
            echo "  ✓ No 'allow-transfer any' patterns found"
        fi
        
        # Provide configuration example
        echo
        echo "  ※ Recommended configuration in /etc/named.conf:"
        echo "    options {"
        echo "        allow-transfer { none; };  // Block all transfers by default"
        echo "    };"
        echo "    zone \"example.com\" {"
        echo "        type master;"
        echo "        file \"/var/named/example.com.zone\";"
        echo "        allow-transfer { 192.168.1.10; 192.168.1.11; };  // Only specific slaves"
        echo "    };"
        
        # Configuration syntax check
        echo
        echo "  - named.conf syntax validation:"
        if command -v named-checkconf &>/dev/null; then
            if named-checkconf /etc/named.conf 2>&1; then
                echo "  ✓ Configuration syntax is valid"
            else
                echo "  ✗ Configuration has syntax errors (see above)"
            fi
        else
            echo "    - named-checkconf command not available"
        fi
        
    else
        echo "  - /etc/named.conf not found (BIND not configured)"
    fi

    log "U-34: DNS zone transfer restrictions reviewed; ensure allow-transfer is properly restricted."
}

################ U-68: Login Warning Banner ################

harden_banner_u68() {

    BANNER_MSG="Unauthorized access to this system is prohibited. All activities are monitored and logged."

    echo
    echo "========== U-68: Telnet / FTP / SMTP / DNS banner configuration =========="

    ################################
    # 1) /etc/motd (common banner)
    ################################
    if [[ -f /etc/motd ]]; then
        cp -p /etc/motd /etc/motd.bak.$(date +%Y%m%d%H%M%S)
        echo "$BANNER_MSG" > /etc/motd
        echo "[All] /etc/motd banner configured."
    else
        echo "[All] /etc/motd not found → creating."
        echo "$BANNER_MSG" > /etc/motd
    fi

    ################################
    # 2) Telnet banner: /etc/issue.net
    ################################
    if [[ -f /etc/issue.net ]]; then
        cp -p /etc/issue.net /etc/issue.net.bak.$(date +%Y%m%d%H%M%S)
        echo "$BANNER_MSG" > /etc/issue.net
        echo "[Telnet] /etc/issue.net banner configured."
    else
        echo "[Telnet] /etc/issue.net not found → creating."
        echo "$BANNER_MSG" > /etc/issue.net
    fi

    ################################
    # 3) FTP banner: vsftpd (ftpd_banner)
    ################################
    if [[ -f /etc/vsftpd/vsftpd.conf || -f /etc/vsftpd.conf ]]; then
        CONF=$( [[ -f /etc/vsftpd/vsftpd.conf ]] && echo /etc/vsftpd/vsftpd.conf || echo /etc/vsftpd.conf )
        cp -p "$CONF" "$CONF.bak.$(date +%Y%m%d%H%M%S)"

        if grep -q "^ftpd_banner" "$CONF"; then
            sed -i "s|^ftpd_banner=.*|ftpd_banner=\"$BANNER_MSG\"|" "$CONF"
        else
            echo "" >> "$CONF"
            echo "ftpd_banner=\"$BANNER_MSG\"" >> "$CONF"
        fi
        echo "[FTP] vsftpd ftpd_banner configured in $CONF."
    else
        echo "[FTP] No vsftpd configuration file found → FTP considered not in use."
    fi

    ################################
    # 4) SMTP banner: sendmail.cf
    ################################
    if [[ -f /etc/mail/sendmail.cf ]]; then
        cf=/etc/mail/sendmail.cf
        cp -p "$cf" "$cf.bak.$(date +%Y%m%d%H%M%S)"

        if grep -q "^O SmtpGreetingMessage" "$cf"; then
            sed -i "s|^O SmtpGreetingMessage=.*|O SmtpGreetingMessage=\"$BANNER_MSG\"|" "$cf"
        else
            echo "O SmtpGreetingMessage=\"$BANNER_MSG\"" >> "$cf"
        fi
        echo "[SMTP] sendmail SmtpGreetingMessage banner configured."
    else
        echo "[SMTP] /etc/mail/sendmail.cf not found → sendmail considered not in use."
    fi

    ################################
    # 5) DNS banner (comment) in named.conf
    ################################
    if [[ -f /etc/named.conf ]]; then
        cp -p /etc/named.conf /etc/named.conf.bak.$(date +%Y%m%d%H%M%S)
        echo "// Security Warning Banner" >> /etc/named.conf
        echo "// $BANNER_MSG" >> /etc/named.conf
        echo "[DNS] Comment-style banner added to /etc/named.conf."
    else
        echo "[DNS] /etc/named.conf not found → named/DNS considered not in use."
    fi

    echo
    echo "========== Banner configuration completed =========="
}

################ U-62: SSH Service Check ################

check_u60_ssh_service() {
    echo
    echo "[U-62: SSH service status check]"
    
    # Check if openssh-server is installed
    if ! rpm -q openssh-server &>/dev/null; then
        echo "  ✗ openssh-server is NOT installed"
        echo "  ※ Install: dnf install openssh-server"
        log "U-62: openssh-server not installed"
        return
    fi
    
    echo "  ✓ openssh-server is installed"
    
    # Check service status
    local is_active=$(systemctl is-active sshd 2>/dev/null || echo "inactive")
    local is_enabled=$(systemctl is-enabled sshd 2>/dev/null || echo "disabled")
    
    echo "  - sshd status: $is_active"
    echo "  - sshd enabled: $is_enabled"
    
    if [[ "$is_active" == "active" && "$is_enabled" == "enabled" ]]; then
        echo "  ✓ SSH service is properly configured"
        log "U-62: SSH service is active and enabled"
    else
        echo "  ※ SSH service should be active and enabled"
        echo "  ※ Commands:"
        echo "     systemctl enable --now sshd"
        log "U-62: SSH service needs to be enabled/started"
    fi
    
    # Note about legacy services
    echo
    echo "  ※ Legacy insecure services (telnet, rsh, rlogin) are handled separately"
    echo "  ※ These should be disabled/removed (see U-21, U-27, etc.)"
}

################ U-66: SNMP Service Check ################

report_u66_snmp_service() {
    echo
    echo "[U-66: SNMP service status check]"
    
    # Check SNMP process
    echo "▶ SNMP process check:"
    local snmp_ps=$(ps -ef | grep -E "snmpd|snmptrapd" | grep -v grep || true)
    if [[ -z "$snmp_ps" ]]; then
        echo "  ✓ No SNMP processes running"
    else
        echo "  ✗ SNMP processes found:"
        echo "$snmp_ps" | while read line; do
            echo "    $line"
        done
    fi
    
    # Check systemd service status
    echo
    echo "▶ SNMP systemd service status:"
    if systemctl list-unit-files | grep -q "^snmpd.service"; then
        local is_enabled=$(systemctl is-enabled snmpd 2>/dev/null || echo "disabled")
        local is_active=$(systemctl is-active snmpd 2>/dev/null || echo "inactive")
        
        echo "  - snmpd.service: enabled=$is_enabled, active=$is_active"
        
        if [[ "$is_active" == "active" || "$is_enabled" == "enabled" ]]; then
            echo "    ※ If SNMP is not needed, consider disabling:"
            echo "       systemctl stop snmpd"
            echo "       systemctl disable snmpd"
            echo "       systemctl mask snmpd"
        else
            echo "    ✓ SNMP service is not active/enabled"
        fi
    else
        echo "  ✓ snmpd.service not found (not installed)"
    fi
    
    # Check SNMP configuration files
    echo
    echo "▶ SNMP configuration files:"
    if [[ -f /etc/snmp/snmpd.conf ]]; then
        echo "  - /etc/snmp/snmpd.conf exists"
        echo "    ※ Review community strings and access controls if SNMP is in use"
    else
        echo "  ✓ /etc/snmp/snmpd.conf not found"
    fi
    
    log "U-66: SNMP service status reported (manual action required if running)"
}

################ U-67: SNMP Community String Check ################

report_u67_snmp_community() {
    echo
    echo "[U-67: SNMP community string security check]"
    
    local snmpd_conf="/etc/snmp/snmpd.conf"
    
    if [[ ! -f "$snmpd_conf" ]]; then
        echo "  ✓ $snmpd_conf not found (SNMP not configured)"
        log "U-67: SNMP configuration file not found"
        return
    fi
    
    echo "  - SNMP configuration file exists: $snmpd_conf"
    
    # Check for default community strings
    echo
    echo "▶ Default community string check:"
    
    local public_found=$(grep -E "^[[:space:]]*com2sec.*\s+public\s*$" "$snmpd_conf" || true)
    local private_found=$(grep -E "^[[:space:]]*com2sec.*\s+private\s*$" "$snmpd_conf" || true)
    
    if [[ -n "$public_found" ]]; then
        echo "  ✗ CRITICAL: Default 'public' community string found:"
        echo "$public_found" | while read line; do
            echo "    $line"
        done
        echo "    ※ This is a MAJOR security vulnerability"
    fi
    
    if [[ -n "$private_found" ]]; then
        echo "  ✗ CRITICAL: Default 'private' community string found:"
        echo "$private_found" | while read line; do
            echo "    $line"
        done
        echo "    ※ This is a MAJOR security vulnerability"
    fi
    
    if [[ -z "$public_found" && -z "$private_found" ]]; then
        echo "  ✓ No default 'public' or 'private' community strings found"
    fi
    
    # Show all community string configurations
    echo
    echo "▶ All community string configurations:"
    grep -E "^[[:space:]]*com2sec" "$snmpd_conf" | while read line; do
        echo "  $line"
    done || echo "  - No com2sec directives found"
    
    # Recommendations
    echo
    echo "▶ Security recommendations:"
    if [[ -n "$public_found" || -n "$private_found" ]]; then
        echo "  1. IMMEDIATELY change default community strings"
        echo "  2. Use complex, unpredictable community strings (at least 12 characters)"
        echo "  3. Example strong community string: Xk9#mP2$vL8@qR4"
        echo
        echo "  Manual steps:"
        echo "    vi /etc/snmp/snmpd.conf"
        echo "    (change 'public/private' to strong value)"
        echo "    systemctl restart snmpd"
    else
        echo "  1. Verify community strings are complex and unpredictable"
        echo "  2. Use at least 12 characters with mixed case, numbers, symbols"
        echo "  3. Avoid dictionary words or predictable patterns"
    fi
    
    echo
    echo "  ※ Additional security measures:"
    echo "    - Restrict SNMP access by IP address (source field)"
    echo "    - Use SNMPv3 with authentication/encryption if possible"
    echo "    - Disable SNMP if not actively used"
    
    log "U-67: SNMP community string check completed (manual remediation required)"
}



################ Run Entire Module ################

run_services_hardening() {
    log "===== Service/Network hardening start (30_services) ====="
    check_rhel9

    harden_u19_finger
    harden_ftp
    harden_banner_u68
    report_legacy_network_services
    harden_u22_cron
    harden_u65_at
    harden_u24_u25_u69_nfs
    harden_u26_automountd
    report_dns_sendmail_status
    check_u60_ssh_service
    report_u66_snmp_service
    report_u67_snmp_community

    log "===== Service/Network hardening end ====="
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_services_hardening
fi
