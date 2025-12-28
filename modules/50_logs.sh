#!/bin/bash
# Log Management Hardening Module (RHEL 9.x) - U-43, U-72

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

########################################
# Helper: show current/target and ask
########################################
show_before_after_and_ask() {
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
        log "$title: user chose to skip (no changes applied)"
        return 1
    fi
}

########################################
# U-43: Log Review / Reporting (display only)
#
# Guide:
#  1) Check utmp, wtmp, btmp → login / failed login history
#  2) Check sulog           → unauthorized su attempts
#  3) Check xferlog         → unauthorized FTP access
#
# Script:
#  - NO file creation
#  - NO configuration changes
#  - Only prints useful log summaries to the screen
########################################
harden_u43_log_review_policy() {
    echo
    echo "[U-43: Log Review & Reporting (display only)]"
    echo "This step does not create any files and does not change configuration."
    echo "It only displays log information that should be reviewed regularly."
    echo

    echo "=============================="
    echo "1) Login history (utmp / wtmp)"
    echo "=============================="
    if command -v last >/dev/null 2>&1; then
        last -n 20 2>/dev/null || echo "(failed to read utmp/wtmp with 'last')"
    else
        echo "'last' command not found"
    fi
    echo

    echo "=============================="
    echo "2) Failed login attempts (btmp)"
    echo "=============================="
    if [[ -f /var/log/btmp ]]; then
        if command -v lastb >/dev/null 2>&1; then
            lastb -n 20 2>/dev/null || echo "(failed to read btmp with 'lastb')"
        else
            echo "'lastb' command not found"
        fi
    else
        echo "/var/log/btmp not found (no failed-login log file)"
    fi
    echo

    echo "=============================="
    echo "3) su command usage (sulog)"
    echo "=============================="
    if [[ -f /var/log/sulog ]]; then
        tail -n 20 /var/log/sulog 2>/dev/null || echo "(failed to read /var/log/sulog)"
    else
        echo "/var/log/sulog not found (su logging may not be enabled)"
    fi
    echo

    echo "=============================="
    echo "4) FTP transfer log (xferlog)"
    echo "=============================="
    if [[ -f /var/log/xferlog ]]; then
        tail -n 20 /var/log/xferlog 2>/dev/null || echo "(failed to read /var/log/xferlog)"
    else
        echo "/var/log/xferlog not found (FTP service likely not in use)"
    fi
    echo

    log "U-43: log review information displayed (no files created)"
}

########################################
# U-72: rsyslog log policy
#
# Baseline rules to be ensured:
#   *.info;mail.none;authpriv.none;cron.none    /var/log/messages
#   authpriv.*                                  /var/log/secure
#   mail.*                                      /var/log/maillog
#   cron.*                                      /var/log/cron
#   *.alert                                     /dev/console
#   *.emerg                                     *
#
# Behavior:
#   - Check if each rule exists in /etc/rsyslog.conf or /etc/rsyslog.d/*
#   - If any are missing, append them to /etc/rsyslog.d/hardening.conf
#     after user confirmation, then restart rsyslog.
########################################
harden_u72_rsyslog_policy() {
    echo
    echo "[U-72: rsyslog log policy verification]"

    if ! command -v rsyslogd >/dev/null 2>&1 && ! systemctl list-unit-files 2>/dev/null | grep -q rsyslog; then
        warn "U-72: rsyslog service not installed/detected → journald-only environment (no changes applied)"
        return
    fi

    local rules=(
        "*.info;mail.none;authpriv.none;cron.none    /var/log/messages"
        "authpriv.*                                  /var/log/secure"
        "mail.*                                      /var/log/maillog"
        "cron.*                                      /var/log/cron"
        "*.alert                                     /dev/console"
        "*.emerg                                     *"
    )

    local search_paths=()
    [[ -f /etc/rsyslog.conf ]] && search_paths+=("/etc/rsyslog.conf")
    [[ -d /etc/rsyslog.d ]] && search_paths+=("/etc/rsyslog.d")

    echo "  - rsyslog configuration paths:"
    for p in "${search_paths[@]}"; do
        echo "    - $p"
    done

    local missing_rules=()
    local r

    # Check existence of each rule
    for r in "${rules[@]}"; do
        local found=0
        for p in "${search_paths[@]}"; do
            if [[ -f "$p" ]]; then
                grep -qF "$r" "$p" 2>/dev/null && found=1 && break
            elif [[ -d "$p" ]]; then
                grep -R -qF "$r" "$p" 2>/dev/null && found=1 && break
            fi
        done
        if [[ "$found" -eq 0 ]]; then
            missing_rules+=("$r")
        fi
    done

    if [[ "${#missing_rules[@]}" -eq 0 ]]; then
        echo
        echo "[U-72 summary]"
        echo "  - Current : All baseline rsyslog rules (messages/secure/maillog/cron/console/emerg) are present."
        echo "  - Target  : Keep current configuration (no changes required)."
        log "U-72: all baseline rsyslog rules already present → no action required"
        return
    fi

    echo
    echo "The following baseline rsyslog rules are missing and should be added:"
    for r in "${missing_rules[@]}"; do
        echo "  - $r"
    done

    local conf_file="/etc/rsyslog.d/hardening.conf"
    local current="Some baseline rsyslog rules are missing; $conf_file not fully configured."
    local target="Append missing rules to $conf_file and restart rsyslog."

    if ! show_before_after_and_ask "U-72: Add baseline rsyslog rules" "$current" "$target"; then
        return
    fi

    # Backup existing hardening.conf if present
    if [[ -f "$conf_file" ]]; then
        backup_file "$conf_file"
    fi

    {
        echo "# Baseline log rules added by hardening script (U-72)"
        echo "# $(date '+%Y-%m-%d %H:%M:%S')"
        for r in "${missing_rules[@]}"; do
            echo "$r"
        done
        echo
    } >> "$conf_file"

    log "U-72: missing rsyslog rules appended to $conf_file"

    echo
    echo "Restarting rsyslog service to apply the new configuration..."
    if systemctl restart rsyslog 2>/dev/null; then
        log "U-72: rsyslog restarted successfully"
        echo "  → rsyslog restart completed."
    else
        warn "U-72: failed to restart rsyslog (please run 'systemctl restart rsyslog' manually)"
        echo "  → Failed to restart rsyslog. Please check manually."
    fi
}

################ U-43: Log Review and Reporting ################

check_log_review_policy_u43() {
    echo
    echo "[U-43: Log review and reporting policy check]"
    
    # Check if key log files exist and are being updated
    echo
    echo "▶ Critical log files status:"
    
    # wtmp (successful logins)
    if [[ -f /var/log/wtmp ]]; then
        wtmp_size=$(stat -c%s /var/log/wtmp)
        wtmp_mod=$(stat -c%y /var/log/wtmp | cut -d' ' -f1,2)
        echo "  - /var/log/wtmp: ${wtmp_size} bytes, last modified: $wtmp_mod"
    else
        echo "  ✗ /var/log/wtmp not found - login tracking unavailable"
    fi
    
    # btmp (failed logins)
    if [[ -f /var/log/btmp ]]; then
        btmp_size=$(stat -c%s /var/log/btmp)
        btmp_mod=$(stat -c%y /var/log/btmp | cut -d' ' -f1,2)
        echo "  - /var/log/btmp: ${btmp_size} bytes, last modified: $btmp_mod"
    else
        echo "  ✗ /var/log/btmp not found - failed login tracking unavailable"
    fi
    
    # lastlog
    if [[ -f /var/log/lastlog ]]; then
        lastlog_size=$(stat -c%s /var/log/lastlog)
        echo "  - /var/log/lastlog: ${lastlog_size} bytes"
    else
        echo "  ✗ /var/log/lastlog not found"
    fi
    
    # secure (authentication logs)
    if [[ -f /var/log/secure ]]; then
        secure_size=$(stat -c%s /var/log/secure)
        secure_mod=$(stat -c%y /var/log/secure | cut -d' ' -f1,2)
        echo "  - /var/log/secure: ${secure_size} bytes, last modified: $secure_mod"
    else
        echo "  ✗ /var/log/secure not found - authentication logs unavailable"
    fi
    
    # Check logging services
    echo
    echo "▶ Logging services status:"
    
    rsyslog_status=$(systemctl is-active rsyslog 2>/dev/null || echo "inactive")
    echo "  - rsyslog: $rsyslog_status"
    if [[ "$rsyslog_status" != "active" ]]; then
        echo "    ✗ rsyslog is not running - system logging may be disabled"
    fi
    
    journald_status=$(systemctl is-active systemd-journald 2>/dev/null || echo "inactive")
    echo "  - systemd-journald: $journald_status"
    if [[ "$journald_status" != "active" ]]; then
        echo "    ✗ journald is not running - journal logging may be disabled"
    fi
    
    # Check recent login activity
    echo
    echo "▶ Recent login activity summary:"
    
    echo "  - Last 10 successful logins:"
    if command -v last &>/dev/null && [[ -f /var/log/wtmp ]]; then
        last -10 2>/dev/null | head -11 || echo "    Unable to retrieve login history"
    else
        echo "    'last' command or wtmp file unavailable"
    fi
    
    echo
    echo "  - Last 10 failed login attempts:"
    if command -v lastb &>/dev/null && [[ -f /var/log/btmp ]]; then
        lastb -10 2>/dev/null | head -11 || echo "    No failed login attempts or btmp unavailable"
    else
        echo "    'lastb' command or btmp file unavailable"
    fi
    
    # Check su/sudo activity
    echo
    echo "▶ Privilege escalation activity (last 10 su/sudo events):"
    
    if [[ -f /var/log/secure ]]; then
        echo "  - Recent su command usage:"
        grep 'su:.*session opened' /var/log/secure* 2>/dev/null | tail -10 | while read line; do
            echo "    $line"
        done || echo "    No su activity found"
        
        echo
        echo "  - Recent sudo command usage:"
        grep 'sudo:.*COMMAND' /var/log/secure* 2>/dev/null | tail -10 | while read line; do
            echo "    $line"
        done || echo "    No sudo activity found"
    else
        echo "  - /var/log/secure not available for privilege escalation review"
    fi
    
    # Check authentication failures
    echo
    echo "▶ Recent authentication failures (last 10):"
    if [[ -f /var/log/secure ]]; then
        grep -iE 'failed|failure|invalid' /var/log/secure* 2>/dev/null | tail -10 | while read line; do
            echo "  $line"
        done || echo "  No authentication failures found"
    else
        echo "  - /var/log/secure not available"
    fi
    
    # Check FTP access logs if vsftpd is used
    echo
    echo "▶ FTP access log review:"
    if [[ -f /var/log/xferlog ]]; then
        xferlog_lines=$(wc -l < /var/log/xferlog 2>/dev/null || echo 0)
        echo "  - /var/log/xferlog: $xferlog_lines entries"
        if [[ $xferlog_lines -gt 0 ]]; then
            echo "  - Recent FTP transfers (last 5):"
            tail -5 /var/log/xferlog 2>/dev/null | while read line; do
                echo "    $line"
            done
        fi
    elif [[ -f /var/log/vsftpd.log ]]; then
        echo "  - /var/log/vsftpd.log exists, recent entries:"
        tail -5 /var/log/vsftpd.log 2>/dev/null | while read line; do
            echo "    $line"
        done
    else
        echo "  - No FTP logs found (FTP service likely not in use)"
    fi
    
    # Check log rotation configuration
    echo
    echo "▶ Log rotation configuration:"
    if [[ -f /etc/logrotate.d/syslog ]]; then
        echo "  ✓ /etc/logrotate.d/syslog exists"
        rotate_config=$(grep -E 'rotate|daily|weekly|monthly' /etc/logrotate.d/syslog | head -3)
        echo "  Configuration:"
        echo "$rotate_config" | while read line; do
            echo "    $line"
        done
    else
        echo "  ✗ /etc/logrotate.d/syslog not found - log rotation may not be configured"
    fi
    
    # Check journal storage
    echo
    echo "▶ Journal (systemd-journald) status:"
    if command -v journalctl &>/dev/null; then
        journal_size=$(journalctl --disk-usage 2>/dev/null | grep -oP '\d+\.\d+[GM]' || echo "unknown")
        echo "  - Journal disk usage: $journal_size"
        
        if [[ -f /etc/systemd/journald.conf ]]; then
            max_use=$(grep -E '^SystemMaxUse' /etc/systemd/journald.conf 2>/dev/null || echo "SystemMaxUse not configured")
            max_retention=$(grep -E '^MaxRetentionSec' /etc/systemd/journald.conf 2>/dev/null || echo "MaxRetentionSec not configured")
            echo "  - $max_use"
            echo "  - $max_retention"
        fi
    else
        echo "  - journalctl command not available"
    fi
    
    # Recommendations
    echo
    echo "▶ Log review policy recommendations:"
    echo "  1. Establish regular log review schedule (daily for critical systems)"
    echo "  2. Review authentication logs (wtmp, btmp, secure) for:"
    echo "     - Unusual login times or locations"
    echo "     - Multiple failed login attempts"
    echo "     - Unauthorized privilege escalation"
    echo "  3. Create automated log analysis reports using:"
    echo "     - Custom scripts to parse and summarize key events"
    echo "     - Tools like logwatch, fail2ban for automated monitoring"
    echo "  4. Maintain log retention for compliance (typically 90+ days)"
    echo "  5. Implement centralized logging (rsyslog forwarding, SIEM)"
    echo "  6. Document incident response procedures for suspicious activity"
    echo "  7. Example review command:"
    echo "     # Generate daily security log summary"
    echo "     last -20; lastb -20; grep 'sudo\\|su:' /var/log/secure* | tail -20"
    
    log "U-43: Log review policy and current log status assessed."
}


########################################
# Runner (used by master playbook)
########################################
run_logs_hardening() {
    log "===== Log hardening started (50_logs) ====="
    check_rhel9
    harden_u43_log_review_policy
    harden_u72_rsyslog_policy
    check_log_review_policy_u43
    echo
    log "===== Log hardening finished ====="
}

########################################
# If executed directly
########################################
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_logs_hardening
fi
