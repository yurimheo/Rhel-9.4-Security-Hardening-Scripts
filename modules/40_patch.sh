#!/bin/bash
# Patch Management Module (RHEL 9.x) - U-42

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../lib/common.sh"

###########################################
# U-42: Patch Policy & Security Updates
###########################################

check_patch_status_u42() {
    echo
    echo "[U-42: Patch Policy & Security Update Verification]"

    # OS version information
    echo
    echo "▶ Operating System version:"
    if [[ -f /etc/redhat-release ]]; then
        cat /etc/redhat-release
    fi
    
    # Subscription status check
    echo
    echo "▶ Subscription status:"
    if command -v subscription-manager &>/dev/null; then
        sub_status=$(subscription-manager status 2>/dev/null | grep "Overall Status" || echo "Status check failed")
        echo "  $sub_status"
    fi
    
    # Show detailed security advisories if available
    if [[ "$sec_rc" -eq 100 ]]; then
        echo
        echo "▶ Available security updates:"
        dnf updateinfo list security --available 2>/dev/null | head -20
        
        echo
        echo "▶ Critical/Important advisories:"
        dnf updateinfo list --security 2>/dev/null | grep -iE "critical|important" | head -10
    fi

    # Ensure DNF exists
    if ! command -v dnf >/dev/null 2>&1; then
        warn "U-42: 'dnf' command not found → Not a standard RHEL 9.x environment."
        return
    fi

    # Run security update check
    local security_info sec_rc
    dnf check-update --security -q >/tmp/.hardening_dnf_security_check 2>&1
    sec_rc=$?

    case "$sec_rc" in
        0)
            security_info="No security updates available (exit code 0)"
            ;;
        100)
            security_info="Security updates available (exit code 100)"
            ;;
        *)
            security_info="Error while checking updates (exit code $sec_rc)"
            ;;
    esac

    echo "  - Security Update Status : $security_info"

    ############################################################
    # Ask to apply patches ONLY when updates exist (exit 100)
    ############################################################
    if [[ "$sec_rc" -eq 100 ]]; then
        echo
        if ask_yes_no "Apply security updates now using 'dnf -y update --security'?"; then
            log "U-42: Starting 'dnf -y update --security'"
            if dnf -y update --security; then
                log "U-42: Security update completed successfully"
                echo "  → Security updates have been applied."
            else
                warn "U-42: Security update failed (check logs)"
                echo "  → An error occurred while applying updates."
            fi
        else
            log "U-42: User chose not to apply security updates"
            echo "  → Security updates were not applied."
        fi

    elif [[ "$sec_rc" -ne 0 ]]; then
        echo
        echo "※ Failed to determine update status."
        echo "   Check /tmp/.hardening_dnf_security_check for details."
    fi
}

###########################################
# Runner
###########################################

run_patch_hardening() {
    log "===== Patch Hardening Started (40_patch) ====="
    check_rhel9
    check_patch_status_u42
    log "===== Patch Hardening Finished ====="
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_patch_hardening
fi
