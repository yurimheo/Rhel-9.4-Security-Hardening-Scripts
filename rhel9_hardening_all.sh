#!/bin/bash
# RHEL 9.4 Hardening Playbook
# /opt/hardening/rhel9_hardening_all.sh

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$BASE_DIR/lib/common.sh"
. "$BASE_DIR/modules/10_accounts.sh"
. "$BASE_DIR/modules/20_files_dirs.sh"
. "$BASE_DIR/modules/30_services.sh"
. "$BASE_DIR/modules/40_patch.sh"
. "$BASE_DIR/modules/50_logs.sh"

main_menu() {
    echo
    echo "============================="
    echo " RHEL 9.4 Hardening Playbook "
    echo "============================="
    echo "1) account management hardening"
    echo "2) File/Directory Hardening"
    echo "3) Service/Network Hardening"
    echo "4) Patch Management Hardening (U-42)"
    echo "5) Log Management Hardening (U-43, U-72)"
    echo "6) Full execution"
    echo "q) quit"
    echo
    read -rp "Select: " ans

    case "$ans" in
	1) run_accounts_hardening ;;
    2) run_files_dirs_hardening ;;
    3) run_services_hardening ;;
    4) run_patch_hardening ;;
    5) run_logs_hardening ;;
    6) run_accounts_hardening; run_files_dirs_hardening; run_services_hardning; run_patch_hardening; run_logs_hardening ;;
    q|Q) exit 0 ;;
    esac

}

main() {
    log "===== RHEL 9.4 Hardening Playbook Start ====="
    check_rhel9

    if [[ "$#" -gt 0 ]]; then
        case "$1" in
            accounts) run_accounts_hardening ;;
            all)      run_accounts_hardening ;;
            *)        main_menu ;;
        esac
    else
        main_menu
    fi

    log "===== RHEL 9.4 Hardening Playbook End ====="
}

main "$@"

