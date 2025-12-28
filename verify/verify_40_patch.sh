#!/bin/bash
# Patch Verification Module
# /opt/hardening/verify/verify_40_patch.sh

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
        "Good")    color="$GREEN" ;;
        "Weak")    color="$RED" ;;
        "Warning") color="$YELLOW" ;;
        "Info")    color="$NC" ;;
        *)         color="$NC" ;;
    esac

    printf "%-10s %-40s ${color}%-15s${NC} %-30s\n" "$item" "$desc" "$status" "$value"
}

################ U-42: Security Updates ################
verify_u42_security_updates() {
    if ! command -v dnf >/dev/null 2>&1; then
        print_result "U-42" "Package manager (dnf)" "Warning" "dnf not found"
        return
    fi

    local tmp="/tmp/.hardening_dnf_security_check"
    dnf check-update --security -q >"$tmp" 2>&1
    local rc=$?

    local status value

    case "$rc" in
        0)
            status="Good"
            value="No security updates available"
            ;;
        100)
            status="Weak"
            # Rough count of candidate packages (filter out noise/blank lines)
            local sec_count
            sec_count=$(grep -Ev '^(Last metadata|$)' "$tmp" | wc -l)
            value="${sec_count} security updates available"
            ;;
        *)
            status="Warning"
            value="Failed to check (exit $rc)"
            ;;
    esac

    print_result "U-42" "Security update status" "$status" "$value"

    if [[ "$rc" -eq 100 ]]; then
        echo "   [Security update sample (top 5)]"
        grep -Ev '^(Last metadata|$)' "$tmp" | head -5 | sed 's/^/   /'
    elif [[ "$rc" -ne 0 ]]; then
        echo "   (See $tmp for details.)"
    fi
}

################ Additional Patch Information ################
verify_patch_additional() {
    if ! command -v dnf >/dev/null 2>&1; then
        return
    fi

    local tmp="/tmp/.hardening_dnf_all_check"
    dnf check-update -q >"$tmp" 2>&1
    local rc=$?

    local value
    case "$rc" in
        0)
            value="All packages up to date"
            ;;
        100)
            local cnt
            cnt=$(grep -Ev '^(Last metadata|$)' "$tmp" | wc -l)
            value="${cnt} updates available"
            ;;
        *)
            value="Failed to check (exit $rc)"
            ;;
    esac
    print_result "PATCH" "Overall update status" "Info" "$value"

    # Last update time (dnf history)
    local last_update
    last_update=$(dnf history list 2>/dev/null | grep -E ' upgrade | update ' | head -1 | awk '{print $5, $6}')
    [[ -z "$last_update" ]] && last_update="No record"
    print_result "PATCH" "Last update time" "Info" "$last_update"

    # Enabled repositories
    local repo_count
    repo_count=$(dnf repolist enabled 2>/dev/null | grep -c '^[a-zA-Z0-9]')
    print_result "PATCH" "Enabled repositories" "Info" "${repo_count} repos"
    echo
    echo "   [Enabled Repo list (top 5)]"
    dnf repolist enabled 2>/dev/null \
        | grep '^[a-zA-Z0-9]' \
        | awk '{print "   "$1" ("$2")"}' \
        | head -5
}

################ Kernel Information ################
verify_kernel_info() {
    local current_kernel
    current_kernel=$(uname -r)
    local installed_kernels
    installed_kernels=$(rpm -qa | grep '^kernel-[0-9]' | wc -l)

    print_result "KERNEL" "Current kernel" "Info" "$current_kernel"
    print_result "KERNEL" "Installed kernels" "Info" "${installed_kernels} kernels"

    local latest_kernel
    latest_kernel=$(rpm -q kernel --last 2>/dev/null | head -1 | awk '{print $1}' | sed 's/kernel-//')

    if [[ -n "$latest_kernel" && "$current_kernel" == "$latest_kernel" ]]; then
        print_result "KERNEL" "Using latest kernel" "Good" "Up to date"
    elif [[ -n "$latest_kernel" ]]; then
        print_result "KERNEL" "Using latest kernel" "Warning" "Reboot may be required"
    else
        print_result "KERNEL" "Using latest kernel" "Warning" "Unable to determine"
    fi
}

################ Automatic Update Settings ################
verify_auto_update() {
    local status="Info"
    local value=""

    if rpm -q dnf-automatic >/dev/null 2>&1; then
        if systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
            local state
            state=$(systemctl is-active dnf-automatic.timer)
            value="dnf-automatic enabled ($state)"
        else
            value="dnf-automatic installed, disabled"
        fi
    else
        value="dnf-automatic not installed (manual updates)"
    fi

    print_result "AUTOUPD" "Automatic update setting" "$status" "$value"
}

################ Key Package Versions ################
verify_critical_packages() {
    local packages=("openssl" "openssh-server" "glibc" "systemd")

    echo
    echo "   [Key package versions]"
    for pkg in "${packages[@]}"; do
        if rpm -q "$pkg" >/dev/null 2>&1; then
            local ver
            ver=$(rpm -q "$pkg" --qf '%{VERSION}-%{RELEASE}')
            echo "   $pkg : $ver"
        else
            echo "   $pkg : not installed"
        fi
    done
}

################ Main ################
verify_patch() {
    print_header "Patch Management Security Verification Report"
    echo "Generated at: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname    : $(hostname)"
    echo

    print_table_header

    # U-42: security updates
    verify_u42_security_updates

    echo
    # Additional patch information
    verify_patch_additional

    echo
    # Kernel & auto-update
    verify_kernel_info
    verify_auto_update

    # Key packages
    verify_critical_packages

    echo
    echo "=========================================="
    echo "Verification complete"
    echo "=========================================="
    echo
    echo "Hint:"
    echo "  - Apply only security updates :  dnf -y update --security"
    echo "  - Apply all available updates :  dnf -y update"
    echo 
}

# Run directly
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    verify_patch
fi
