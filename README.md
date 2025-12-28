# RHEL 9.4 Security Hardening Scripts

Automated security hardening and verification scripts for Red Hat Enterprise Linux 9.4 based on Korean government security guidelines.

## Directory Structure
```
hardening/
├── lib/
│   └── common.sh              # Common functions and utilities
├── modules/                    # Hardening modules
│   ├── 10_accounts.sh         # Account management (U-01~U-04, U-44~U-54)
│   ├── 20_files_dirs.sh       # File/directory permissions (U-05~U-18, U-55~U-59)
│   ├── 30_services.sh         # Service management (U-19~U-34, U-60~U-70)
│   ├── 40_patch.sh            # Patch management (U-42)
│   └── 50_logs.sh             # Log management (U-43, U-72)
├── verify/                     # Verification scripts
│   ├── verify_10_accounts.sh
│   ├── verify_20_files_dirs.sh
│   ├── verify_30_services.sh
│   ├── verify_40_patch.sh
│   └── verify_50_logs.sh
├── rhel9_hardening_all.sh     # Main hardening script
└── rhel9_verify_all.sh        # Comprehensive verification script
```

## Features

- **U-01 to U-72**: Covers all security items from Korean government guidelines
- **Automated Hardening**: Interactive security configuration with user confirmation
- **Verification**: Comprehensive security posture verification with color-coded output
- **Backup**: Automatic backup before any changes
- **RHEL 9.4 Optimized**: Uses systemd, faillock, pwquality for modern RHEL

## Usage

### Run Full Hardening
```bash
cd /opt/hardening
sudo ./rhel9_hardening_all.sh
```

### Run Verification Only
```bash
cd /opt/hardening
sudo ./rhel9_verify_all.sh
```

### Run Individual Modules
```bash
# Account hardening only
sudo ./modules/10_accounts.sh

# File/directory hardening only
sudo ./modules/20_files_dirs.sh

# Service hardening only
sudo ./modules/30_services.sh
```

## Security Items Coverage

### Account Management (U-01 ~ U-54)
- SSH root login restriction
- Password complexity and aging policies
- Account lockout threshold
- Shadow password usage
- UID/GID management
- Session timeout

### File and Directory Management (U-05 ~ U-59)
- System file permissions (/etc/passwd, /etc/shadow, /etc/hosts)
- Root home directory permissions
- Home directory ownership
- UMASK settings
- hosts.equiv/.rhosts removal

### Service Management (U-19 ~ U-70)
- Legacy service disabling (finger, r-commands, NIS, NFS)
- FTP security configuration
- DNS/Sendmail security
- Cron/at file permissions
- Login banners

### Patch Management (U-42)
- Security update verification
- DNF package management

### Log Management (U-43, U-72)
- rsyslog configuration
- Log file review policies

## Requirements

- RHEL 9.4 or compatible (Rocky Linux 9, AlmaLinux 9)
- Root privileges
- systemd-based system

## Important Notes

- **Always test in non-production environment first**
- Review each change before applying
- Backup files are created automatically in `/root/hardening_backup_YYYYMMDD_HHMMSS/`
- Some items require manual review (marked as INFO in verification)

## Verification Output

The verification script provides color-coded results:
- ✓ **PASS** (Green): Security requirement met
- ✗ **FAIL** (Red): Security requirement not met
- ⚠ **WARN** (Yellow): Warning or unable to verify
- ℹ **INFO** (Blue): Informational, manual review required

## License

Internal use only - Based on Korean government security guidelines

## Author

Security Team - 2025

## Version

1.0.0 - Initial release
