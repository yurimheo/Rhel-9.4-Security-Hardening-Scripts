#!/bin/bash
# 공통 유틸 함수 라이브러리
# /opt/hardening/lib/common.sh

LOG_FILE="/var/log/rhel9_hardening.log"

log() {
    local msg="$1"
    echo "$(date '+%F %T') [INFO] $msg" | tee -a "$LOG_FILE"
}

warn() {
    local msg="$1"
    echo "$(date '+%F %T') [WARN] $msg" | tee -a "$LOG_FILE" >&2
}

backup_file() {
    local file="$1"
    if [[ -f "$file" ]]; then
        local backup="${file}.$(date +%F_%H%M%S).bak"
        cp -p "$file" "$backup"
        log "백업: $file -> $backup"
    else
        warn "백업 생략: $file 이(가) 존재하지 않음"
    fi
}

ask_yes_no() {
    local prompt="$1"
    local def="${2:-N}"   # 기본값 N
    local ans
    read -rp "$prompt [y/N]: " ans || true
    [[ -z "$ans" ]] && ans="$def"

    case "$ans" in
        y|Y) return 0 ;;
        *)   return 1 ;;
    esac
}

check_rhel9() {
    if [[ -f /etc/redhat-release ]] && grep -q "release 9" /etc/redhat-release; then
        log "RHEL 9.x 환경 확인됨"
    else
        warn "RHEL 9.x 환경이 아닐 수 있습니다."
        if ! ask_yes_no "그래도 계속 진행할까요?"; then
            exit 1
        fi
    fi
}

