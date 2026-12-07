#!/usr/bin/env bash
# Thư viện dùng chung cho bộ audit CIS BIND 9.11
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -d "$ROOT/../../cis-bind-audit" ]]; then
  LAB_ROOT="$(cd "$ROOT/../.." && pwd)"
else
  LAB_ROOT="$ROOT"
fi
WORK="${WORK:-$LAB_ROOT/.group6-topology}"
STATE_ENV="${CIS_STATE_ENV:-$WORK/state.env}"
KEY_OVERRIDE="${CIS_SSH_KEY:-${KEY_FILE:-}}"
# shellcheck disable=SC1091
source "$STATE_ENV"

RESULT_LEDGER="${CIS_REPORT_DIR:-$LAB_ROOT/report}/evidence/audit_results.env"

KEY_FILE="${KEY_OVERRIDE:-${KEY_FILE:-$LAB_ROOT/group6-keypair.pem}}"
SSH_USER="${CIS_SSH_USER:-${SSH_USER:-rocky}}"
SSH_OPTS=(-i "$KEY_FILE" -o StrictHostKeyChecking=accept-new
          -o UserKnownHostsFile="$WORK/known_hosts"
          -o ConnectTimeout=10 -o ServerAliveInterval=15
          -o LogLevel=ERROR -o BatchMode=yes)

r_ns1()      { ssh "${SSH_OPTS[@]}" "$SSH_USER@$NS1_PUB" "$@"; }
r_ns2()      { ssh "${SSH_OPTS[@]}" "$SSH_USER@$NS2_PUB" "$@"; }
r_client()   { ssh "${SSH_OPTS[@]}" "$SSH_USER@$CLI_PUB" "$@"; }
r_attacker() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$ATK_PUB" "$@"; }

# Màu sắc ANSI
C_RESET=$'\033[0m'
C_BOLD=$'\033[1m'
C_CYAN=$'\033[1;36m'
C_BLUE=$'\033[1;34m'
C_GREEN=$'\033[1;32m'
C_RED=$'\033[1;31m'
C_YELLOW=$'\033[1;33m'
C_MAGENTA=$'\033[1;35m'

hr() { printf "${C_CYAN}%s${C_RESET}\n" '============================================================'; }

title() { # code, name, meta, hosts
  hr
  printf " ${C_BOLD}CIS %-5s - %s${C_RESET}\n" "$1" "$2"
  printf " ${C_YELLOW}%s${C_RESET}\n" "$3"
  printf " ${C_MAGENTA}May ap dung: %s${C_RESET}\n" "$4"
  hr
}

cmd() { printf "\n${C_BLUE}[cmd]${C_RESET} %s\n" "$*"; }

record_verdict() { # code, PASS/FAIL, reason
  local code="$1"
  local status="$2"
  local reason="$3"

  mkdir -p "$(dirname "$RESULT_LEDGER")"
  if [[ -f "$RESULT_LEDGER" ]]; then
    sed -i "/^RESULT_${code//./_}=/d" "$RESULT_LEDGER" 2>/dev/null || true
  fi
  printf 'RESULT_%s="%s|%s"\n' "${code//./_}" "$status" "$reason" >> "$RESULT_LEDGER"

  printf "\n${C_CYAN}------------------------------------------------------------${C_RESET}\n"
  if [[ "$status" == "PASS" ]]; then
    printf "${C_GREEN}KET LUAN: [PASS] - %s${C_RESET}\n" "$reason"
  else
    printf "${C_RED}KET LUAN: [FAIL] - %s${C_RESET}\n" "$reason"
  fi
}
