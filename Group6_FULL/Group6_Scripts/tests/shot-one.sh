#!/usr/bin/env bash
# Lưu output của một audit thật; không thay thế kết quả của lần audit đầy đủ.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "$HERE/../../.." && pwd)"
code="${1:?Dùng: shot-one.sh <mã CIS>}"
[[ $code =~ ^(10|[1-9])\.[0-9]+$ ]] || { echo 'Mã CIS không hợp lệ' >&2; exit 2; }
out="${CIS_REPORT_DIR:-$LAB_ROOT/report}"
mkdir -p "$out/terminal"
rc=0
"${PYTHON:-python3}" "$LAB_ROOT/cis-bind-audit/lab.py" --out "$out/shots/$code" \
  audit --only "$code" 2>&1 | tee "$out/terminal/$code.txt" || rc=$?
evidence="$out/shots/$code/evidence/$code.txt"
if [[ -f $evidence ]]; then
  cat "$evidence" | tee -a "$out/terminal/$code.txt"
fi
if [[ -n ${CIS_CAPTURE_DONE:-} ]]; then printf '%s\n' "$rc" > "$CIS_CAPTURE_DONE"; fi
exit "$rc"
