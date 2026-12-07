#!/usr/bin/env bash
# CLI cũ của báo cáo; dùng chung checklist/runner để không có hai cách kết luận.
# Dùng: ./tests/audit.sh <mã|all|infra|summary>
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "$HERE/../../.." && pwd)"
out="${CIS_REPORT_DIR:-$LAB_ROOT/report}"
py="${PYTHON:-python3}"
case "${1:-}" in
  all) exec "$py" "$LAB_ROOT/cis-bind-audit/lab.py" --out "$out" audit ;;
  infra) exec "$py" "$LAB_ROOT/cis-bind-audit/lab.py" status --refresh ;;
  summary)
    exec "$py" - "$out/results.json" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
if not p.exists():
    sys.exit('Chưa có audit đầy đủ. Chạy tests/audit.sh all trước.')
data=json.loads(p.read_text())
print('Lần audit đầy đủ:',data['generated_at'])
for c in data['controls']:
    print(f"{c['id']:<5} {c['status']:<6} {c['title']}")
s=data['summary']
print(f"PASS {s['pass']}/{s['total']} | FAIL {s['fail']} | ERROR {s['error']} | N/A {s['na']}")
sys.exit(1 if s['fail'] else 2 if s['error'] else 0)
PY
    ;;
  *)
    code="${1:-}"
    [[ $code =~ ^(10|[1-9])\.[0-9]+$ ]] || { echo 'Dùng: audit.sh <mã|all|infra|summary>' >&2; exit 2; }
    exec "$py" "$LAB_ROOT/cis-bind-audit/lab.py" --out "$out/checks/$code" audit --only "$code"
    ;;
esac
