#!/usr/bin/env python3
"""Chạy audit: python runner/run.py [--only 1.2,5.1] [--out report] [--state-env ...]
Mã thoát: 0 = không FAIL/ERROR, 1 = có FAIL, 2 = chỉ có ERROR (xem evaluate.exit_code_for).
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate as ev  # noqa: E402
import report  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None, execute=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--checklist", default=str(ROOT / "checklist" / "checklist.yaml"))
    ap.add_argument("--state-env", default=None, help="mặc định .group6-topology/state.env hoặc $CIS_STATE_ENV")
    ap.add_argument("--only", default="", help="danh sách mã, ví dụ 1.2,5.1")
    ap.add_argument("--out", default="report", help="thư mục ghi results.json, report.md, evidence/")
    ap.add_argument("--list", action="store_true", help="chỉ liệt kê tiêu chí rồi thoát")
    a = ap.parse_args(argv)

    try:
        cl = ev.load_checklist(a.checklist)
    except (OSError, ValueError) as e:
        ap.error(str(e))
    only = {x.strip() for x in a.only.split(",") if x.strip()} or None
    known = {c["id"] for c in cl["controls"]}
    if only and (bad := only - known):
        ap.error(f"mã không có trong checklist: {', '.join(sorted(bad))}")
    if a.list:
        for c in cl["controls"]:
            print(f"{c['id']:<5} L{c['level']} {c['method']:<9} {','.join(c['hosts']):<8} {c['title']}")
        return 0

    if execute is None:
        import ssh
        try:
            inv = ssh.Inventory.from_state_env(a.state_env)
            execute = ssh.make_executor(inv)
        except (OSError, ValueError) as e:
            # Vẫn ghi được report/evidence khi thiếu state hoặc private key.
            message = str(e)
            execute = lambda host, cmd, timeout: ev.CmdResult(error=message)
    started = time.monotonic()
    results = ev.run_all(cl, execute, only)
    elapsed = round(time.monotonic() - started, 2)

    out = Path(a.out)
    data = report.build(results, {"checklist": Path(a.checklist).name,
                                  "phạm vi": ", ".join(sorted(only)) if only else "tất cả",
                                  "thời gian audit (giây)": elapsed})
    report.write_json(data, out / "results.json")
    (out / "report.md").write_text(report.to_markdown(data), encoding="utf-8")
    report.write_evidence(data, out / "evidence")

    for r in results:
        print(f"{r.id:<5} {r.status:<5} {r.title}" + ("" if r.status == ev.PASS else f"  <- {r.reason[:110]}"))
    s = data["summary"]
    print(f"\nPASS {s['pass']}/{s['total']}  FAIL {s['fail']}  ERROR {s['error']}  N/A {s['na']}  -> {out}/")
    return ev.exit_code_for(results)


if __name__ == "__main__":
    sys.exit(main())
