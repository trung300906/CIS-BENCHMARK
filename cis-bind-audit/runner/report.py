"""Sinh results.json, báo cáo Markdown và evidence/<mã>.txt từ danh sách ControlResult."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from evaluate import ControlResult, PASS, FAIL, ERROR, NA

# Không bao giờ ghi secret vào evidence/báo cáo
_SECRET = [
    (re.compile(r'(secret\s+")[^"]+(")'), r'\1***\2'),
    (re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)'), r'\1\n***\n\2'),
    (re.compile(r'(?i)(hmac-sha\d+:[A-Za-z0-9_.-]+:)[A-Za-z0-9+/=]{16,}'), r'\1***'),
]
ICON = {PASS: "PASS", FAIL: "FAIL", ERROR: "ERROR", NA: "N/A"}


def mask(text: str) -> str:
    for rx, rep in _SECRET:
        text = rx.sub(rep, text)
    return text


def mask_obj(o):
    """Che secret trong mọi chuỗi của cấu trúc lồng nhau (che trên JSON đã dump sẽ trượt vì dấu \\")."""
    if isinstance(o, str):
        return mask(o)
    if isinstance(o, list):
        return [mask_obj(x) for x in o]
    if isinstance(o, dict):
        return {k: mask_obj(v) for k, v in o.items()}
    return o


def summarize(results: list[ControlResult]) -> dict:
    c = Counter(r.status for r in results)
    applicable = c[PASS] + c[FAIL] + c[ERROR]
    return {"total": len(results), "pass": c[PASS], "fail": c[FAIL], "error": c[ERROR], "na": c[NA],
            "pass_rate": round(100 * c[PASS] / applicable, 1) if applicable else None}


def build(results: list[ControlResult], meta: dict | None = None) -> dict:
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "meta": meta or {}, "summary": summarize(results),
            "controls": [mask_obj(r.to_dict()) for r in results]}


def write_json(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ").strip()


def to_markdown(data: dict, levels: dict[str, int] | None = None) -> str:
    s, ctrls = data["summary"], data["controls"]
    L = [f"# Kết quả audit CIS ISC BIND", "",
         f"- Thời điểm: {data['generated_at']}"]
    for k, v in data["meta"].items():
        L.append(f"- {k}: {v}")
    rate = f"{s['pass_rate']}%" if s["pass_rate"] is not None else "n/a"
    L += ["", f"**Tổng: {s['pass']}/{s['total']} PASS ({rate} trên các mục áp dụng)** — "
          f"FAIL {s['fail']}, ERROR {s['error']}, N/A {s['na']}", "",
          "| Mã | Tiêu chí | Kết quả | Ghi chú |", "|---|---|---|---|"]
    for c in ctrls:
        note = "" if c["status"] == PASS else _cell(c["reason"])[:200]
        L.append(f"| {c['id']} | {_cell(c['title'])} | {ICON[c['status']]} | {note} |")
    bad = [c for c in ctrls if c["status"] in (FAIL, ERROR)]
    if bad:
        L += ["", "## Chi tiết các mục chưa đạt", ""]
        for c in bad:
            L += [f"### {c['id']} — {c['title']} ({ICON[c['status']]})", ""]
            for k in c["checks"]:
                if k["status"] != PASS:
                    L.append(f"- **{k['status']}** `{k['run_on']}` — {k['name']}: {k['reason']}")
            L.append("")
    return "\n".join(L) + "\n"


def write_evidence(data: dict, out_dir: Path) -> list[Path]:
    """Mỗi tiêu chí một file: lệnh, máy, stdout/stderr thô và kết luận của từng check."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for c in data["controls"]:
        L = ["=" * 60, f" CIS {c['id']} - {c['title']}", f" Thời điểm: {data['generated_at']}", "=" * 60]
        for k in c["checks"]:
            L += ["", f"[{k['status']}] {k['name']}  (máy: {k['run_on']})", f"[cmd] {k['cmd']}"]
            if k["stdout"].strip():
                L.append(k["stdout"].rstrip())
            if k["stderr"].strip():
                L += ["[stderr]", k["stderr"].rstrip()]
            L.append(f"=> {k['reason']}")
        L += ["", "-" * 60, f"KET LUAN: {c['status']} - {c['reason']}"]
        p = out_dir / f"{c['id']}.txt"
        p.write_text(mask("\n".join(L)) + "\n", encoding="utf-8")
        paths.append(p)
    return paths
