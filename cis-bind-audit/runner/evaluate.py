"""Lõi đánh giá: thuần (không SSH) để unit test được.

Quy ước trạng thái:
  PASS  - mọi check đạt
  FAIL  - có check không đạt
  ERROR - không chạy được lệnh (SSH lỗi/timeout); KHÔNG BAO GIỜ tính là PASS
  NA    - tiêu chí không áp dụng (applies_if sai), kèm lý do
Ưu tiên khi gộp: FAIL > ERROR > PASS (NA chỉ khi toàn bộ NA).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable, Optional

PASS, FAIL, ERROR, NA = "PASS", "FAIL", "ERROR", "NA"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "checklist" / "schema.json"


@dataclass
class CmdResult:
    """Kết quả chạy một lệnh. error != None nghĩa là không chạy được (SSH/timeout)."""
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = 0
    error: Optional[str] = None


@dataclass
class CheckResult:
    name: str
    run_on: str
    cmd: str
    status: str
    reason: str = ""
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None


@dataclass
class ControlResult:
    id: str
    title: str
    status: str
    reason: str = ""
    checks: list[CheckResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- expect ----
def match_expect(res: CmdResult, expect: dict) -> tuple[bool, str]:
    """Trả (đạt?, lý do). Mọi khoá trong cùng một expect phải cùng đạt (AND)."""
    out = res.stdout + (("\n" + res.stderr) if res.stderr else "")
    for key, val in expect.items():
        if key == "regex":
            ok = re.search(val, out, re.MULTILINE) is not None
            why = f"regex /{val}/ {'khớp' if ok else 'không khớp'}"
        elif key == "not_regex":
            ok = re.search(val, out, re.MULTILINE) is None
            why = f"not_regex /{val}/ {'không xuất hiện' if ok else 'lại xuất hiện'}"
        elif key == "equals":
            ok = res.stdout.strip() == val.strip()
            why = f"equals {val!r}, thực tế {res.stdout.strip()[:80]!r}"
        elif key == "exit_code":
            ok = res.exit_code == val
            why = f"exit_code mong {val}, thực tế {res.exit_code}"
        elif key == "all_of":
            parts = [match_expect(res, e) for e in val]
            ok = all(p[0] for p in parts)
            why = "all_of: " + "; ".join(p[1] for p in parts if not p[0] or ok)
        elif key == "any_of":
            parts = [match_expect(res, e) for e in val]
            ok = any(p[0] for p in parts)
            why = "any_of: " + "; ".join(p[1] for p in parts)
        else:
            raise ValueError(f"expect không hỗ trợ: {key}")
        if not ok:
            return False, why
    return True, "đạt"


def evaluate_check(res: CmdResult, expect: dict) -> tuple[str, str]:
    if res.error:
        return ERROR, res.error
    if res.exit_code != 0 and "exit_code" not in expect:
        return ERROR, f"lệnh kết thúc bất thường (exit_code={res.exit_code})"
    ok, why = match_expect(res, expect)
    return (PASS if ok else FAIL), why


def aggregate(statuses: list[str]) -> str:
    if not statuses:
        return ERROR
    if FAIL in statuses:
        return FAIL
    if ERROR in statuses:
        return ERROR
    if all(s == NA for s in statuses):
        return NA
    return PASS


# ------------------------------------------------------------- checklist ----
def load_checklist(path: str | Path) -> dict:
    import yaml
    import jsonschema

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(data, schema)
    ids = [c["id"] for c in data["controls"]]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ValueError(f"id trùng: {sorted(dup)}")
    return data


_VAR = re.compile(r"\{\{\s*(\w+)\s*\}\}")


def render_cmd(cmd: str, variables: dict[str, str]) -> str:
    """Thay {{tên}} bằng vars. Chỉ dùng {{ }} nên dấu { } của awk/shell không bị đụng."""
    def sub(m: re.Match) -> str:
        if m.group(1) not in variables:
            raise KeyError(f"biến {{{{{m.group(1)}}}}} chưa khai báo trong vars")
        return variables[m.group(1)]
    return _VAR.sub(sub, cmd)


# ---------------------------------------------------------------- runner ----
Executor = Callable[[str, str, int], CmdResult]  # (host, cmd, timeout) -> CmdResult


def run_control(control: dict, variables: dict[str, str], execute: Executor) -> ControlResult:
    cid, title = control["id"], control["title"]

    cond = control.get("applies_if")
    if cond:
        try:
            res = execute(cond.get("run_on", control["hosts"][0]),
                          render_cmd(cond["cmd"], variables), 20)
        except (KeyError, OSError) as e:
            return ControlResult(cid, title, ERROR, f"applies_if: {e}")
        status, why = evaluate_check(res, cond["expect"])
        if status == ERROR:
            return ControlResult(cid, title, ERROR, f"applies_if: {why}")
        if status == FAIL:  # điều kiện áp dụng không thoả -> NA
            return ControlResult(cid, title, NA, cond["reason"])

    checks: list[CheckResult] = []
    for chk in control["checks"]:
        # run_on: each = chạy trên từng máy trong control.hosts
        targets = control["hosts"] if chk["run_on"] == "each" else [chk["run_on"]]
        for host in targets:
            name = f'{chk["name"]} [{host}]' if chk["run_on"] == "each" else chk["name"]
            try:
                cmd = render_cmd(chk["cmd"], variables)
            except KeyError as e:
                checks.append(CheckResult(name, host, chk["cmd"], ERROR, str(e)))
                continue
            try:
                res = execute(host, cmd, chk.get("timeout", 20))
            except OSError as e:
                res = CmdResult(error=str(e))
            status, why = evaluate_check(res, chk["expect"])
            checks.append(CheckResult(name, host, cmd, status, why,
                                      res.stdout, res.stderr, res.exit_code))
    final = aggregate([c.status for c in checks])
    bad = [c for c in checks if c.status != PASS]
    reason = "; ".join(f"{c.name}: {c.reason}" for c in bad) or "mọi check đạt"
    return ControlResult(cid, title, final, reason, checks)


def run_all(checklist: dict, execute: Executor, only: Optional[set[str]] = None) -> list[ControlResult]:
    vs = checklist["vars"]
    return [run_control(c, vs, execute) for c in checklist["controls"]
            if not only or c["id"] in only]


def exit_code_for(results: list[ControlResult]) -> int:
    """0 = không FAIL/ERROR (CI xanh); 1 = có FAIL; 2 = có ERROR (không FAIL)."""
    st = {r.status for r in results}
    return 1 if FAIL in st else 2 if ERROR in st else 0
