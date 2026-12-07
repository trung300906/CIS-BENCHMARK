"""Pytest entry point for the live CIS checklist audit."""
from __future__ import annotations

import os
from pathlib import Path
import time

import pytest

import evaluate as ev
import report
import ssh

CHECKLIST = Path(__file__).resolve().parent.parent / "checklist/checklist.yaml"


def pytest_addoption(parser):
    group = parser.getgroup("cis", "Live CIS BIND audit")
    group.addoption("--cis-checklist", default=str(CHECKLIST))
    group.addoption("--cis-state-env", default=None)
    group.addoption("--cis-only", default="")
    group.addoption("--cis-out", default=os.environ.get("CIS_REPORT_DIR", "report"))


def pytest_generate_tests(metafunc):
    if "cis_control" not in metafunc.fixturenames:
        return
    try:
        checklist = ev.load_checklist(metafunc.config.getoption("--cis-checklist"))
    except (OSError, ValueError) as exc:
        raise pytest.UsageError(f"Không đọc được checklist: {exc}") from exc
    selected = {x.strip() for x in metafunc.config.getoption("--cis-only").split(",") if x.strip()}
    known = {c["id"] for c in checklist["controls"]}
    if unknown := selected - known:
        raise pytest.UsageError("Mã không có trong checklist: " + ", ".join(sorted(unknown)))
    controls = [c for c in checklist["controls"] if not selected or c["id"] in selected]
    metafunc.parametrize("cis_control", controls, ids=[c["id"] for c in controls])


@pytest.fixture(scope="session")
def cis_audit(request):
    checklist_path = Path(request.config.getoption("--cis-checklist"))
    checklist = ev.load_checklist(checklist_path)
    selected = {x.strip() for x in request.config.getoption("--cis-only").split(",") if x.strip()}
    state_env = request.config.getoption("--cis-state-env")
    try:
        execute = ssh.make_executor(ssh.Inventory.from_state_env(state_env))
    except (OSError, ValueError) as exc:
        # Record ERROR for every selected control, including when inventory is missing.
        message = str(exc)
        execute = lambda host, cmd, timeout: ev.CmdResult(error=message)
    results = []
    started = time.monotonic()
    yield checklist["vars"], execute, results

    out = Path(request.config.getoption("--cis-out"))
    data = report.build(results, {
        "checklist": checklist_path.name,
        "phạm vi": ", ".join(sorted(selected)) if selected else "tất cả",
        "thời gian audit (giây)": round(time.monotonic() - started, 2),
        "runner": "pytest",
    })
    report.write_json(data, out / "results.json")
    (out / "report.md").write_text(report.to_markdown(data), encoding="utf-8")
    report.write_evidence(data, out / "evidence")
    summary = data["summary"]
    print(f"\nPASS {summary['pass']}/{summary['total']}  FAIL {summary['fail']}  "
          f"ERROR {summary['error']}  N/A {summary['na']}  -> {out}/")
