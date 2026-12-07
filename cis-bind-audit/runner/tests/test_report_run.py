import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evaluate as ev  # noqa: E402
import report  # noqa: E402
import run  # noqa: E402
from evaluate import CmdResult, ControlResult, CheckResult  # noqa: E402


def sample():
    ok = CheckResult("c1", "ns1", "x", "PASS", "đạt", 'key "k" { secret "AbCdEf=="; };', "", 0)
    bad = CheckResult("c2", "client", "y", "FAIL", "regex không khớp", "oops | x", "", 0)
    return [ControlResult("1.2", "Một", "PASS", "mọi check đạt", [ok]),
            ControlResult("5.1", "Hai | pipe", "FAIL", "c2: regex không khớp", [ok, bad]),
            ControlResult("7.3", "Ba", "NA", "không áp dụng")]


def test_summary_and_markdown():
    d = report.build(sample(), {"lab": "x"})
    assert d["summary"] == {"total": 3, "pass": 1, "fail": 1, "error": 0, "na": 1, "pass_rate": 50.0}
    md = report.to_markdown(d)
    assert "| 5.1 | Hai \\| pipe | FAIL |" in md and "Chi tiết các mục chưa đạt" in md


def test_secret_masked_everywhere(tmp_path):
    d = report.build(sample())
    blob = json.dumps(d, ensure_ascii=False)
    assert "AbCdEf" not in blob and "***" in blob
    report.write_evidence(d, tmp_path)
    assert "AbCdEf" not in (tmp_path / "1.2.txt").read_text(encoding="utf-8")
    assert (tmp_path / "5.1.txt").exists()


def test_mask_variants():
    assert "SECRETVALUE" not in report.mask("hmac-sha256:xfer-key:SECRETVALUE1234567890abc==")
    assert "ABC" not in report.mask("-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----")


def test_main_end_to_end(tmp_path, capsys):
    def all_good(host, cmd, timeout):
        return CmdResult(error="ssh lỗi tới " + host)
    rc = run.main(["--out", str(tmp_path), "--only", "10.1"], execute=all_good)
    assert rc == 2  # chỉ ERROR
    data = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert data["controls"][0]["status"] == "ERROR" and (tmp_path / "evidence" / "10.1.txt").exists()
    fail = lambda h, c, t: CmdResult(stdout="Permissive\nSELINUX=permissive")
    assert run.main(["--out", str(tmp_path), "--only", "10.1"], execute=fail) == 1
    good = lambda h, c, t: CmdResult(stdout="Enforcing" if "getenforce" in c else "SELINUX=enforcing")
    assert run.main(["--out", str(tmp_path), "--only", "10.1"], execute=good) == 0


def test_list_and_bad_id(capsys, tmp_path):
    assert run.main(["--list"]) == 0
    assert "10.2" in capsys.readouterr().out
    import pytest
    with pytest.raises(SystemExit):
        run.main(["--only", "99.9", "--out", str(tmp_path)])
