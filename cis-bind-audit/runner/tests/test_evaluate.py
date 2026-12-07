import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evaluate as ev  # noqa: E402
from evaluate import CmdResult, PASS, FAIL, ERROR, NA  # noqa: E402

CHECKLIST = Path(__file__).resolve().parents[2] / "checklist" / "checklist.yaml"


# ---- match_expect: dữ liệu mẫu lấy từ output thật; thay bằng report/evidence/ của nhóm
@pytest.mark.parametrize("out,expect,status", [
    ("", {"not_regex": r"\d+\.\d+\.\d+"}, PASS),                 # version ẩn
    ('"9.16.23-RH"', {"not_regex": r"\d+\.\d+\.\d+"}, FAIL),     # lộ version
    ("; Transfer failed.", {"regex": "Transfer failed|REFUSED"}, PASS),
    ("12", {"regex": r"^[1-9][0-9]*$"}, PASS),
    ("0", {"regex": r"^[1-9][0-9]*$"}, FAIL),
    ("ok", {"equals": "ok"}, PASS),
    ("ok2", {"equals": "ok"}, FAIL),
    ("a b", {"all_of": [{"regex": "a"}, {"regex": "b"}]}, PASS),
    ("a", {"all_of": [{"regex": "a"}, {"regex": "b"}]}, FAIL),
    ("a", {"any_of": [{"regex": "a"}, {"regex": "b"}]}, PASS),
    ("x", {"any_of": [{"regex": "a"}, {"regex": "b"}]}, FAIL),
])
def test_match(out, expect, status):
    assert ev.evaluate_check(CmdResult(stdout=out), expect)[0] == status


def test_exit_code():
    assert ev.evaluate_check(CmdResult(exit_code=0), {"exit_code": 0})[0] == PASS
    assert ev.evaluate_check(CmdResult(exit_code=1), {"exit_code": 0})[0] == FAIL


def test_error_never_pass():
    # SSH lỗi: dù expect "not_regex" sẽ khớp trên chuỗi rỗng, vẫn phải là ERROR
    r = CmdResult(error="ssh timeout")
    assert ev.evaluate_check(r, {"not_regex": "zzz"})[0] == ERROR


def test_unknown_expect_key():
    with pytest.raises(ValueError):
        ev.match_expect(CmdResult(), {"bogus": 1})


@pytest.mark.parametrize("sts,want", [
    ([PASS, PASS], PASS), ([PASS, FAIL], FAIL), ([ERROR, PASS], ERROR),
    ([FAIL, ERROR], FAIL), ([NA, NA], NA), ([NA, PASS], PASS), ([], ERROR),
])
def test_aggregate(sts, want):
    assert ev.aggregate(sts) == want


# ---- checklist + runner với executor giả
def fake(table):
    """table: {(host, chuỗi con của cmd): CmdResult}"""
    def run(host, cmd, timeout):
        for (h, sub), res in table.items():
            if h == host and sub in cmd:
                return res
        return CmdResult(error=f"không có dữ liệu giả cho {host}: {cmd}")
    return run


def test_checklist_valid():
    cl = ev.load_checklist(CHECKLIST)
    ids = [c["id"] for c in cl["controls"]]
    assert ids == ["1.2", "1.3", "2.1", "2.2", "3.2", "3.3", "4.3", "4.4", "5.1", "5.2", "6.1", "6.2",
                   "7.1", "7.3", "8.2", "8.5", "9.2", "9.5", "10.1", "10.2"]


def test_schema_rejects_bad(tmp_path):
    import jsonschema
    p = tmp_path / "bad.yaml"
    p.write_text("vars: {}\ncontrols:\n- {id: '99.9', title: x, level: 3, method: Auto, hosts: [nsX], checks: []}\n")
    with pytest.raises(jsonschema.ValidationError):
        ev.load_checklist(p)


def _ctl(cl, cid):
    return next(c for c in cl["controls"] if c["id"] == cid)


def test_control_51_pass_then_break_gives_fail():
    cl = ev.load_checklist(CHECKLIST)
    good = fake({("ns2", "xfer.key"): CmdResult(stdout="38\n"),
                 ("attacker", "AXFR"): CmdResult(stdout="; Transfer failed."),
                 ("client", "AXFR"): CmdResult(stdout="; Transfer failed.")})
    assert ev.run_control(_ctl(cl, "5.1"), cl["vars"], good).status == PASS
    # phá cấu hình: client lấy được zone -> phải FAIL, không còn verdict viết cứng
    broken = fake({("ns2", "xfer.key"): CmdResult(stdout="38\n"),
                   ("attacker", "AXFR"): CmdResult(stdout="; Transfer failed."),
                   ("client", "AXFR"): CmdResult(stdout="group6.local. 3600 IN SOA ...")})
    r = ev.run_control(_ctl(cl, "5.1"), cl["vars"], broken)
    assert r.status == FAIL and "client AXFR" in r.reason


def test_applies_if_na():
    c = {"id": "7.3", "title": "xxx", "level": 1, "method": "Automated", "hosts": ["ns1"],
         "applies_if": {"run_on": "ns1", "cmd": "echo", "expect": {"regex": "recursion yes"},
                        "reason": "authoritative-only"},
         "checks": [{"name": "n", "run_on": "ns1", "cmd": "x", "expect": {"regex": "."}}]}
    r = ev.run_control(c, {}, fake({("ns1", "echo"): CmdResult(stdout="recursion no")}))
    assert r.status == NA and "authoritative" in r.reason


def test_run_on_each_expands_per_host():
    cl = ev.load_checklist(CHECKLIST)
    seen = []

    def ex(host, cmd, timeout):
        seen.append(host)
        return CmdResult(stdout="Enforcing" if "getenforce" in cmd else "SELINUX=enforcing")
    r = ev.run_control(_ctl(cl, "10.1"), cl["vars"], ex)
    assert r.status == PASS and sorted(seen) == ["ns1", "ns1", "ns2", "ns2"]
    assert any(c.name.endswith("[ns2]") for c in r.checks)


def test_control_error_on_ssh_failure():
    cl = ev.load_checklist(CHECKLIST)
    r = ev.run_control(_ctl(cl, "2.1"), cl["vars"], fake({}))
    assert r.status == ERROR


def test_missing_var():
    c = {"id": "1.1", "title": "xxx", "level": 1, "method": "Automated", "hosts": ["ns1"],
         "checks": [{"name": "n", "run_on": "ns1", "cmd": "echo {{nope}}", "expect": {"regex": "."}}]}
    r = ev.run_control(c, {}, fake({}))
    assert r.status == ERROR and "nope" in r.reason


def test_exit_code_for():
    mk = lambda s: ev.ControlResult("1.1", "t", s)
    assert ev.exit_code_for([mk(PASS), mk(NA)]) == 0
    assert ev.exit_code_for([mk(PASS), mk(ERROR)]) == 2
    assert ev.exit_code_for([mk(FAIL), mk(ERROR)]) == 1


# ---- cấu trúc checklist đủ 20 mục
def test_vars_defined_and_regex_compile():
    import re
    cl = ev.load_checklist(CHECKLIST)

    def walk(e):
        for k, v in e.items():
            if k in ("regex", "not_regex"):
                re.compile(v)
            elif k in ("all_of", "any_of"):
                for x in v:
                    walk(x)
    for c in cl["controls"]:
        assert c.get("remediation"), c["id"]
        assert c["remediation"]["tag"] == "cis_" + c["id"].replace(".", "_")
        for ch in c["checks"]:
            ev.render_cmd(ch["cmd"], cl["vars"])  # KeyError nếu thiếu biến
            walk(ch["expect"])
            if ch["run_on"] != "each":
                assert ch["run_on"] in ("ns1", "ns2", "client", "attacker")


# ---- golden: output thật (report/evidence) phải PASS; output "bị phá" phải FAIL
GOLDEN = [
    # (id, tên check chứa, stdout, trạng thái mong đợi)
    ("1.3", "client hỏi tên ngoài zone bị REFUSED trên ns1", ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1", PASS),
    ("1.3", "client hỏi tên ngoài zone bị REFUSED trên ns1", ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1", FAIL),
    ("1.3", "recursion no", "\tallow-recursion {\n\trecursion no;", PASS),
    ("1.3", "recursion no", "\trecursion yes;", FAIL),
    ("2.1", "named chạy", "named    named    named", PASS),
    ("2.1", "named chạy", "root     root     named", FAIL),
    ("2.2", "Shell", "named:x:25:25:Named:/var/named:/sbin/nologin", PASS),
    ("2.2", "Shell", "named:x:25:25:Named:/var/named:/bin/bash", FAIL),
    ("2.2", "khóa", "named LK 2026-11-04 -1 -1 -1 -1 (Password locked.)", PASS),
    ("3.3", "client được trả lời trên ns1", "10.0.20.80", PASS),
    ("3.3", "client được trả lời trên ns1", "", FAIL),
    ("3.3", "allow-query", '\tallow-query {\n\t\t"localhost";\n\t\t"dns-servers";\n\t\t"trusted-clients";\n\t};', PASS),
    ("3.3", "allow-query", "\tallow-query {\n\t\t\"trusted-clients\";\n\t\tany;\n\t};", FAIL),
    ("4.3", "secret", "DISTINCT", PASS),
    ("4.3", "secret", "SAME", FAIL),
    ("4.4", "File key", "OK", PASS),
    ("4.4", "File key", "BAD root:named 644 /etc/named/keys/xfer.key\n", FAIL),
    ("4.4", "nobody", "DENIED", PASS),
    ("4.4", "nobody", "READABLE", FAIL),
    ("5.2", "client nsupdate", "UPDATE_OK", PASS),
    ("5.2", "client nsupdate", "UPDATE_FAIL", FAIL),
    ("5.2", "attacker nsupdate", "DENIED", PASS),
    ("5.2", "attacker nsupdate", "LEAKED", FAIL),
    ("5.2", "update-policy", "17:    update-policy { grant update-key subdomain group6.local. A AAAA TXT; };", PASS),
    ("5.2", "update-policy", "17:    allow-update { any; };", FAIL),
    ("6.1", "version.bind", '"none"', PASS),
    ("6.1", "version.bind", '"9.16.23-RH"', FAIL),
    ("6.1", "version.bind", "", FAIL),
    ("6.1", "version được đặt", '\tversion "none";', PASS),
    ("6.2", "hostname.bind", ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 19685\nhostname.bind.\t\t86400\tCH\tSOA\thostname.bind. hostmaster.hostname.bind. 0 28800 7200 604800 86400", PASS),
    ("6.2", "hostname.bind", "status: NOERROR\nhostname.bind.\t0\tCH\tTXT\t\"ns1.internal\"", FAIL),
    ("6.2", "hostname none", "\thostname none;\n\tserver-id none;", PASS),
    ("6.2", "hostname none", "\thostname none;", FAIL),
    ("7.1", "query-source", "NONE", PASS),
    ("7.1", "query-source", "\tquery-source address * port 5353;", FAIL),
    ("7.3", "dnssec-accept-expired", "\tdnssec-accept-expired no;", PASS),
    ("7.3", "dnssec-accept-expired", "\tdnssec-accept-expired yes;", FAIL),
    ("8.2", "Mọi DNSKEY", "OK", PASS),
    ("8.2", "Mọi DNSKEY", "BAD", FAIL),
    ("8.2", "File key", "0", PASS),
    ("8.5", "dnssec-verify", "Zone fully signed:\nAlgorithm: ECDSAP256SHA256: KSKs: 1 active", PASS),
    ("8.5", "delv từ client xác thực được qua ns1", "; fully validated\ngroup6.local.\t300\tIN\tSOA ...", PASS),
    ("8.5", "delv từ client xác thực được qua ns1", "; unsigned answer", FAIL),
    ("9.2", "Có đủ file log",
     "-rw-r--r--. 1 named named 20249 Nov  6 07:40 named.log\n-rw-r--r--. 1 named named 13507 Nov  6 07:41 query.log\n"
     "-rw-r--r--. 1 named named 0 Nov  4 04:44 rate-limit.log\n-rw-r--r--. 1 named named 3725 Nov  6 07:40 security.log", PASS),
    ("9.2", "Truy vấn thử", "3", PASS),
    ("9.2", "Truy vấn thử", "0", FAIL),
    ("9.5", "responses-per-second", "5", PASS),
    ("9.5", "responses-per-second", "50", FAIL),
    ("9.5", "responses-per-second", "", FAIL),
    ("9.5", "rate-limit.log", "-rw-r--r--. 1 named named 0 Nov  4 04:44 /var/log/named/rate-limit.log", PASS),
    ("10.1", "Runtime", "Enforcing", PASS),
    ("10.1", "Runtime", "Permissive", FAIL),
    ("10.1", "Bền", "SELINUX=enforcing", PASS),
    ("10.1", "Bền", "SELINUX=permissive", FAIL),
    ("10.2", "named_t", "system_u:system_r:named_t:s0", PASS),
    ("10.2", "named_t", "system_u:system_r:unconfined_service_t:s0", FAIL),
    ("1.2", "dịch vụ", "NONE", PASS),
    ("1.2", "dịch vụ", "httpd.service enabled enabled", FAIL),
    ("1.2", "web/database", "0", PASS),
    ("1.2", "web/database", "2", FAIL),
    ("5.1", "ns2 AXFR", "38", PASS),
    ("5.1", "ns2 AXFR", "0", FAIL),
]


@pytest.mark.parametrize("cid,name,out,want", GOLDEN)
def test_golden(cid, name, out, want):
    cl = ev.load_checklist(CHECKLIST)
    chk = next(c for c in _ctl(cl, cid)["checks"] if name in c["name"])
    assert ev.evaluate_check(CmdResult(stdout=out), chk["expect"])[0] == want
