import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ssh  # noqa: E402

STATE = """\
NS1_PUB='1.1.1.1'
NS2_PUB='2.2.2.2'
CLI_PUB='3.3.3.3'
ATK_PUB='4.4.4.4'
KEY_FILE='/khong/ton/tai.pem'
ZONE='group6.local'
"""


@pytest.fixture
def inv(tmp_path, monkeypatch):
    (tmp_path / ".group6-topology").mkdir()
    (tmp_path / ".group6-topology" / "state.env").write_text(STATE)
    (tmp_path / "group6-keypair.pem").write_text("k")
    monkeypatch.delenv("CIS_SSH_KEY", raising=False)
    return ssh.Inventory.from_state_env(tmp_path / ".group6-topology" / "state.env")


def test_parse_and_fallback_key(inv, tmp_path):
    assert inv.hosts["ns1"] == "1.1.1.1" and inv.hosts["attacker"] == "4.4.4.4"
    assert inv.key_file.endswith("group6-keypair.pem")  # KEY_FILE không tồn tại -> dùng <root>/…pem


def test_missing_host(tmp_path):
    p = tmp_path / "state.env"
    p.write_text("NS1_PUB='1.1.1.1'\n")
    with pytest.raises(ValueError):
        ssh.Inventory.from_state_env(p)


def test_command_is_quoted(inv):
    argv = ssh.build_ssh_cmd(inv, "client", "echo 'a b' | awk '{print $1}'", 20)
    assert argv[-2] == "rocky@3.3.3.3"
    assert argv[-1].startswith("bash -e -o pipefail -c ") and "awk" in argv[-1]


def fake_run(rc=0, out=b"", err=b"", exc=None):
    def run(argv, **kw):
        if exc:
            raise exc
        return subprocess.CompletedProcess(argv, rc, out, err)
    return run


def test_ok_and_remote_exit_code(inv, monkeypatch):
    monkeypatch.setattr(subprocess, "run", fake_run(1, b"hi\n"))
    r = ssh.make_executor(inv)("ns1", "x", 5)
    assert r.error is None and r.exit_code == 1 and r.stdout == "hi\n"


def test_255_is_error(inv, monkeypatch):
    monkeypatch.setattr(subprocess, "run", fake_run(255, b"", b"Permission denied (publickey)"))
    r = ssh.make_executor(inv)("ns1", "x", 5)
    assert r.error and "Permission denied" in r.error


def test_timeout_is_error(inv, monkeypatch):
    monkeypatch.setattr(subprocess, "run", fake_run(exc=subprocess.TimeoutExpired("ssh", 5)))
    assert ssh.make_executor(inv)("ns2", "x", 5).error


def test_unknown_host(inv):
    assert ssh.make_executor(inv)("nsX", "x", 5).error
