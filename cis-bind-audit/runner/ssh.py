"""Thực thi lệnh trên các máy lab qua ssh -> CmdResult (dùng làm `execute` cho evaluate.run_all).

Đọc inventory từ state.env do group6-topology.sh sinh ra (không `source`, chỉ parse KEY='value').
Biến môi trường ghi đè khi cần: CIS_STATE_ENV, CIS_SSH_KEY, CIS_SSH_USER, CIS_KNOWN_HOSTS.
Thử nhanh:  python runner/ssh.py ns1 'id; hostname'
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate import CmdResult  # noqa: E402

HOST_KEYS = {"ns1": "NS1_PUB", "ns2": "NS2_PUB", "client": "CLI_PUB", "attacker": "ATK_PUB"}
LAB_ROOT = Path(__file__).resolve().parents[2]
_LINE = re.compile(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|"([^"]*)"|(\S*))\s*$""")


def parse_state_env(path: str | Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            out[m.group(1)] = next(g for g in m.groups()[1:] if g is not None)
    return out


@dataclass
class Inventory:
    hosts: dict[str, str]            # ns1/ns2/client/attacker -> IP public
    key_file: str
    user: str = "rocky"
    known_hosts: Optional[str] = None
    extra_opts: list[str] = field(default_factory=list)

    @classmethod
    def from_state_env(cls, path: str | Path | None = None, key_file: str | None = None) -> "Inventory":
        default = Path(os.environ.get("WORK", str(LAB_ROOT / ".group6-topology"))) / "state.env"
        path = Path(path or os.environ.get("CIS_STATE_ENV", str(default)))
        env = parse_state_env(path)
        root = path.resolve().parent.parent
        missing = [k for k in HOST_KEYS.values() if not env.get(k)]
        if missing:
            raise ValueError(f"{path}: thiếu {', '.join(missing)} (đã chạy './group6-topology.sh up' chưa?)")
        # KEY_FILE trong state.env thường là đường dẫn máy tác giả -> ưu tiên biến môi trường,
        # rồi KEY_FILE nếu tồn tại, rồi <root>/group6-keypair.pem
        cands = [key_file, os.environ.get("CIS_SSH_KEY"), env.get("KEY_FILE"), str(root / "group6-keypair.pem")]
        key = next((c for c in cands if c and Path(c).expanduser().is_file()), None)
        if not key:
            raise FileNotFoundError("Không thấy private key; đặt CIS_SSH_KEY=<đường dẫn .pem>")
        return cls({h: env[k] for h, k in HOST_KEYS.items()}, str(Path(key).expanduser()),
                   os.environ.get("CIS_SSH_USER", env.get("SSH_USER", "rocky")),
                   os.environ.get("CIS_KNOWN_HOSTS", str(path.resolve().parent / "known_hosts")))


def build_ssh_cmd(inv: Inventory, host: str, cmd: str, timeout: int) -> list[str]:
    if host not in inv.hosts:
        raise KeyError(f"máy không có trong inventory: {host}")
    opts = ["-i", inv.key_file,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"ConnectTimeout={min(10, timeout)}",
            "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
            "-o", "LogLevel=ERROR"]
    if inv.known_hosts:
        opts += ["-o", f"UserKnownHostsFile={inv.known_hosts}"]
    if os.name != "nt":  # tái dùng kết nối: 46 check x nhiều máy sẽ nhanh hơn nhiều
        sock = Path(tempfile.gettempdir()) / f"cis-ssh-{os.getuid()}-%C"
        opts += ["-o", "ControlMaster=auto", "-o", f"ControlPath={sock}", "-o", "ControlPersist=60"]
    opts += inv.extra_opts
    # Truyền lệnh dạng đối số (bash -c) thay vì stdin để lệnh không "ăn" mất script.
    return ["ssh", *opts, f"{inv.user}@{inv.hosts[host]}", "bash -e -o pipefail -c " + shlex.quote(cmd)]


def make_executor(inv: Inventory) -> Callable[[str, str, int], CmdResult]:
    def execute(host: str, cmd: str, timeout: int = 20) -> CmdResult:
        try:
            argv = build_ssh_cmd(inv, host, cmd, timeout)
        except KeyError as e:
            return CmdResult(error=str(e))
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout + 10)
        except subprocess.TimeoutExpired:
            return CmdResult(error=f"timeout sau {timeout + 10}s trên {host}")
        except FileNotFoundError:
            return CmdResult(error="không tìm thấy lệnh `ssh` trong PATH")
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
        if p.returncode == 255:  # 255 = lỗi của chính ssh (kết nối, key, host key)
            return CmdResult(out, err, 255, error=f"ssh lỗi tới {host}: {err.strip()[:200] or 'không rõ'}")
        return CmdResult(out, err, p.returncode)
    return execute


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Dùng: python runner/ssh.py <ns1|ns2|client|attacker> '<lệnh>'")
    r = make_executor(Inventory.from_state_env())(sys.argv[1], sys.argv[2], 20)
    print(r.stdout, end="")
    if r.stderr:
        print(r.stderr, end="", file=sys.stderr)
    sys.exit(2 if r.error else (r.exit_code or 0))
