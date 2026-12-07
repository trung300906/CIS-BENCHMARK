#!/usr/bin/env python3
"""Điều phối lab: status, up, configure, audit, remediate, reset, terraform-state.

Chạy từ bất kỳ thư mục nào. Ví dụ: python cis-bind-audit/lab.py status --refresh
AWS CLI tự đọc profile / AWS_SHARED_CREDENTIALS_FILE; không ghi credentials vào dự án.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(ROOT / "runner"))
from ssh import Inventory, parse_state_env  # noqa: E402

TOPOLOGY = REPO / "Group6_FULL/Group6_Scripts/group6-topology.sh"
ROLES = {"ns1": "NS1", "ns2": "NS2", "client": "CLI", "attacker": "ATK"}


def write_state(path: Path, values: dict) -> None:
    """Định dạng dùng chung với Bash; thay thế atomically, mode 600."""
    for key, value in values.items():
        if not key.replace("_", "").isalnum() or any(c in str(value) for c in "'\n\r"):
            raise ValueError(f"Giá trị state không hỗ trợ: {key}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".state-")
    try:
        with os.fdopen(fd, "w") as out:
            for key, value in values.items():
                out.write(f"{key}='{value}'\n")
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def aws_json(region: str, *args: str):
    p = subprocess.run(["aws", "--region", region, *args, "--output", "json",
                        "--cli-connect-timeout", "8", "--cli-read-timeout", "15"],
                       capture_output=True, text=True,
                       env={**os.environ, "AWS_PAGER": "", "AWS_MAX_ATTEMPTS": "1"}, timeout=35)
    if p.returncode:
        raise RuntimeError(p.stderr.strip() or "AWS CLI thất bại")
    return json.loads(p.stdout)


def select_instances(data: dict, project: str) -> dict:
    selected = {}
    for reservation in data.get("Reservations", []):
        for instance in reservation.get("Instances", []):
            tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
            if tags.get("Project") != project or instance["State"]["Name"] in ("terminated", "shutting-down"):
                continue
            role = next((r for r in ROLES if tags.get("Name") == f"{project}-{r}"), None)
            if role:
                if role in selected:
                    raise ValueError(f"Có nhiều instance cho {role}; chưa tự chọn hoặc xóa máy nào")
                selected[role] = instance
    return selected


def refreshed_state(old: dict, selected: dict) -> dict:
    missing = [r for r in ROLES if r not in selected]
    if missing:
        raise ValueError("Thiếu instance: " + ", ".join(missing))
    vpcs = {i["VpcId"] for i in selected.values()}
    if len(vpcs) != 1 or (old.get("VPC") and old["VPC"] not in vpcs):
        raise ValueError("Các instance không thuộc đúng VPC trong state; chưa cập nhật")
    updated = dict(old)
    for role, prefix in ROLES.items():
        i = selected[role]
        if i["State"]["Name"] != "running" or not i.get("PublicIpAddress"):
            raise ValueError(f"{role} chưa running hoặc chưa có public IP")
        if old.get(prefix + "_ID") and old[prefix + "_ID"] != i["InstanceId"]:
            raise ValueError(f"ID {role} khác state; kiểm tra lab trước khi thay inventory")
        updated[prefix + "_ID"] = i["InstanceId"]
        updated[prefix + "_PUB"] = i["PublicIpAddress"]
    updated["VPC"] = next(iter(vpcs))
    return updated


def status(args, values: dict) -> None:
    data = aws_json(args.region, "ec2", "describe-instances", "--filters",
                    f"Name=tag:Project,Values={args.project}")
    selected = select_instances(data, args.project)
    print(f"Project: {args.project} | Region: {args.region}")
    print(f"{'Máy':<10} {'Instance':<21} {'Trạng thái':<15} {'IP riêng':<17} IP public")
    for role in ROLES:
        i = selected.get(role)
        if not i:
            print(f"{role:<10} MISSING")
            continue
        print(f"{role:<10} {i['InstanceId']:<21} {i['State']['Name']:<15} "
              f"{i.get('PrivateIpAddress', '-'):<17} {i.get('PublicIpAddress', '-')}")
    if args.refresh:
        updated = refreshed_state(values, selected)
        # Không nhận quyền destroy tài nguyên không có trong state.
        if not values.get("VPC"):
            raise ValueError("Chưa có state. Dùng up hoặc terraform-state để tạo inventory đầy đủ")
        write_state(args.work / "state.env", updated)
        print(f"Đã cập nhật IP: {args.work / 'state.env'}")


def terraform_state(args, values: dict) -> None:
    p = subprocess.run(["terraform", f"-chdir={ROOT / 'infra/terraform'}", "output", "-json", "lab_state"],
                       capture_output=True, text=True, check=True)
    new = json.loads(p.stdout)
    if values.get("VPC") and values["VPC"] != new["VPC"]:
        raise ValueError("WORK đang chứa state của VPC khác; dùng --work riêng cho Terraform")
    new.update(KEY_FILE=str(args.key_file or values.get("KEY_FILE", "")), SSH_USER="rocky")
    write_state(args.work / "state.env", new)
    print(f"Đã xuất Terraform inventory: {args.work / 'state.env'}")


def environment(args, values: dict) -> dict:
    env = {**os.environ, "WORK": str(args.work), "CIS_STATE_ENV": str(args.work / "state.env"),
           "AWS_REGION": args.region, "AWS_DEFAULT_REGION": args.region, "PROJECT": args.project,
           "CIS_REPORT_DIR": str(args.out)}
    for key in ["KEY_NAME", "KEY_FILE", "ZONE", "SSH_USER", "ADMIN_CIDR"]:
        if values.get(key) and key not in env:
            env[key] = values[key]
    if args.key_file:
        env["KEY_FILE"] = env["CIS_SSH_KEY"] = str(args.key_file)
    if args.key_name:
        env["KEY_NAME"] = args.key_name
    return env


def call(argv, env, **kwargs) -> int:
    return subprocess.run([str(x) for x in argv], env=env, cwd=REPO, **kwargs).returncode


def audit(args, env) -> int:
    return call([sys.executable, "-m", "pytest", "-q", "-s", ROOT / "runner/test_live.py",
                 "--cis-only", args.only, "--cis-out", args.out,
                 "--cis-state-env", args.work / "state.env"], env)


def remediate(args, env) -> int:
    import evaluate
    checklist = evaluate.load_checklist(ROOT / "checklist/checklist.yaml")
    ids = {c["id"] for c in checklist["controls"]}
    chosen = set(args.only.split(",")) if args.only else ids
    if chosen - ids:
        raise ValueError("Mã không có trong checklist: " + ", ".join(sorted(chosen - ids)))
    inv = Inventory.from_state_env(args.work / "state.env", key_file=env.get("CIS_SSH_KEY") or env.get("KEY_FILE"))
    for key in ["xfer-key.key", "update-key.key"]:
        if not (args.work / "keys" / key).is_file():
            raise ValueError("Thiếu khóa baseline local; chạy configure trước, không tự xoay khóa trong remediation")
    if call([TOPOLOGY, "render"], env):
        return 2
    inventory = {"all": {"vars": {"ansible_user": inv.user, "ansible_ssh_private_key_file": inv.key_file,
                                 "ansible_ssh_common_args": "-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=" + shlex.quote(str(inv.known_hosts)),
                                 "lab_work": str(args.work), "lab_build_dir": str(args.work / "build")},
                         "children": {"dns": {"hosts": {h: {"ansible_host": inv.hosts[h]} for h in ["ns1", "ns2"]}}}}}
    path = args.work / "ansible-inventory.json"
    path.write_text(json.dumps(inventory, indent=2) + "\n")
    path.chmod(0o600)
    exe = os.environ.get("ANSIBLE_PLAYBOOK", "ansible-playbook")
    argv = [exe, "-i", path, ROOT / "ansible/site.yml", "--tags",
            ",".join("cis_" + c.replace(".", "_") for c in sorted(chosen))]
    if not args.apply:
        argv.append("--check")
    # Không bật --diff: các file TSIG phải luôn được che.
    rc = call(argv, env)
    if rc == 0 and args.apply:
        args.only = ",".join(sorted(chosen))
        rc = audit(args, env)
    return rc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", type=Path, default=Path(os.environ.get("WORK", REPO / ".group6-topology")))
    ap.add_argument("--region", default=None)
    ap.add_argument("--project", default=None)
    ap.add_argument("--key-file", type=Path)
    ap.add_argument("--key-name")
    ap.add_argument("--out", type=Path, default=REPO / "report")
    sub = ap.add_subparsers(dest="command", required=True)
    st = sub.add_parser("status", help="đọc AWS, không suy trạng thái từ state cũ")
    st.add_argument("--refresh", action="store_true", help="cập nhật public IP khi đủ 4 máy running")
    for name in ["up", "configure", "reset", "terraform-state"]:
        sub.add_parser(name)
    au = sub.add_parser("audit")
    au.add_argument("--only", default="")
    re = sub.add_parser("remediate")
    re.add_argument("--only", default="")
    re.add_argument("--apply", action="store_true", help="áp dụng rồi audit lại; mặc định chỉ --check")
    args = ap.parse_args(argv)
    args.work = args.work.expanduser().resolve()
    args.out = args.out.expanduser().resolve()
    if args.key_file:
        args.key_file = args.key_file.expanduser().resolve()
    try:
        path = args.work / "state.env"
        values = parse_state_env(path) if path.exists() else {}
        args.region = args.region or os.environ.get("AWS_REGION") or values.get("AWS_REGION", "us-east-1")
        args.project = args.project or os.environ.get("PROJECT") or values.get("PROJECT", "group6-topology")
        env = environment(args, values)
        if args.command == "status":
            status(args, values)
            return 0
        if args.command == "terraform-state":
            terraform_state(args, values)
            return 0
        if args.command == "audit":
            return audit(args, env)
        if args.command == "remediate":
            return remediate(args, env)
        if args.command == "configure":
            args.refresh = True
            status(args, values)
            return call([TOPOLOGY, "configure"], env)
        if args.command == "reset":
            if values.get("ENGINE") == "terraform":
                raise ValueError("Lab do Terraform quản lý: chạy terraform destroy, không dùng Bash reset")
            if path.exists():
                rc = call([TOPOLOGY, "destroy", "-y"], env)
                if rc:
                    return rc
            return call([TOPOLOGY, "up"], env)
        return call([TOPOLOGY, "up"], env)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
        print(f"LỖI: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
