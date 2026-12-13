# NT542 — CIS ISC BIND DNS Server (Nhóm 6)

Lab AWS gồm `ns1` (master), `ns2` (slave), `client` và `attacker` trong ba subnet. BIND phục vụ zone `group6.local` với ACL, TSIG, DNSSEC, logging, RRL và SELinux. Phần cuối kỳ dùng checklist YAML làm nguồn kiểm định chung, runner Python thu bằng chứng, Ansible khắc phục và Terraform/GitHub Actions dựng lab tạm cho CI.

## Cấu trúc

```text
CIS-BENCHMARK/
├── .github/workflows/         # kiểm tra offline và lab AWS tạm
├── scripts/                   # Bash: AWS login và quản lý lab
├── cis-bind-audit/
│   ├── lab.py                 # CLI điều phối
│   ├── requirements.txt
│   ├── checklist/             # 20 tiêu chí và JSON Schema
│   ├── runner/                # Audit, SSH, báo cáo, Pytest
│   │   └── tests/             # unit test
│   ├── ansible/               # playbook, inventory mẫu, 6 roles
│   └── infra/terraform/       # hạ tầng AWS
├── .gitignore
└── README.md
```

| Thành phần | Đường dẫn |
|---|---|
| Hỗ trợ đăng nhập AWS (tùy chọn) | `scripts/aws-login.sh` |
| Dựng và cấu hình lab AWS CLI | `scripts/group6-topology.sh` |
| Checklist 20 tiêu chí | `cis-bind-audit/checklist/checklist.yaml` |
| Pytest runner và xuất JSON/Markdown/evidence | `cis-bind-audit/runner/` |
| Điều phối status, audit, remediation | `cis-bind-audit/lab.py` |
| Ansible roles | `cis-bind-audit/ansible/` |
| Terraform lab tạm | `cis-bind-audit/infra/terraform/` |
| CI | `.github/workflows/` |

## Chạy trên lab hiện có

Từ thư mục gốc trên Linux, cần Python 3.12+, Bash 4+, AWS CLI v2, SSH/SCP, curl, openssl; Terraform cần thiết nếu sử dụng luồng IaC. Tạo môi trường Python:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r cis-bind-audit/requirements.txt
chmod +x scripts/*.sh
```

AWS CLI phải dùng credentials của account lab, không dựa vào profile mặc định nếu profile đó thuộc account khác. Ví dụ dưới đây sử dụng file `resourcekey.txt` do người dùng tự cung cấp, không đi kèm repository. Có thể dùng `bash scripts/aws-login.sh` thay thế, nhưng script này ghi đè `~/.aws/credentials`; sao lưu trước nếu cần giữ các profile hiện có. Không commit credentials, SSH private key, TSIG key, state hoặc báo cáo chứa dữ liệu lab.

```bash
export AWS_SHARED_CREDENTIALS_FILE="$PWD/resourcekey.txt"
export AWS_REGION=us-east-1
export PATH="$PWD/.venv/bin:$PATH"

aws sts get-caller-identity
python cis-bind-audit/lab.py status --refresh
python cis-bind-audit/lab.py --out report/final audit
```

`status --refresh` lấy public IP mới của đúng bốn instance đã gắn tag `Project` và cập nhật `.group6-topology/state.env`. `lab.py audit` chạy 20 pytest case, mỗi case đọc một mục trong YAML và thực thi các lệnh SSH tương ứng. Audit ghi `results.json`, `report.md` và 20 file `evidence/<mã>.txt`; mã thoát khác 0 khi có FAIL/ERROR. Ba tiêu chí Manual (`1.2`, `3.3`, `8.5`) có phép kiểm tự động hỗ trợ nhưng vẫn cần người đọc minh chứng trước khi kết luận nghiệm thu.

```bash
# Audit riêng một tiêu chí và xem báo cáo tổng thể đã lưu
python cis-bind-audit/lab.py --out report/checks/8.5 audit --only 8.5
cat report/final/report.md

# Xem trước Ansible; áp dụng chỉ khi cần sửa lỗi
python cis-bind-audit/lab.py remediate --only 3.3
python cis-bind-audit/lab.py --out report/after remediate --only 3.3 --apply
```

`remediate` mặc định chạy Ansible `--check`; `--apply` áp dụng và audit lại. Khóa TSIG không được đưa vào log Ansible. `8.5` kiểm zone đã ký bằng cách ghép file nguồn với journal của BIND trước khi gọi `dnssec-verify`, rồi xác thực độc lập từ client qua cả hai máy với `delv`.

## Dựng lại và dọn lab

Script `group6-topology.sh` cần một EC2 key pair và private key tương ứng trên máy chạy. Trước khi dựng, đặt `KEY_NAME`, `KEY_FILE`, `ADMIN_CIDR` và credentials đúng account. `ADMIN_CIDR` nên là public IP quản trị `/32`. Lệnh `up` tạo tài nguyên AWS có thể phát sinh chi phí.

```bash
export KEY_NAME="ten-key-pair-aws"
export KEY_FILE="/duong-dan/private-key.pem"
export ADMIN_CIDR="$(curl -4 -fsS https://api.ipify.org)/32"
bash scripts/group6-topology.sh up
bash scripts/group6-topology.sh verify
```

Chỉ khi được phép xóa hạ tầng và không còn cần lab, chạy `bash scripts/group6-topology.sh destroy -y`. Script chỉ xóa VPC/instance khớp state và tag dự án; EC2 key pair được quản lý riêng.

## Kiểm tra mã nguồn và CI

```bash
python -m pytest -q cis-bind-audit/runner/tests
ansible-playbook -i cis-bind-audit/ansible/inventory.syntax.ini cis-bind-audit/ansible/site.yml --syntax-check
terraform -chdir=cis-bind-audit/infra/terraform init -backend=false
terraform -chdir=cis-bind-audit/infra/terraform validate
```

Repository GitHub: <https://github.com/trung300906/CIS-BENCHMARK>. Workflow `checks.yml` chạy kiểm tra offline khi push/PR. Workflow `lab.yml` tự chạy khi push thay đổi source hoặc workflow trên nhánh `master`; cũng có thể gọi thủ công trong tab **Actions → Temporary AWS lab audit → Run workflow** để chọn áp dụng Ansible remediation. Workflow tạo SSH key tạm, Terraform dựng lab, cấu hình BIND, chạy pytest audit, xem trước Ansible, lưu artifact và hủy lab ở cuối. Trước khi chạy workflow AWS, cấu hình repository variable `AWS_ROLE_ARN` cho OIDC hoặc ba repository secret AWS Academy (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`). Phiên AWS Academy có thể hết hạn trước khi workflow chạy; cần cập nhật secret khi đó.

Lần chạy xác nhận ngày 07/12/2026: [Offline checks tự động](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867988624) thành công; [AWS lab audit tự động trên push](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867991150) đạt 20/20 PASS và hủy lab tạm; [lượt thủ công có Ansible remediation](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47862571074) đạt 20/20 PASS cả trước và sau khi áp dụng Ansible. Các run lưu artifact chứa JSON, Markdown và evidence.

Runner luôn lưu bằng chứng văn bản kể cả khi không có desktop. Báo cáo đồ án, slide, ảnh chụp và các bản ZIP đóng gói được lưu ngoài cây mã nguồn. Các kết quả CI được dẫn ở trên thuộc phiên bản trước khi tổ chức lại thư mục; cần chạy lại CI để xác nhận phiên bản mới.
