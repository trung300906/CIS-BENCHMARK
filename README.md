# NT542 — CIS ISC BIND DNS Server (Nhóm 6)

Lab AWS gồm `ns1` (master), `ns2` (slave), `client` và `attacker` trong ba subnet. BIND phục vụ zone `group6.local` với ACL, TSIG, DNSSEC, logging, RRL và SELinux. Phần cuối kỳ dùng checklist YAML làm nguồn kiểm định chung, runner Python thu bằng chứng, Ansible khắc phục và Terraform/GitHub Actions dựng lab tạm cho CI.

## Cấu trúc

| Thành phần | Đường dẫn |
|---|---|
| Dựng và cấu hình lab AWS CLI | `Group6_FULL/Group6_Scripts/group6-topology.sh` |
| Checklist 20 tiêu chí | `cis-bind-audit/checklist/checklist.yaml` |
| Pytest runner và xuất JSON/Markdown/evidence | `cis-bind-audit/runner/` |
| Điều phối status, audit, remediation | `cis-bind-audit/lab.py` |
| Ansible roles | `cis-bind-audit/ansible/` |
| Terraform lab tạm | `cis-bind-audit/infra/terraform/` |
| CI | `.github/workflows/` |

## Chạy trên lab hiện có

Từ thư mục gốc, dùng Python 3.12+ và cài `cis-bind-audit/requirements.txt`. AWS CLI phải dùng credentials của account lab, không dựa vào profile mặc định nếu profile đó thuộc account khác.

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
# Xem một tiêu chí hoặc báo cáo kiểu script gốc
Group6_FULL/Group6_Scripts/tests/audit.sh 8.5
CIS_REPORT_DIR="$PWD/report/final" Group6_FULL/Group6_Scripts/tests/audit.sh summary

# Xem trước Ansible; áp dụng chỉ khi cần sửa lỗi
python cis-bind-audit/lab.py remediate --only 3.3
python cis-bind-audit/lab.py --out report/after remediate --only 3.3 --apply
```

`remediate` mặc định chạy Ansible `--check`; `--apply` áp dụng và audit lại. Khóa TSIG không được đưa vào log Ansible. `8.5` kiểm zone đã ký bằng cách ghép file nguồn với journal của BIND trước khi gọi `dnssec-verify`, rồi xác thực độc lập từ client qua cả hai máy với `delv`.

## Dựng lại và dọn lab

Script `group6-topology.sh` cần một EC2 key pair và private key tương ứng trên máy chạy. Trước khi dựng, đặt `KEY_NAME`, `KEY_FILE`, `ADMIN_CIDR` và credentials đúng account. `ADMIN_CIDR` nên là public IP quản trị `/32`. Lệnh `up` tạo tài nguyên AWS có thể phát sinh chi phí.

```bash
export KEY_NAME=<ten-key-pair-aws>
export KEY_FILE=<duong-dan-private-key>
export ADMIN_CIDR=<public-ip>/32
bash Group6_FULL/Group6_Scripts/group6-topology.sh up
bash Group6_FULL/Group6_Scripts/group6-topology.sh verify
```

Khi không còn cần lab, chạy `bash Group6_FULL/Group6_Scripts/group6-topology.sh destroy -y`. Script chỉ xóa VPC/instance khớp state và tag dự án; EC2 key pair được quản lý riêng.

## Kiểm tra mã nguồn và CI

```bash
python -m pytest -q cis-bind-audit/runner/tests
ansible-playbook -i cis-bind-audit/ansible/inventory.syntax.ini cis-bind-audit/ansible/site.yml --syntax-check
terraform -chdir=cis-bind-audit/infra/terraform init -backend=false
terraform -chdir=cis-bind-audit/infra/terraform validate
```

Repository GitHub: <https://github.com/trung300906/CIS-BENCHMARK>. Workflow `checks.yml` chạy kiểm tra offline khi push/PR. Workflow `lab.yml` tự chạy khi push thay đổi source hoặc workflow trên nhánh `master`; cũng có thể gọi thủ công trong tab **Actions → Temporary AWS lab audit → Run workflow** để chọn áp dụng Ansible remediation. Workflow tạo SSH key tạm, Terraform dựng lab, cấu hình BIND, chạy pytest audit, xem trước Ansible, lưu artifact và hủy lab ở cuối. Trước khi chạy workflow AWS, cấu hình repository variable `AWS_ROLE_ARN` cho OIDC hoặc ba repository secret AWS Academy (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`). Phiên AWS Academy có thể hết hạn trước khi workflow chạy; cần cập nhật secret khi đó.

Lần chạy xác nhận ngày 07/12/2026: [Offline checks tự động](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867988624) thành công; [AWS lab audit tự động trên push](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867991150) đạt 20/20 PASS và hủy lab tạm; [lượt thủ công có Ansible remediation](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47862571074) đạt 20/20 PASS cả trước và sau khi áp dụng Ansible. Các run lưu artifact chứa JSON, Markdown và evidence.

Ảnh terminal thật dùng `tests/capture.sh <mã>` trong KDE có Kitty và Spectacle. Bộ 20 ảnh Kitty 1920×1080 của lần audit trực tiếp trên lab nằm ở `report/pytest-final/screenshots/` và trong `deliverables/nt542-kitty-screenshots-20261207.zip` cùng 20 log terminal tương ứng. Runner luôn lưu bằng chứng văn bản kể cả khi không có desktop.
