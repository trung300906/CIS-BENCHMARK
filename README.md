# CIS Benchmark – ISC BIND DNS Server

**Đồ án môn NT542 – Lập trình kịch bản | Nhóm 6**

Project xây dựng môi trường DNS trên AWS và tự động kiểm định, khắc phục cấu hình bảo mật của ISC BIND theo 20 tiêu chí được lựa chọn từ CIS Benchmark. Mô hình sử dụng DNS authoritative cho zone `group6.local`, kết hợp ACL, TSIG, DNSSEC, logging, Response Rate Limiting (RRL) và SELinux.

## 1. Chức năng chính

- Triển khai và cấu hình lab gồm bốn EC2 instance bằng Bash hoặc Terraform kết hợp Bash.
- Kiểm định theo checklist YAML bằng Python, Pytest và SSH.
- Tự động khắc phục cấu hình bằng sáu Ansible Role, hỗ trợ xem trước thay đổi và kiểm định lại sau khi áp dụng.
- Xuất kết quả JSON, báo cáo Markdown và minh chứng cho từng tiêu chí.
- Kiểm thử mã nguồn và vận hành lab AWS tạm thời bằng GitHub Actions.

Project phục vụ học tập và kiểm thử trong môi trường được cấp quyền; phạm vi không bao gồm toàn bộ CIS Benchmark.

## 2. Kiến trúc hệ thống

```mermaid
flowchart TD
    CTRL["Máy quản trị: Bash / Python CLI"]
    AUDIT["Audit: YAML, Pytest, SSH"]
    REM["Remediation: Ansible"]
    INFRA["Bash / Terraform"]
    REPORT["JSON, Markdown, Evidence"]
    CTRL --> AUDIT
    CTRL --> REM
    CTRL --> INFRA
    AUDIT --> REPORT
    subgraph AWS["AWS VPC: 10.0.0.0/16"]
        subgraph DNS["DNS subnet: 10.0.10.0/24"]
            NS1["ns1 – Primary<br/>10.0.10.11"]
            NS2["ns2 – Secondary<br/>10.0.10.12"]
            NS1 -->|"Zone transfer / TSIG"| NS2
        end
        subgraph CLI["Client subnet: 10.0.20.0/24"]
            CLIENT["client<br/>10.0.20.11"]
        end
        subgraph ATK["Attacker subnet: 10.0.30.0/24"]
            ATTACKER["attacker<br/>10.0.30.11"]
        end
        CLIENT -->|"DNS queries / DNSSEC"| NS1
        CLIENT --> NS2
        ATTACKER -.->|"Kiểm thử hạn chế truy vấn"| NS1
        ATTACKER -.-> NS2
    end
    INFRA --> AWS
    AUDIT --> AWS
    REM --> NS1
    REM --> NS2
```

| Máy | Địa chỉ IP riêng | Vai trò |
|---|---|---|
| `ns1` | `10.0.10.11` | DNS Primary, quản lý và ký zone |
| `ns2` | `10.0.10.12` | DNS Secondary, đồng bộ zone qua TSIG |
| `client` | `10.0.20.11` | Kiểm thử truy vấn hợp lệ và xác thực DNSSEC |
| `attacker` | `10.0.30.11` | Kiểm thử các giới hạn truy cập trong lab |

Các địa chỉ trên là IP riêng của mô hình mặc định. Máy quản trị kết nối SSH qua public IP của EC2; public IP có thể thay đổi khi instance được khởi động lại.

## 3. Công nghệ sử dụng

| Công nghệ | Mục đích |
|---|---|
| Bash, AWS CLI | Tạo tài nguyên, sinh cấu hình và quản lý lab |
| Python, YAML, JSON Schema | Điều phối, định nghĩa và kiểm tra cấu trúc checklist |
| Pytest, SSH | Thực thi kiểm định và thu thập minh chứng |
| Ansible | Quản lý cấu hình và khắc phục vi phạm |
| Terraform | Khai báo hạ tầng AWS, đặc biệt cho lab CI tạm thời |
| GitHub Actions | Kiểm tra offline và kiểm thử tích hợp trên AWS |
| AWS EC2, VPC, Rocky Linux 9 | Hạ tầng và hệ điều hành lab |
| ISC BIND | Dịch vụ DNS |

## 4. Cấu trúc mã nguồn

```text
CIS-BENCHMARK/
├── .github/workflows/
│   ├── checks.yml
│   └── lab.yml
├── scripts/
│   ├── aws-login.sh
│   └── group6-topology.sh
├── cis-bind-audit/
│   ├── lab.py
│   ├── requirements.txt
│   ├── checklist/
│   │   ├── checklist.yaml
│   │   └── schema.json
│   ├── runner/
│   │   ├── conftest.py
│   │   ├── evaluate.py
│   │   ├── report.py
│   │   ├── run.py
│   │   ├── ssh.py
│   │   ├── test_live.py
│   │   └── tests/
│   │       ├── test_evaluate.py
│   │       ├── test_report_run.py
│   │       └── test_ssh.py
│   ├── ansible/
│   │   ├── inventory.syntax.ini
│   │   ├── site.yml
│   │   └── roles/
│   │       ├── bind_base/tasks/main.yml
│   │       ├── bind_acl/tasks/main.yml
│   │       ├── bind_tsig/tasks/main.yml
│   │       ├── bind_hardening/tasks/main.yml
│   │       ├── bind_dnssec/tasks/main.yml
│   │       └── bind_logging_rrl/tasks/main.yml
│   └── infra/terraform/
│       ├── .terraform.lock.hcl
│       └── main.tf
├── .gitignore
└── README.md
```

`lab.py` là CLI chính. `checklist.yaml` mô tả các phép kiểm và ánh xạ tiêu chí sang Ansible tag. `runner/` thực hiện kiểm định, xử lý kết quả và xuất báo cáo. `scripts/group6-topology.sh` cũng tạo cấu hình đầu vào cho Ansible và Terraform.

## 5. Phạm vi kiểm định CIS

| Ansible Role | Tiêu chí | Số lượng | Nội dung |
|---|---|---:|---|
| `bind_base` | 1.2, 1.3, 2.1, 2.2, 10.1, 10.2 | 6 | Vai trò máy chủ, tài khoản dịch vụ, SELinux |
| `bind_acl` | 3.2, 3.3 | 2 | Truy vấn đệ quy và nguồn truy vấn |
| `bind_tsig` | 4.3, 4.4, 5.1, 5.2 | 4 | Khóa TSIG, zone transfer và dynamic update |
| `bind_hardening` | 6.1, 6.2, 7.1, 7.3 | 4 | Ẩn thông tin máy chủ và cấu hình bảo mật BIND |
| `bind_dnssec` | 8.2, 8.5 | 2 | Thuật toán ký và xác thực chữ ký DNSSEC |
| `bind_logging_rrl` | 9.2, 9.5 | 2 | Logging và giới hạn tốc độ phản hồi |
| **Tổng cộng** | | **20** | |

Xem [checklist đầy đủ](cis-bind-audit/checklist/checklist.yaml) để biết điều kiện đánh giá từng tiêu chí. Các mục Manual (1.2, 3.3, 8.5) có phép kiểm hỗ trợ tự động nhưng vẫn cần xem xét minh chứng khi nghiệm thu. Việc ánh xạ đủ 20 tiêu chí sang remediation không bảo đảm mọi dạng vi phạm đều được sửa ngay, đặc biệt với vòng đời khóa và chữ ký DNSSEC.

## 6. Chuẩn bị môi trường

Khuyến nghị sử dụng Linux hoặc Ubuntu VM/WSL có kết nối tới lab. Cần Git, Python 3.12 trở lên (CI dùng 3.12), Bash 4+, AWS CLI v2, SSH/SCP, curl và openssl. Terraform 1.6 đến dưới 2.0 chỉ cần cho luồng IaC hoặc kiểm tra Terraform.

```bash
git clone https://github.com/trung300906/CIS-BENCHMARK.git
cd CIS-BENCHMARK
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r cis-bind-audit/requirements.txt
chmod +x scripts/*.sh
```

Mọi lệnh tiếp theo được thực hiện từ thư mục gốc repository, trong cùng phiên Bash đã kích hoạt môi trường Python.

### Thiết lập AWS credentials

Sử dụng credentials của tài khoản được phép quản lý lab. Ví dụ với file credentials theo định dạng AWS CLI do người dùng tự cung cấp:

```bash
export AWS_SHARED_CREDENTIALS_FILE="$PWD/resourcekey.txt"
export AWS_PROFILE=default
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION="$AWS_REGION"
aws sts get-caller-identity
```

Đổi profile và region theo môi trường thực tế. Với AWS Academy, cần session token còn hiệu lực. File `resourcekey.txt` không có sẵn trong repository. Có thể sử dụng `scripts/aws-login.sh` thay thế, nhưng script ghi đè `~/.aws/credentials`; sao lưu trước nếu cần giữ các profile hiện có.

## 7. Triển khai hoặc sử dụng lab

Chọn **một** trong các phương án dưới đây. Không tạo lab mới nếu chỉ cần kiểm định hệ thống của nhóm đã triển khai.

### 7.1. Triển khai mới bằng Bash

Chuẩn bị EC2 key pair đã tồn tại trong region sử dụng và private key tương ứng. Thay các giá trị minh họa bằng thông tin của mình:

```bash
export PROJECT=group6-topology
export KEY_NAME="ten-key-pair-aws"
export KEY_FILE="$HOME/.ssh/your-key.pem"
export ADMIN_CIDR="$(curl -4 -fsS https://api.ipify.org)/32"
chmod 600 "$KEY_FILE"
bash scripts/group6-topology.sh up
bash scripts/group6-topology.sh verify
```

`up` tạo tài nguyên, chuẩn bị cấu hình BIND và ghi state vào `.group6-topology/`. `verify` là kiểm tra nền, không thay thế Audit 20 tiêu chí. Việc tạo EC2 và các tài nguyên mạng có thể phát sinh chi phí. Không dùng lại thư mục state của lab khác.

### 7.2. Sử dụng lab hiện có

Cần có bản sao **được cấp quyền** của thư mục làm việc `.group6-topology/` tương ứng với lab (bao gồm `state.env`, khóa TSIG baseline nếu cần remediation), SSH private key đúng với EC2, và quyền truy cập mạng SSH tới cả bốn máy. State và khóa không được commit lên Git.

```bash
export KEY_FILE="$HOME/.ssh/your-key.pem"
chmod 600 "$KEY_FILE"
python cis-bind-audit/lab.py --key-file "$KEY_FILE" status --refresh
```

Cập nhật `PROJECT`, `AWS_REGION` và đường dẫn key cho đúng lab; có thể truyền trực tiếp `--project`, `--region`, `--work` trước subcommand nếu không dùng mặc định. `status --refresh` đối chiếu tag, VPC và instance ID, rồi cập nhật public IP cho bốn máy đang chạy. Lệnh này không tái tạo state từ đầu hoặc tự mở quyền SSH. Nếu chưa có state, lấy bản state hợp lệ từ người quản lý lab hoặc xuất state bằng `terraform-state` nếu lab được tạo bởi Terraform.

Nếu SSH bị timeout, kiểm tra public IP và Security Group; chỉ cấp SSH cho IP quản trị được phép (`/32`).

### 7.3. Triển khai bằng Terraform (tùy chọn)

Luồng Terraform cần các file userdata do Bash sinh ra. Ví dụ cho **lab mới, độc lập**, với key pair đã tồn tại và Terraform state riêng (không dùng chung state của lab khác):

```bash
export PROJECT=group6-tf
export KEY_NAME="ten-key-pair-aws"
export KEY_FILE="$HOME/.ssh/your-key.pem"
export WORK="$PWD/.group6-topology-tf"
export ADMIN_CIDR="$(curl -4 -fsS https://api.ipify.org)/32"
chmod 600 "$KEY_FILE"
bash scripts/group6-topology.sh render

export TF_VAR_region="$AWS_REGION"
export TF_VAR_project="$PROJECT"
export TF_VAR_admin_cidr="$ADMIN_CIDR"
export TF_VAR_key_name="$KEY_NAME"
export TF_VAR_build_work="$WORK"

terraform -chdir=cis-bind-audit/infra/terraform init
terraform -chdir=cis-bind-audit/infra/terraform plan
terraform -chdir=cis-bind-audit/infra/terraform apply
python cis-bind-audit/lab.py --work "$WORK" --key-file "$KEY_FILE" terraform-state
python cis-bind-audit/lab.py --work "$WORK" --key-file "$KEY_FILE" configure
```

Không áp dụng nếu thư mục Terraform đã quản lý một lab khác. `terraform-state` xuất thông tin từ Terraform output sang định dạng state của công cụ; `configure` tiếp tục cài đặt cấu hình BIND. Các lệnh Audit/Remediation bên dưới sử dụng `WORK` từ môi trường nếu đã đặt. Terraform CLI không thay thế toàn bộ chức năng cấu hình của Bash.

## 8. Audit – Kiểm định

```bash
# Kiểm định toàn bộ 20 tiêu chí
python cis-bind-audit/lab.py --key-file "$KEY_FILE" --out report/baseline audit

# Kiểm định riêng tiêu chí 6.1
python cis-bind-audit/lab.py --key-file "$KEY_FILE" --out report/check-6.1 audit --only 6.1

# Kiểm định nhiều tiêu chí
python cis-bind-audit/lab.py --key-file "$KEY_FILE" --out report/selected audit --only 2.2,3.2,4.4
```

Runner đọc checklist, thực thi lệnh kiểm tra qua SSH trên các máy tương ứng và đánh giá đầu ra theo điều kiện đã định nghĩa. Audit không tự áp dụng remediation. Khi phát hiện FAIL hoặc ERROR, CLI có thể trả về mã thoát khác 0.

## 9. Remediation – Khắc phục

### Xem trước thay đổi (Ansible check mode)

```bash
python cis-bind-audit/lab.py --key-file "$KEY_FILE" remediate --only 6.1
```

### Áp dụng và kiểm định lại

```bash
# Một tiêu chí
python cis-bind-audit/lab.py --key-file "$KEY_FILE" --out report/after-6.1 remediate --only 6.1 --apply

# Toàn bộ tiêu chí (chỉ thực hiện khi được phép thay đổi lab)
python cis-bind-audit/lab.py --key-file "$KEY_FILE" --out report/after remediate --apply
```

Không có `--apply`, công cụ dùng Ansible check mode; có `--apply`, công cụ áp dụng playbook rồi audit lại các tiêu chí đã chọn nếu Ansible thành công. Check mode vẫn có thể sinh cấu hình và inventory cục bộ. Một số tag dùng chung task nên có thể khôi phục nhiều thành phần liên quan, không chỉ một dòng cấu hình.

Remediation cần hai file khóa baseline `keys/xfer-key.key` và `keys/update-key.key` trong thư mục làm việc, đúng với lab hiện có. Nếu thiếu, liên hệ người quản lý để khôi phục bản baseline an toàn. Không tự tạo khóa mới hoặc chạy `configure` trên lab dùng chung chỉ để vượt qua lỗi này. Nội dung khóa TSIG không được hiển thị trong log Ansible.

Luồng kiểm thử đề xuất: Audit ban đầu → tạo vi phạm có kiểm soát trong lab được phép → Audit phát hiện → Remediation → Audit xác nhận. Không mô phỏng lỗi trên hệ thống đang phục vụ thực tế.

## 10. Báo cáo và minh chứng

Ví dụ khi dùng `--out report/baseline`:

```text
report/baseline/
├── results.json
├── report.md
└── evidence/
    ├── 1.2.txt
    ├── ...
    └── 10.2.txt
```

| Kết quả | Ý nghĩa |
|---|---|
| PASS | Đáp ứng các phép kiểm đã định nghĩa |
| FAIL | Có phép kiểm không đáp ứng điều kiện |
| ERROR | Phát sinh lỗi khi thực thi hoặc đánh giá |
| N/A | Tiêu chí không áp dụng theo bộ kiểm định |

```bash
cat report/baseline/report.md
```

Mục tiêu kiểm định toàn bộ là **20/20 PASS, 0 FAIL, 0 ERROR, 0 N/A**. Đây là kết quả theo phạm vi checklist của project, không phải chứng nhận tuân thủ toàn bộ CIS Benchmark.

## 11. Kiểm thử mã nguồn và CI/CD

### Kiểm thử offline

```bash
python -m pytest -q cis-bind-audit/runner/tests
python -m pytest --collect-only -q cis-bind-audit/runner/test_live.py
for script in scripts/*.sh; do bash -n "$script"; done
ansible-playbook -i cis-bind-audit/ansible/inventory.syntax.ini cis-bind-audit/ansible/site.yml --syntax-check
terraform -chdir=cis-bind-audit/infra/terraform fmt -check
terraform -chdir=cis-bind-audit/infra/terraform init -backend=false
terraform -chdir=cis-bind-audit/infra/terraform validate
```

`--collect-only` chỉ kiểm tra việc nhận diện test case, không chạy Audit qua SSH. Terraform init có thể cần Internet để tải provider.

### GitHub Actions

| Workflow | Hoạt động |
|---|---|
| [`checks.yml`](.github/workflows/checks.yml) | Unit test, thu thập test case, kiểm tra Bash, Ansible và Terraform khi push hoặc pull request |
| [`lab.yml`](.github/workflows/lab.yml) | Tạo lab tạm bằng Terraform, cấu hình BIND, Audit, xem trước Remediation, lưu artifact và thực hiện bước dọn hạ tầng |

Workflow AWS tự chạy khi push thay đổi source/workflow liên quan lên `master`, hoặc chạy thủ công qua **Actions → Temporary AWS lab audit → Run workflow**. Khi chạy thủ công, chọn `remediate` nếu muốn áp dụng Ansible rồi kiểm định lại.

Cấu hình repository variable `AWS_ROLE_ARN` cho OIDC, hoặc các repository secrets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` cho phiên AWS Academy. Có thể đặt variable `AWS_REGION` nếu khác mặc định. Phiên Academy hết hạn cần được cập nhật. Kiểm tra việc dọn tài nguyên thực tế nếu workflow bị lỗi hoặc bị gián đoạn.

### Kết quả đã ghi nhận

| Phiên bản / thời điểm | Kết quả |
|---|---|
| 07/12/2026 – phiên bản trước khi tái cấu trúc | [Offline checks](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867988624) thành công; [AWS audit](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47867991150) đạt 20/20 PASS; [lượt áp dụng remediation](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/47862571074) đạt 20/20 PASS trước và sau khi áp dụng, theo kết quả đã ghi nhận của nhóm |
| 13/12/2026 – cập nhật cấu trúc repository | Kiểm tra Pull Request #1 thành công; [AWS workflow trên commit merge](https://github.com/trung300906/CIS-BENCHMARK/actions/runs/49151579485) thất bại do token AWS không hợp lệ. Chưa xác nhận kiểm thử AWS thành công cho bản tái cấu trúc |

Theo dõi [GitHub Actions](https://github.com/trung300906/CIS-BENCHMARK/actions) để xem các lần kiểm thử mới hơn. Kết quả offline không thay thế kiểm thử trên lab thực tế.

## 12. Dọn dẹp hạ tầng và bảo mật

Chỉ xóa lab khi có quyền quản lý, đã xác nhận đúng tài khoản/state và nhóm không còn sử dụng. Chọn lệnh phù hợp với cách tạo lab:

```bash
# Lab tạo bằng Bash (có xác nhận)
bash scripts/group6-topology.sh destroy

# HOẶC lab tạo bằng Terraform (đúng state và biến đã dùng khi apply)
terraform -chdir=cis-bind-audit/infra/terraform destroy
```

Không dùng Bash `destroy`/`reset` để dọn lab Terraform. Không chạy cả hai lệnh trên cùng một lab. Sau khi dọn, kiểm tra AWS để xác nhận tài nguyên đã được giải phóng.

Không đưa lên repository: AWS credentials, SSH private key, khóa TSIG/DNSSEC riêng tư, `.group6-topology/`, thư mục làm việc khác chứa state/keys, Terraform state, `.venv/` hoặc báo cáo có dữ liệu nhạy cảm. Nếu sử dụng `WORK` khác mặc định (ví dụ `.group6-topology-tf/`), giữ ngoài Git hoặc bổ sung vào danh sách ignore cục bộ (`.git/info/exclude`) trước khi sinh dữ liệu. Không đưa bí mật vào ảnh chụp, log hoặc video demo.

---

**Nhóm 6 – NT542, Lập trình kịch bản**

Repository: <https://github.com/trung300906/CIS-BENCHMARK>

## Kiểm thử tính sẵn sàng của DNS

Script `scripts/dns-monitor.sh` giám sát liên tục khả năng phân giải
DNS từ Client trong quá trình Audit và Remediation.

Sao chép script tới EC2 Client bằng SSH:

```bash
scp -i "$KEY_FILE" scripts/dns-monitor.sh rocky@"$CLIENT_PUBLIC_IP":~/dns-monitor.sh
ssh -i "$KEY_FILE" rocky@"$CLIENT_PUBLIC_IP"
bash ~/dns-monitor.sh
```

Trong đó `CLIENT_PUBLIC_IP` là địa chỉ IP public hiện tại của Client.

Script kiểm tra đồng thời ns1 và ns2, xác nhận phản hồi DNS hợp lệ
và bản ghi A của www.group6.local có giá trị mong đợi.

- PASS: Máy chủ phản hồi đúng.
- FAIL: Máy chủ không phản hồi đúng.
- AVAILABLE: Ít nhất một máy chủ phản hồi đúng.
- UNAVAILABLE: Cả hai máy chủ đều không phản hồi đúng.

Trong khi giám sát, thực hiện Audit và Remediation ở terminal khác.
Nhấn Ctrl+C để dừng, xem thống kê và lưu kết quả dưới dạng CSV.

Kết quả phản ánh tính sẵn sàng tại các thời điểm lấy mẫu trong
môi trường thực nghiệm.

### Tái hiện kịch bản demo

Sau khi chuẩn bị môi trường lab, kích hoạt Python venv,
cấu hình SSH key và cập nhật inventory bằng `status --refresh`,
nạp các hàm hỗ trợ demo trên máy điều phối Linux:

```bash
source scripts/demo-commands.sh
audit_demo baseline
```

Khởi chạy `dns-monitor.sh` từ Client trong terminal riêng.
Sau đó thực hiện:

```bash
demo_faults
audit_demo before --only "$CONTROLS"
lab remediate remediate --only "$CONTROLS" --apply
audit_demo final
```

Cuối cùng, dừng chương trình giám sát bằng Ctrl+C để xem thống kê.

Các hàm sử dụng inventory hiện có từ state.env và lưu báo cáo
trong thư mục report/demo-<timestamp>.

Lưu ý: demo_faults cố ý thay đổi cấu hình bảo mật và dừng BIND
trên ns2. Chỉ sử dụng trong môi trường lab của nhóm.
