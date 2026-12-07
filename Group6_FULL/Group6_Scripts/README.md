# HƯỚNG DẪN CHẠY KỊCH BẢN (NHÓM 6 - NT542)

Phần cuối kỳ (checklist YAML, runner Python, evidence, Ansible và Terraform/CI) được hướng dẫn trong [README ở thư mục gốc](../../README.md). Khi dùng AWS Academy, đặt `AWS_SHARED_CREDENTIALS_FILE` trỏ đến đúng file credentials của account lab trước khi chạy script; profile mặc định trên máy có thể thuộc account khác.

## 1. Yêu cầu môi trường
- Máy Linux (Arch Linux / Ubuntu / Debian / Rocky) có cài: `aws-cli`, `ssh`, `curl`, `bash 4+`.

## 2. Các bước thực hiện
### Bước 1: Nạp thông tin đăng nhập AWS
```bash
./aws-login.sh
```

### Bước 2: Tự động khởi tạo hạ tầng AWS & cấu hình BIND 9
```bash
export KEY_NAME=group6-keypair
export KEY_FILE=$PWD/group6-keypair.pem
export ADMIN_CIDR=$(curl -4 -s https://api.ipify.org)/32
./group6-topology.sh up
```

### Bước 3: Chạy kịch bản kiểm định 20 tiêu chí CIS Benchmark
```bash
./tests/audit.sh all
```
Hoặc kiểm tra từng tiêu chí:
```bash
./tests/audit.sh 1.2
./tests/audit.sh summary
```

### Bước 4: Hủy hạ tầng sau khi hoàn tất
```bash
./group6-topology.sh destroy
```
