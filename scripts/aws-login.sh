#!/usr/bin/env bash
# Cập nhật credentials AWS (AWS Academy / IAM user) vào ~/.aws/credentials
# Dùng: ./aws-login.sh
set -euo pipefail

CRED="$HOME/.aws/credentials"
mkdir -p "$HOME/.aws"
chmod 700 "$HOME/.aws"

echo "== Nhập credentials (dán bằng chuột phải hoặc Ctrl+Shift+V) =="
read -rp  "AWS Access Key ID     : " AK
read -rsp "AWS Secret Access Key : " SK; echo
read -rsp "AWS Session Token     : " ST; echo

if [[ -z "$AK" || -z "$SK" ]]; then
  echo "LỖI: Access Key / Secret Key không được rỗng." >&2
  exit 1
fi

umask 077
{
  echo "[default]"
  echo "aws_access_key_id = $AK"
  echo "aws_secret_access_key = $SK"
  [[ -n "$ST" ]] && echo "aws_session_token = $ST"
} > "$CRED"
chmod 600 "$CRED"

echo
echo "== Đã ghi $CRED (mode 600) =="
echo "== Kiểm tra danh tính =="
aws sts get-caller-identity
