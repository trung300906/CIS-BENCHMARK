#!/usr/bin/env bash
#
# dns-lab.sh - Dựng mô hình DNS lab trên AWS và cấu hình sẵn BIND để sẵn sàng kiểm thử
#              20 tiêu chí CIS (ns1 Master, ns2 Slave, client, attacker).
#
# Yêu cầu ở máy chạy script: aws cli v2 (đã `aws configure`), ssh, scp, curl, bash 4+.
#
# Cách dùng:
#   export KEY_NAME=<tên key pair trên AWS>
#   export KEY_FILE=~/.ssh/<file .pem tương ứng>
#   ./group6-topology.sh up          # tạo hạ tầng + cài package + cấu hình BIND
#   ./group6-topology.sh verify      # kiểm tra nền nhanh (chưa phải bộ test CIS đầy đủ)
#   ./group6-topology.sh status      # xem IP và lệnh SSH
#   ./group6-topology.sh configure   # chạy lại riêng phần cấu hình (sau khi sửa script)
#   ./group6-topology.sh render      # chỉ sinh file cấu hình ở local để xem/kiểm tra, không đụng AWS
#   ./group6-topology.sh ssh ns1     # SSH nhanh (ns1|ns2|client|attacker)
#   ./group6-topology.sh destroy     # xóa toàn bộ tài nguyên đã tạo
#
# Biến có thể ghi đè: AWS_REGION, AZ, INSTANCE_TYPE, ADMIN_CIDR, ZONE, AMI_ID, AMI_OWNER,
#                     AMI_NAME, SSH_USER, PROJECT, WORK
#
set -Eeuo pipefail
trap 'echo "[LỖI] dòng ${LINENO}: ${BASH_COMMAND}" >&2' ERR

# ----------------------------------------------------------------------------
# Tham số
# ----------------------------------------------------------------------------
AWS_REGION="${AWS_REGION:-us-east-1}"
AZ="${AZ:-${AWS_REGION}a}"
KEY_NAME="${KEY_NAME:-}"
KEY_FILE="${KEY_FILE:-}"
INSTANCE_TYPE="${INSTANCE_TYPE:-t3.small}"
ADMIN_CIDR="${ADMIN_CIDR:-}"
ZONE="${ZONE:-group6.local}"
AMI_ID="${AMI_ID:-}"
AMI_OWNER="${AMI_OWNER:-792107900819}"       # tài khoản AWS của Rocky Linux - hãy tự kiểm tra lại
AMI_NAME="${AMI_NAME:-Rocky-9-EC2-Base-9*x86_64*}"
SSH_USER="${SSH_USER:-rocky}"
PROJECT="${PROJECT:-group6-topology}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -d "$SCRIPT_DIR/../../cis-bind-audit" ]]; then
  LAB_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
else
  LAB_ROOT="$SCRIPT_DIR"
fi
WORK="${WORK:-$LAB_ROOT/.group6-topology}"
STATE="$WORK/state.env"

export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""
export MSYS_NO_PATHCONV=1   # Git Bash (Windows): không tự đổi đường dẫn POSIX khi gọi chương trình native

VPC_CIDR=10.0.0.0/16
DNS_CIDR=10.0.10.0/24
CLI_CIDR=10.0.20.0/24
ATK_CIDR=10.0.30.0/24
NS1_IP=10.0.10.11
NS2_IP=10.0.10.12
CLI_IP=10.0.20.11
ATK_IP=10.0.30.11

# ----------------------------------------------------------------------------
# Hàm tiện ích
# ----------------------------------------------------------------------------
log()  { printf '\033[1;34m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "Thiếu lệnh: $1"; }

# Đường dẫn cho aws cli: trên Git Bash/Windows, aws là chương trình native nên cần dạng F:/...
native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

save() { printf "%s='%s'\n" "$1" "$2" >> "$STATE"; }
load_state() {
  [[ -f $STATE ]] || die "Chưa có state ($STATE). Hãy chạy: $0 up"
  local override_key="$KEY_FILE" override_admin="$ADMIN_CIDR"
  # shellcheck disable=SC1090
  source "$STATE"
  KEY_FILE="${CIS_SSH_KEY:-${override_key:-${KEY_FILE:-}}}"
  ADMIN_CIDR="${override_admin:-${ADMIN_CIDR:-}}"
  export AWS_DEFAULT_REGION="$AWS_REGION"
}

ssh_opts() {
  SSH_OPTS=(-i "$KEY_FILE" -o StrictHostKeyChecking=accept-new
            -o UserKnownHostsFile="$WORK/known_hosts" -o ConnectTimeout=10
            -o ServerAliveInterval=15 -o LogLevel=ERROR -o BatchMode=yes)
}
rssh() { local ip=$1; shift; ssh "${SSH_OPTS[@]}" "$SSH_USER@$ip" "$@"; }
rscp() { scp -q "${SSH_OPTS[@]}" "$@"; }

pub_of() {
  case $1 in
    ns1) echo "$NS1_PUB" ;; ns2) echo "$NS2_PUB" ;;
    client) echo "$CLI_PUB" ;; attacker) echo "$ATK_PUB" ;;
    *) die "Tên máy không hợp lệ: $1 (ns1|ns2|client|attacker)" ;;
  esac
}

# ----------------------------------------------------------------------------
# Sinh cấu hình (chạy ở local, không cần AWS)
# ----------------------------------------------------------------------------
gen_key() {
  local name=$1 f="$WORK/keys/$1.key"
  if [[ ! -f $f ]]; then
    ( umask 077
      printf 'key "%s" {\n    algorithm hmac-sha256;\n    secret "%s";\n};\n' \
        "$name" "$(head -c 32 /dev/urandom | base64)" > "$f" )
  fi
}

render_named_conf() {   # $1=role $2=ip
  local role=$1 ip=$2 upd="" notify=""
  if [[ $role == ns1 ]]; then
    upd='include "/etc/named/keys/update.key";'
    notify="also-notify { $NS2_IP; };"
  fi
  cat <<EOF
// Sinh tự động bởi dns-lab.sh - vai trò: $role ($ip)
include "/etc/named/acl.conf";
include "/etc/named/keys/xfer.key";
$upd

options {
    // 7.1 - không đặt query-source port cố định (để BIND tự chọn)
    listen-on port 53 { 127.0.0.1; $ip; };
    listen-on-v6 { none; };
    directory "/var/named";
    dump-file "/var/named/data/cache_dump.db";
    statistics-file "/var/named/data/named_stats.txt";
    memstatistics-file "/var/named/data/named_mem_stats.txt";
    pid-file "/run/named/named.pid";
    session-keyfile "/run/named/session.key";
    managed-keys-directory "/var/named/dynamic";

    // 1.3 / 3.2 - name server chuyên biệt (authoritative), tắt đệ quy
    recursion no;
    allow-recursion { none; };
    allow-query-cache { none; };

    // 3.3 - giới hạn nguồn truy vấn
    allow-query { localhost; dns-servers; trusted-clients; };

    // 5.1 - mặc định cấm chuyển zone; chỉ cho phép theo khóa TSIG ở từng zone
    allow-transfer { none; };
    notify yes;
    $notify

    // 6.1 / 6.2 - không lộ phiên bản và định danh máy chủ
    version "none";
    hostname none;
    server-id none;

    // 7.3 - không chấp nhận chữ ký DNSSEC hết hạn
    dnssec-validation auto;
    dnssec-accept-expired no;

    // 9.5 - Response Rate Limiting (ns1/ns2 được miễn để không ảnh hưởng đồng bộ)
    rate-limit {
        responses-per-second 5;
        referrals-per-second 5;
        nodata-per-second 5;
        nxdomains-per-second 5;
        errors-per-second 5;
        window 5;
        slip 2;
        exempt-clients { localhost; dns-servers; };
    };

    minimal-responses yes;
    querylog yes;
};

include "/etc/named/logging.conf";
include "/etc/named/zones.conf";
EOF
}

render_acl_conf() {
  cat <<EOF
acl "dns-servers"     { $NS1_IP; $NS2_IP; };
acl "trusted-clients" { $CLI_CIDR; };
EOF
}

render_logging_conf() {
  cat <<'EOF'
// 9.2 / 9.3 - logging file channel + syslog channel
logging {
    channel default_syslog { syslog daemon; severity info; };
    channel bind_file {
        file "/var/log/named/named.log" versions 5 size 20m;
        severity info; print-time yes; print-severity yes; print-category yes;
    };
    channel security_file {
        file "/var/log/named/security.log" versions 5 size 20m;
        severity info; print-time yes; print-severity yes; print-category yes;
    };
    channel query_file {
        file "/var/log/named/query.log" versions 5 size 50m;
        severity dynamic; print-time yes;
    };
    channel rl_file {
        file "/var/log/named/rate-limit.log" versions 3 size 10m;
        severity info; print-time yes; print-category yes;
    };

    category default         { default_syslog; bind_file; };
    category general         { default_syslog; bind_file; };
    category config          { default_syslog; bind_file; };
    category dnssec          { default_syslog; bind_file; };
    category network         { default_syslog; bind_file; };
    category update          { default_syslog; bind_file; };
    category update-security { security_file; };
    category xfer-in         { default_syslog; bind_file; };
    category xfer-out        { default_syslog; bind_file; };
    category notify          { bind_file; };
    category security        { default_syslog; security_file; };
    category queries         { query_file; };
    category rate-limit      { rl_file; };
    category lame-servers    { null; };
};
EOF
}

render_zones_conf() {   # $1=role
  if [[ $1 == ns1 ]]; then
    cat <<EOF
// 8.2 - khóa ký dùng ECDSAP256SHA256 (thuật toán 13)
dnssec-policy "lab-policy" {
    keys {
        ksk lifetime unlimited algorithm ecdsap256sha256;
        zsk lifetime 90d algorithm ecdsap256sha256;
    };
};

zone "$ZONE" IN {
    type master;
    file "dynamic/$ZONE.zone";
    key-directory "/var/named/dynamic/keys";
    dnssec-policy "lab-policy";                    // 8.5 - ký zone
    allow-transfer { key xfer-key; };              // 5.1 - AXFR/IXFR chỉ với TSIG
    also-notify { $NS2_IP; };
    // 5.2 - dynamic update chỉ khi có khóa update-key
    update-policy { grant update-key subdomain $ZONE. A AAAA TXT; };
};
EOF
  else
    cat <<EOF
server $NS1_IP { keys xfer-key; };

zone "$ZONE" IN {
    type slave;
    masters { $NS1_IP key xfer-key; };
    file "slaves/$ZONE.db";
    allow-notify { $NS1_IP; };
    allow-transfer { none; };
};
EOF
  fi
}

render_zone_file() {
  cat <<EOF
\$TTL 300
@   IN SOA ns1.$ZONE. admin.$ZONE. ( $(date +%Y%m%d)01 3600 900 604800 300 )
    IN NS  ns1.$ZONE.
    IN NS  ns2.$ZONE.
ns1     IN A   $NS1_IP
ns2     IN A   $NS2_IP
client  IN A   $CLI_IP
www     IN A   10.0.20.80
test    IN TXT "dns-lab"
EOF
}

# Script chạy trên ns1/ns2 (root) - cài đặt cấu hình đã đẩy lên /tmp/dnslab
render_install_sh() {
  cat <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
: "${ROLE:?}"; : "${ZONE:?}"

# 2.2 / 2.3 - tài khoản dịch vụ không đăng nhập được
usermod -s /sbin/nologin named
passwd -l named >/dev/null 2>&1 || true

# 10.1 - SELinux Enforcing (hiện tại và sau khi reboot)
setenforce 1 2>/dev/null || true
sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
systemctl enable --now chronyd >/dev/null 2>&1 || true

# 1.2 - máy DNS chuyên dụng; chỉ dừng các unit có thực trên máy.
for unit in bluetooth.service rpcbind.service rpcbind.socket nis-domainname.service httpd.service nginx.service mariadb.service postgresql.service; do
  if systemctl cat "$unit" >/dev/null 2>&1; then
    systemctl disable --now "$unit"
  fi
done

# Cấu hình: owner root, group named, không cho "other" (2.4-2.8, 4.4)
[ -f /etc/named.conf.orig ] || cp -p /etc/named.conf /etc/named.conf.orig
install -d -o root -g named -m 750 /etc/named /etc/named/keys
install -o root -g named -m 640 named.conf /etc/named.conf
for f in acl.conf logging.conf zones.conf; do
  install -o root -g named -m 640 "$f" "/etc/named/$f"
done
install -o root -g named -m 640 xfer.key /etc/named/keys/xfer.key

# 9.2 - thư mục log
install -d -o named -g named -m 750 /var/log/named
install -d -o root  -g named -m 770 /var/named/data

if [ "$ROLE" = ns1 ]; then
  install -o root -g named -m 640 update.key /etc/named/keys/update.key
  install -d -o named -g named -m 750 /var/named/dynamic /var/named/dynamic/keys
  # chỉ nạp zone ban đầu nếu chưa có (không ghi đè zone đã ký/đã cập nhật động)
  [ -f "/var/named/dynamic/$ZONE.zone" ] || \
    install -o named -g named -m 640 zone.db "/var/named/dynamic/$ZONE.zone"
else
  install -d -o root -g named -m 770 /var/named/slaves
fi

restorecon -R /etc/named /etc/named.conf /var/named /var/log/named

if systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-service=dns >/dev/null
  firewall-cmd --reload >/dev/null
fi

check() { named-checkconf -z /etc/named.conf; }
if ! check >/tmp/named-check.out 2>&1; then
  if grep -q dnssec-accept-expired /tmp/named-check.out; then
    echo "[WARN] Bản BIND này không hỗ trợ dnssec-accept-expired; bỏ dòng này (mặc định vẫn là 'no')."
    sed -i '/dnssec-accept-expired/d' /etc/named.conf
    check
  else
    cat /tmp/named-check.out; exit 1
  fi
fi

systemctl enable named >/dev/null 2>&1
systemctl restart named
sleep 2
systemctl is-active --quiet named || { journalctl -u named -n 40 --no-pager; exit 1; }
echo "[OK] $ROLE: named đang chạy ($(named -v))"
EOF
}

render_mk_anchor() {
  cat <<'EOF'
#!/usr/bin/env bash
# Tạo trust anchor từ KSK của zone để dùng với: delv @ns1 -a ~/lab/anchor.conf <zone> SOA
set -euo pipefail
srv=$1; zone=$2
line=""
for _ in $(seq 1 30); do
  line=$(dig @"$srv" "$zone" DNSKEY +short +time=3 +tries=1 2>/dev/null |
         awk '$1==257{printf "%s %s %s ",$1,$2,$3; for(i=4;i<=NF;i++) printf "%s",$i; print ""; exit}')
  [ -n "$line" ] && break
  sleep 4
done
[ -n "$line" ] || { echo "Không lấy được KSK của $zone từ $srv" >&2; exit 1; }
read -r flags proto alg key <<<"$line"
mkdir -p ~/lab
cat > ~/lab/anchor.conf <<EOT
trust-anchors {
    "$zone." static-key $flags $proto $alg "$key";
};
EOT
echo "[OK] đã tạo ~/lab/anchor.conf"
EOF
}

render_configs() {
  local b="$WORK/build" role ip
  rm -rf "$b"
  mkdir -p "$b/ns1" "$b/ns2" "$b/client" "$WORK/keys"
  chmod 700 "$WORK/keys"
  gen_key xfer-key
  gen_key update-key
  for role in ns1 ns2; do
    if [[ $role == ns1 ]]; then ip=$NS1_IP; else ip=$NS2_IP; fi
    render_named_conf "$role" "$ip" > "$b/$role/named.conf"
    render_acl_conf                 > "$b/$role/acl.conf"
    render_logging_conf             > "$b/$role/logging.conf"
    render_zones_conf "$role"       > "$b/$role/zones.conf"
    render_install_sh               > "$b/$role/install.sh"
    cp "$WORK/keys/xfer-key.key" "$b/$role/xfer.key"
  done
  render_zone_file > "$b/ns1/zone.db"
  cp "$WORK/keys/update-key.key" "$b/ns1/update.key"
  render_mk_anchor > "$b/client/mk-anchor.sh"
  chmod 600 "$b"/ns*/*.key
}

# ----------------------------------------------------------------------------
# user-data (cài package khi instance khởi động lần đầu)
# ----------------------------------------------------------------------------
render_userdata() {
  local d="$WORK/userdata"
  mkdir -p "$d"
  for h in ns1 ns2; do
    cat > "$d/$h.sh" <<EOF
#!/bin/bash
hostnamectl set-hostname $h.$ZONE
dnf -y install bind bind-utils policycoreutils-python-utils chrony
systemctl enable --now chronyd
EOF
  done
  cat > "$d/client.sh" <<EOF
#!/bin/bash
hostnamectl set-hostname client.$ZONE
dnf -y install bind-utils
EOF
  cat > "$d/attacker.sh" <<EOF
#!/bin/bash
hostnamectl set-hostname attacker.$ZONE
dnf -y install bind-utils nmap python3-pip epel-release
dnf -y install dnsperf || echo "dnsperf không có trong repo, cài thủ công" >> /var/log/dnslab-userdata.log
pip3 install dnsrecon || echo "dnsrecon cài thất bại, cài thủ công" >> /var/log/dnslab-userdata.log
EOF
}

# ----------------------------------------------------------------------------
# Lệnh: render
# ----------------------------------------------------------------------------
cmd_render() {
  mkdir -p "$WORK"
  render_configs
  render_userdata
  log "Đã sinh cấu hình tại $WORK/build (khóa TSIG ở $WORK/keys - KHÔNG commit/gửi qua chat)"
}

# ----------------------------------------------------------------------------
# Lệnh: up
# ----------------------------------------------------------------------------
preflight() {
  need aws; need ssh; need scp; need curl
  [[ -n $KEY_NAME ]] || die "Hãy đặt KEY_NAME (tên key pair trên AWS)."
  [[ -n $KEY_FILE && -f $KEY_FILE ]] || die "Hãy đặt KEY_FILE trỏ tới file .pem hợp lệ."
  chmod 600 "$KEY_FILE" 2>/dev/null || true
  aws sts get-caller-identity --query Account --output text >/dev/null \
    || die "AWS CLI chưa có credentials hợp lệ."
  if [[ -z $ADMIN_CIDR ]]; then
    local admin_ip
    admin_ip=$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://api.ipify.org) \
      || die "Không lấy được IP quản trị. Đặt ADMIN_CIDR=<IP>/32."
    [[ $admin_ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "IP quản trị không hợp lệ."
    ADMIN_CIDR="$admin_ip/32"
  fi
  aws ec2 describe-key-pairs --key-names "$KEY_NAME" --query 'KeyPairs[0].KeyName' --output text >/dev/null
  log "SSH chỉ cho phép từ: $ADMIN_CIDR"
}

mk_sg() { aws ec2 create-security-group --group-name "$PROJECT-$1" \
            --description "$PROJECT $1" --vpc-id "$VPC" --query GroupId --output text; }

launch() {   # name subnet sg ip
  aws ec2 run-instances --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" --subnet-id "$2" --security-group-ids "$3" \
    --private-ip-address "$4" --associate-public-ip-address \
    --metadata-options HttpTokens=required,HttpEndpoint=enabled \
    --user-data "file://$(native_path "$WORK/userdata/$1.sh")" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$PROJECT-$1},{Key=Project,Value=$PROJECT}]" \
    --query 'Instances[0].InstanceId' --output text
}

cmd_up() {
  preflight
  [[ ! -f $STATE ]] || die "Đã có state ($STATE). Dùng '$0 configure' hoặc '$0 destroy' trước."
  mkdir -p "$WORK"; : > "$STATE"; chmod 600 "$STATE"
  local setting
  for setting in KEY_NAME KEY_FILE ZONE PROJECT AWS_REGION AZ INSTANCE_TYPE ADMIN_CIDR SSH_USER; do
    save "$setting" "${!setting}"
  done
  ssh_opts
  render_userdata
  render_configs

  if [[ -z $AMI_ID ]]; then
    AMI_ID=$(aws ec2 describe-images --owners "$AMI_OWNER" \
      --filters "Name=name,Values=$AMI_NAME" "Name=architecture,Values=x86_64" "Name=state,Values=available" \
      --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)
  fi
  [[ $AMI_ID == ami-* ]] || die "Không tìm thấy AMI Rocky Linux. Đặt AMI_ID thủ công."
  log "AMI: $AMI_ID"

  log "Tạo VPC và subnet"
  VPC=$(aws ec2 create-vpc --cidr-block "$VPC_CIDR" \
        --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$PROJECT},{Key=Project,Value=$PROJECT}]" \
        --query Vpc.VpcId --output text); save VPC "$VPC"
  local sn
  for sn in dns:$DNS_CIDR cli:$CLI_CIDR atk:$ATK_CIDR; do
    local id
    id=$(aws ec2 create-subnet --vpc-id "$VPC" --cidr-block "${sn#*:}" --availability-zone "$AZ" \
         --tag-specifications "ResourceType=subnet,Tags=[{Key=Name,Value=$PROJECT-${sn%%:*}},{Key=Project,Value=$PROJECT}]" \
         --query Subnet.SubnetId --output text)
    save "SN_${sn%%:*}" "$id"
  done
  load_state

  log "Tạo Internet Gateway và route"
  IGW=$(aws ec2 create-internet-gateway --query InternetGateway.InternetGatewayId --output text); save IGW "$IGW"
  aws ec2 attach-internet-gateway --internet-gateway-id "$IGW" --vpc-id "$VPC"
  RT=$(aws ec2 create-route-table --vpc-id "$VPC" --query RouteTable.RouteTableId --output text); save RT "$RT"
  aws ec2 create-route --route-table-id "$RT" --destination-cidr-block 0.0.0.0/0 --gateway-id "$IGW" >/dev/null
  local s
  for s in "$SN_dns" "$SN_cli" "$SN_atk"; do
    aws ec2 associate-route-table --route-table-id "$RT" --subnet-id "$s" >/dev/null
  done

  log "Tạo Security Group"
  SG_DNS=$(mk_sg dns);      save SG_DNS "$SG_DNS"
  SG_CLI=$(mk_sg client);   save SG_CLI "$SG_CLI"
  SG_ATK=$(mk_sg attacker); save SG_ATK "$SG_ATK"
  local sg p
  for sg in "$SG_DNS" "$SG_CLI" "$SG_ATK"; do
    aws ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 22 --cidr "$ADMIN_CIDR" >/dev/null
    aws ec2 authorize-security-group-ingress --group-id "$sg" --protocol icmp --port -1 --cidr "$VPC_CIDR" >/dev/null
  done
  for p in tcp udp; do
    # ns1 <-> ns2 (NOTIFY, AXFR/IXFR)
    aws ec2 authorize-security-group-ingress --group-id "$SG_DNS" --protocol "$p" --port 53 --source-group "$SG_DNS" >/dev/null
    # client và attacker tới được cổng 53: để BIND tự trả lời/REFUSED theo ACL của nó
    aws ec2 authorize-security-group-ingress --group-id "$SG_DNS" --protocol "$p" --port 53 --cidr "$CLI_CIDR" >/dev/null
    aws ec2 authorize-security-group-ingress --group-id "$SG_DNS" --protocol "$p" --port 53 --cidr "$ATK_CIDR" >/dev/null
  done

  log "Tạo 4 EC2 instance"
  local iid
  iid=$(launch ns1 "$SN_dns" "$SG_DNS" "$NS1_IP");      save NS1_ID "$iid"
  iid=$(launch ns2 "$SN_dns" "$SG_DNS" "$NS2_IP");      save NS2_ID "$iid"
  iid=$(launch client "$SN_cli" "$SG_CLI" "$CLI_IP");   save CLI_ID "$iid"
  iid=$(launch attacker "$SN_atk" "$SG_ATK" "$ATK_IP"); save ATK_ID "$iid"
  load_state
  aws ec2 wait instance-running --instance-ids "$NS1_ID" "$NS2_ID" "$CLI_ID" "$ATK_ID"

  local v
  local pip
  for v in NS1:$NS1_ID NS2:$NS2_ID CLI:$CLI_ID ATK:$ATK_ID; do
    pip=$(aws ec2 describe-instances --instance-ids "${v#*:}" \
      --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
    [[ $pip == *.*.*.* ]] || die "Không lấy được IP công khai của ${v%%:*}"
    save "${v%%:*}_PUB" "$pip"
  done
  load_state
  cmd_status
  cmd_configure
}

# ----------------------------------------------------------------------------
# Lệnh: configure
# ----------------------------------------------------------------------------
wait_host() {   # name
  local ip n=0
  ip=$(pub_of "$1")
  log "Chờ $1 ($ip) sẵn sàng SSH và cloud-init hoàn tất"
  until rssh "$ip" true </dev/null 2>/dev/null; do
    n=$((n+1)); [[ $n -le 60 ]] || die "Không SSH được vào $1"
    sleep 5
  done
  rssh "$ip" 'sudo cloud-init status --wait >/dev/null 2>&1' </dev/null \
    || die "cloud-init lỗi trên $1; xem /var/log/cloud-init-output.log"
}

push_ns() {   # role
  local role=$1 pub
  pub=$(pub_of "$role")
  rssh "$pub" 'rm -rf /tmp/dnslab && mkdir -m 700 /tmp/dnslab' </dev/null
  rscp "$WORK/build/$role/"* "$SSH_USER@$pub:/tmp/dnslab/"
  rssh "$pub" "sudo ROLE=$role ZONE=$ZONE bash /tmp/dnslab/install.sh" </dev/null
  rssh "$pub" 'sudo rm -rf /tmp/dnslab' </dev/null   # xóa bản sao khóa TSIG tạm
}

cmd_configure() {
  load_state
  [[ -n $KEY_FILE && -f $KEY_FILE ]] || die "Hãy đặt KEY_FILE."
  ssh_opts
  render_configs

  local h
  for h in ns1 ns2 client attacker; do wait_host "$h"; done
  rssh "$NS1_PUB" 'rpm -q bind >/dev/null' </dev/null || die "ns1 chưa cài bind (user-data lỗi?). Xem /var/log/cloud-init-output.log"
  rssh "$NS2_PUB" 'rpm -q bind >/dev/null' </dev/null || die "ns2 chưa cài bind."

  log "Cấu hình ns1 (Master)"; push_ns ns1
  log "Cấu hình ns2 (Slave)";  push_ns ns2

  log "Cấu hình client"
  rssh "$CLI_PUB" 'install -d -m 700 ~/lab' </dev/null
  rscp "$WORK/keys/update-key.key" "$SSH_USER@$CLI_PUB:lab/update.key"
  rscp "$WORK/build/client/mk-anchor.sh" "$SSH_USER@$CLI_PUB:lab/mk-anchor.sh"
  rssh "$CLI_PUB" 'chmod 600 ~/lab/update.key; chmod 700 ~/lab/mk-anchor.sh' </dev/null
  rssh "$CLI_PUB" "~/lab/mk-anchor.sh $NS1_IP $ZONE" </dev/null

  log "Cấu hình attacker"
  rssh "$ATK_PUB" "install -d -m 700 ~/lab; printf '%s A\n%s A\n%s SOA\n' www.$ZONE ns1.$ZONE $ZONE > ~/lab/queries.txt" </dev/null

  log "Xong. Chạy '$0 verify' để kiểm tra nền."
}

# ----------------------------------------------------------------------------
# Lệnh: verify  (kiểm tra nền - không thay thế bộ test CIS đầy đủ)
# ----------------------------------------------------------------------------
verify_remote_ns() {
  cat <<'EOF'
echo "SELinux          : $(getenforce)"
echo "named (ps -eZ)   : $(ps -eZ | grep -w named | head -1)"
echo "named user/group : $(ps -o user=,group= -C named | head -1)"
echo "shell của named  : $(getent passwd named | cut -d: -f7)"
echo "dịch vụ lắng nghe:"; sudo ss -lntup | grep -E ':(53|953)\b' | awk '{print "   "$1, $5}'
echo "quyền file:"; sudo sh -c "stat -c '   %U:%G %a %n' /etc/named.conf /etc/named /etc/named/keys /etc/named/keys/*"
echo "log:"; sudo ls -l /var/log/named | sed 's/^/   /'
EOF
}

verify_remote_dig() {
  cat <<'EOF'
role=$1; ns1=$2; ns2=$3; zone=$4
st() {  # in "status | câu trả lời" cho một truy vấn dig
  dig "$@" +time=3 +tries=1 2>&1 | awk '
    /status:/ {match($0,/status: [A-Z]+/); s=substr($0,RSTART+8,RLENGTH-8)}
    /^[^;]/ && NF {a=a" "$0}
    END {print (s ? s : "KHÔNG PHẢN HỒI(timeout)") " |" a}'
}
echo "SOA @ns1               : $(st @$ns1 $zone SOA)"
echo "A www @ns1             : $(st @$ns1 www.$zone A)"
echo "A www @ns2             : $(st @$ns2 www.$zone A)"
echo "version.bind @ns1      : $(st @$ns1 version.bind chaos txt)"
echo "hostname.bind @ns1     : $(st @$ns1 hostname.bind chaos txt)"
echo "đệ quy (google.com)    : $(st @$ns1 google.com A)"
echo "AXFR không khóa @ns1   : $(dig @$ns1 $zone AXFR +time=3 +tries=1 2>&1 | grep -ciE 'Transfer failed|REFUSED|timed out') dòng báo lỗi (mong đợi >=1)"
if [ "$role" = client ]; then
  echo "delv (DNSSEC) @ns1     : $(delv @$ns1 -a ~/lab/anchor.conf +root=$zone $zone SOA 2>&1 | head -2 | tr '\n' ' ')"
  printf 'server %s\nzone %s\nupdate add verify.%s 60 TXT "ok"\nsend\n' $ns1 $zone $zone > /tmp/upd.txt
  if nsupdate -k ~/lab/update.key /tmp/upd.txt 2>&1; then echo "update có khóa         : THÀNH CÔNG (mong đợi)"; else echo "update có khóa         : THẤT BẠI (không mong đợi)"; fi
  printf 'server %s\nzone %s\nupdate delete verify.%s TXT\nsend\n' $ns1 $zone $zone > /tmp/upd.txt
  nsupdate -k ~/lab/update.key /tmp/upd.txt >/dev/null 2>&1 || true
  rm -f /tmp/upd.txt
fi
if [ "$role" = attacker ]; then
  printf 'server %s\nzone %s\nupdate add evil.%s 60 TXT "x"\nsend\n' $ns1 $zone $zone > /tmp/upd.txt
  if timeout 15 nsupdate /tmp/upd.txt 2>&1 | grep -qiE 'REFUSED|failed|timed out|not authoritative'; then
    echo "update không khóa      : BỊ TỪ CHỐI (mong đợi)"
  else
    echo "update không khóa      : KHÔNG bị từ chối (cần xem lại)"
  fi
  rm -f /tmp/upd.txt
fi
EOF
}

cmd_verify() {
  load_state; ssh_opts
  local h
  for h in ns1 ns2; do
    echo; echo "======== $h ========"
    rssh "$(pub_of $h)" 'bash -s' < <(verify_remote_ns)
  done
  echo; echo "======== ns2: AXFR từ ns1 với TSIG (mong đợi có dữ liệu) ========"
  rssh "$NS2_PUB" "sudo dig @$NS1_IP $ZONE AXFR -k /etc/named/keys/xfer.key +noall +answer +time=3 +tries=1 | wc -l | sed 's/^/số dòng RR: /'" </dev/null
  echo "SOA ns1: $(rssh "$CLI_PUB" "dig +short @$NS1_IP $ZONE SOA" </dev/null)"
  echo "SOA ns2: $(rssh "$CLI_PUB" "dig +short @$NS2_IP $ZONE SOA" </dev/null)"
  for h in client attacker; do
    echo; echo "======== $h ========"
    rssh "$(pub_of $h)" "bash -s -- $h $NS1_IP $NS2_IP $ZONE" < <(verify_remote_dig)
  done
  echo
  echo "Gợi ý kết quả mong đợi: client NOERROR, attacker REFUSED (nếu timeout => do Security Group)."
}

# ----------------------------------------------------------------------------
# Lệnh: status / ssh / destroy
# ----------------------------------------------------------------------------
cmd_status() {
  load_state
  cat <<EOF

  Máy        IP riêng      IP công khai        SSH
  ns1        $NS1_IP    ${NS1_PUB:-?}   ssh -i $KEY_FILE $SSH_USER@${NS1_PUB:-?}
  ns2        $NS2_IP    ${NS2_PUB:-?}   ssh -i $KEY_FILE $SSH_USER@${NS2_PUB:-?}
  client     $CLI_IP    ${CLI_PUB:-?}   ssh -i $KEY_FILE $SSH_USER@${CLI_PUB:-?}
  attacker   $ATK_IP    ${ATK_PUB:-?}   ssh -i $KEY_FILE $SSH_USER@${ATK_PUB:-?}

  Zone: $ZONE | VPC: ${VPC:-?} | Region: $AWS_REGION

EOF
}

cmd_ssh() {
  load_state; ssh_opts
  [[ $# -ge 1 ]] || die "Dùng: $0 ssh ns1|ns2|client|attacker"
  local h=$1; shift
  rssh "$(pub_of "$h")" "$@"
}

purge_sg_rules() {
  local ids
  ids=$(aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$1" \
        --query 'SecurityGroupRules[?IsEgress==`false`].SecurityGroupRuleId' --output text 2>/dev/null || true)
  if [[ -n $ids && $ids != None ]]; then
    # shellcheck disable=SC2086
    aws ec2 revoke-security-group-ingress --group-id "$1" --security-group-rule-ids $ids >/dev/null 2>&1 || true
  fi
}

cmd_destroy() {
  load_state
  [[ ${ENGINE:-bash} != terraform ]] || die "Lab này do Terraform quản lý; dùng terraform destroy."
  # State cũ phải trỏ đúng VPC có tag của lab trước khi được phép xóa.
  local actual_project
  actual_project=$(aws ec2 describe-vpcs --vpc-ids "${VPC:?}" \
    --query 'Vpcs[0].Tags[?Key==`Project`].Value|[0]' --output text)
  [[ $actual_project == "$PROJECT" ]] || die "VPC không có tag Project=$PROJECT; dừng xóa."
  local instance actual_vpc actual_tag
  for instance in "${NS1_ID:-}" "${NS2_ID:-}" "${CLI_ID:-}" "${ATK_ID:-}"; do
    [[ -n $instance ]] || continue
    actual_vpc=$(aws ec2 describe-instances --instance-ids "$instance" \
      --query 'Reservations[0].Instances[0].VpcId' --output text)
    actual_tag=$(aws ec2 describe-instances --instance-ids "$instance" \
      --query 'Reservations[0].Instances[0].Tags[?Key==`Project`].Value|[0]' --output text)
    [[ $actual_vpc == "$VPC" && $actual_tag == "$PROJECT" ]] || die "Instance $instance không thuộc đúng lab; dừng xóa."
  done
  if [[ ${1:-} != -y ]]; then
    read -r -p "Xóa toàn bộ tài nguyên của '$PROJECT' (VPC ${VPC:-?})? [y/N] " a
    [[ $a == y || $a == Y ]] || die "Đã hủy."
  fi
  local ids=() i
  for i in "${NS1_ID:-}" "${NS2_ID:-}" "${CLI_ID:-}" "${ATK_ID:-}"; do [[ -n $i ]] && ids+=("$i"); done
  if [[ ${#ids[@]} -gt 0 ]]; then
    log "Xóa instance"
    aws ec2 terminate-instances --instance-ids "${ids[@]}" >/dev/null || true
    aws ec2 wait instance-terminated --instance-ids "${ids[@]}" || true
  fi
  log "Xóa Security Group"
  for i in "${SG_DNS:-}" "${SG_CLI:-}" "${SG_ATK:-}"; do [[ -n $i ]] && purge_sg_rules "$i"; done
  for i in "${SG_DNS:-}" "${SG_CLI:-}" "${SG_ATK:-}"; do
    [[ -n $i ]] && { aws ec2 delete-security-group --group-id "$i" || warn "Không xóa được SG $i"; }
  done
  log "Xóa subnet, route table, IGW, VPC"
  for i in "${SN_dns:-}" "${SN_cli:-}" "${SN_atk:-}"; do
    [[ -n $i ]] && { aws ec2 delete-subnet --subnet-id "$i" || warn "Không xóa được subnet $i"; }
  done
  [[ -n ${RT:-} ]] && { aws ec2 delete-route-table --route-table-id "$RT" || warn "Không xóa được route table"; }
  if [[ -n ${IGW:-} ]]; then
    aws ec2 detach-internet-gateway --internet-gateway-id "$IGW" --vpc-id "${VPC:-}" || true
    aws ec2 delete-internet-gateway --internet-gateway-id "$IGW" || warn "Không xóa được IGW"
  fi
  [[ -n ${VPC:-} ]] && { aws ec2 delete-vpc --vpc-id "$VPC" || warn "Không xóa được VPC"; }
  if aws ec2 describe-vpcs --vpc-ids "$VPC" >/dev/null 2>&1; then
    die "VPC vẫn tồn tại; giữ nguyên state để tiếp tục dọn tài nguyên."
  fi
  mv "$STATE" "$STATE.destroyed.$(date +%s)"
  log "Hoàn tất. Khóa TSIG cũ vẫn nằm ở $WORK/keys - hãy xóa nếu không cần."
}

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }

case "${1:-}" in
  up)         cmd_up ;;
  configure)  cmd_configure ;;
  verify)     cmd_verify ;;
  status)     cmd_status ;;
  render)     cmd_render ;;
  ssh)        shift; cmd_ssh "$@" ;;
  destroy)    shift; cmd_destroy "$@" ;;
  *)          usage; exit 1 ;;
esac
