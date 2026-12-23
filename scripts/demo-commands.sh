#!/usr/bin/env bash
# Source this file on the Linux controller after preparing the existing lab.

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_WORK="${WORK:-$DEMO_ROOT/.group6-topology}"
DEMO_OUT="$DEMO_ROOT/report/demo-$(date +%Y%m%d-%H%M%S)"
CONTROLS="2.2,3.2,4.4,6.1,8.5,9.2"

demo_inventory() {
    local override="${CIS_SSH_KEY:-${KEY_FILE:-}}"

    if [[ ! -r "$DEMO_WORK/state.env" ]]; then
        echo "Missing state.env: $DEMO_WORK" >&2
        return 1
    fi

    source "$DEMO_WORK/state.env" || return 1
    DEMO_KEY="${override:-${KEY_FILE:-}}"

    if [[ ! -f "$DEMO_KEY" ]]; then
        echo "Set KEY_FILE to the local SSH private key." >&2
        return 1
    fi
}

lab() (
    local stage="$1"
    shift
    demo_inventory || exit 1

    python "$DEMO_ROOT/cis-bind-audit/lab.py" \
        --work "$DEMO_WORK" \
        --region "${AWS_REGION:-us-east-1}" \
        --project "${PROJECT:-group6-topology}" \
        --key-file "$DEMO_KEY" \
        --out "$DEMO_OUT/$stage" "$@"
)

audit_demo() {
    local stage="$1" rc=0
    shift

    mkdir -p "$DEMO_OUT" || return 1
    echo "Dang kiem dinh CIS..."

    lab "$stage" audit "$@" \
        > "$DEMO_OUT/$stage.log" 2>&1 || rc=$?

    if [[ -s "$DEMO_OUT/$stage/report.md" ]] &&
       grep -q '^PASS .*FAIL' "$DEMO_OUT/$stage.log"; then
        cat "$DEMO_OUT/$stage/report.md"
    else
        tail -n 30 "$DEMO_OUT/$stage.log"
    fi

    return "$rc"
}

# Only for fault simulation in the prepared Group 6 lab.
demo_faults() (
    demo_inventory || exit 1

    if [[ "${PROJECT:-}" != group6-topology ||
          "${ZONE:-}" != group6.local ||
          -z "${NS1_PUB:-}" || -z "${NS2_PUB:-}" ||
          "$NS1_PUB" == "$NS2_PUB" ]]; then
        echo "Unexpected lab inventory; refusing to inject faults." >&2
        exit 1
    fi

    local opts=(-i "$DEMO_KEY" -o BatchMode=yes
        -o StrictHostKeyChecking=accept-new
        -o "UserKnownHostsFile=$DEMO_WORK/known_hosts"
        -o ConnectTimeout=10)

    local user="${SSH_USER:-rocky}"

    ssh "${opts[@]}" "$user@$NS1_PUB" 'bash -s' <<'REMOTE' || exit 1
set -eo pipefail

[[ "$(hostname -f)" == ns1.group6.local ]]
sudo systemctl is-active --quiet named
sudo test -f /var/log/named/query.log

sudo usermod -s /bin/bash named
echo "[2.2] Changed named shell to /bin/bash"

sudo sed -i 's/recursion no;/recursion yes;/' /etc/named.conf
sudo grep -q 'recursion yes;' /etc/named.conf
echo "[3.2] Enabled recursion"

sudo chmod 660 /etc/named/keys/xfer.key
echo "[4.4] Changed TSIG key permission to 660"

sudo sed -i 's/version "none";/version "99.99.99";/' /etc/named.conf
sudo grep -q 'version "99.99.99";' /etc/named.conf
echo "[6.1] Exposed simulated BIND version"

sudo sed -i 's|/var/log/named/query.log|/var/log/named/query-demo.log|g' \
    /etc/named/logging.conf

sudo grep -q 'query-demo.log' /etc/named/logging.conf
sudo named-checkconf

sudo mv /var/log/named/query.log \
    "/var/log/named/query.log.demo-backup.$(date +%s)"

echo "[9.2] Changed query logging channel"

sudo systemctl restart named
sudo systemctl is-active --quiet named

dig @127.0.0.1 www.group6.local A +norecurse +short |
    grep -qx '10.0.20.80'
REMOTE

    ssh "${opts[@]}" "$user@$NS2_PUB" \
        'test "$(hostname -f)" = ns2.group6.local &&
         sudo systemctl stop named &&
         echo "[8.5] Stopped BIND on NS2"'
)
