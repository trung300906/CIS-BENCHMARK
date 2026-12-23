#!/bin/bash

LOG="$HOME/dns-monitor-$(date +%Y%m%d-%H%M%S).csv"
TMP=$(mktemp -d)

probe() {
    local result
    result=$(dig @"$1" www.group6.local A \
        +norecurse +time=1 +tries=1 \
        +noall +comments +answer 2>&1)

    if echo "$result" | grep -q 'status: NOERROR' &&
       echo "$result" | grep -Eq '^;; flags:.*[[:space:]]aa([[:space:];]|$)' &&
       echo "$result" | awk '
       $1=="www.group6.local." && $4=="A" &&
       $5=="10.0.20.80" {ok=1}
       END {exit !ok}'; then
        echo PASS
    else
        echo FAIL
    fi
}

summary() {
    echo
    echo "===== DNS MONITOR SUMMARY ====="
    awk -F, 'NR>1 {
        total++
        if ($2=="PASS") ns1++
        if ($3=="PASS") ns2++
        if ($4=="AVAILABLE") available++
    }
    END {
        printf "Total rounds: %d\n", total
        printf "NS1 success: %d/%d\n", ns1, total
        printf "NS2 success: %d/%d\n", ns2, total
        printf "Available:   %d/%d\n", available, total
        printf "Unavailable rounds: %d\n", total-available
    }' "$LOG"
    echo "Log file: $LOG"
    rm -rf "$TMP"
}

trap 'exit 0' INT TERM
trap summary EXIT

echo "Time_UTC,NS1,NS2,Availability" | tee "$LOG"

while true; do
    timestamp=$(date -u '+%Y-%m-%d %H:%M:%S')

    probe 10.0.10.11 > "$TMP/ns1" &
    probe 10.0.10.12 > "$TMP/ns2" &
    wait

    ns1=$(cat "$TMP/ns1")
    ns2=$(cat "$TMP/ns2")

    if [[ "$ns1" == PASS || "$ns2" == PASS ]]; then
        status=AVAILABLE
    else
        status=UNAVAILABLE
    fi

    line="$timestamp,$ns1,$ns2,$status"
    echo "$line"
    echo "$line" >> "$LOG"

    sleep 1
done
