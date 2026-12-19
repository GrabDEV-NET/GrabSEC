#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) GrabDEV.NET
#
# Runtime simulation for GrabSEC: a harmless stand-in for a spreading bot
# (sim_bot.c) that deletes its binary and keeps connection attempts to
# 192.0.2.0/24 (TEST-NET-1, never routed). Runs as root on a DISPOSABLE VM.
# Expects: MAL-HASH-001 on the deleted image read via /proc/<pid>/exe,
# PROC-001, NET-006 (scanning) and NET-004 (attempt to an IOC address).
# Usage: runtime-scenario.sh <path-to-static-grabsec> <dir-with-sim_bot.c>
set -eu

B=$1
SRC=$2
[ "${GRABSEC_SIM_DISPOSABLE:-}" = "yes" ] || { echo "refusing to run: set GRABSEC_SIM_DISPOSABLE=yes on a throwaway VM" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 2; }

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok:   $*"; }
has() { jq -e --arg r "$2" "[.findings[] | select(.rule_id == \$r) $3] | length > 0" "$1" >/dev/null; }

W=$(mktemp -d)
BOT=
cleanup() { [ -n "$BOT" ] && kill "$BOT" 2>/dev/null || true; }
trap cleanup EXIT

cc -O2 -o "$W/sim_bot" "$SRC/sim_bot.c"
sha256sum "$W/sim_bot" | awk '{print $1 ";SimBot test sample"}' > "$W/hashes.txt"
echo "192.0.2.5;SimBot C2 (simulation)" > "$W/ioc.txt"
scan() {
    "$B" scan -m processes,network --hashes "$W/hashes.txt" --ioc-ips "$W/ioc.txt" \
        --min-severity info -f json -q -o "$1" || [ $? -eq 1 ]
}

# 1. control run
scan "$W/clean.json"
has "$W/clean.json" NET-006 "" && fail "control: NET-006 without a scanner"
has "$W/clean.json" MAL-HASH-001 "" && fail "control: MAL-HASH-001 without the sample"
has "$W/clean.json" NET-004 "" && fail "control: NET-004 without a connection attempt"
ok "control run is clean"

# 2. start the bot, delete its binary
"$W/sim_bot" > "$W/bot.out" 2>&1 &
BOT=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q started "$W/bot.out" && break; sleep 0.5; done
rm -f "$W/sim_bot"
sleep 1
N=$(grep -cE ' [0-9A-F]{8}:0017 02 ' /proc/net/tcp 2>/dev/null || true)
[ "${N:-0}" -ge 10 ] || { cat /proc/net/tcp >&2; fail "simulation broken: only ${N:-0} attempts in SYN-SENT (no route?)"; }
ok "sim_bot running as pid $BOT, binary deleted, $N attempts in SYN-SENT"

scan "$W/sim.json"
has "$W/sim.json" MAL-HASH-001 "| select(.evidence.pid == \"$BOT\" and (.location | contains(\"(deleted\")))" \
    || { jq '.findings[] | select(.module == "processes")' "$W/sim.json" >&2; fail "MAL-HASH-001 did not match the deleted image"; }
ok "MAL-HASH-001 matches the deleted executable via /proc/$BOT/exe"
has "$W/sim.json" PROC-001 "| select(.evidence.pid == \"$BOT\")" || fail "PROC-001 missing"
ok "PROC-001 reports the deleted executable"
has "$W/sim.json" NET-006 "| select((.evidence.owner | contains(\"pid $BOT\")) and (.evidence.targets | tonumber) >= 10)" \
    || { jq '.findings[] | select(.module == "network")' "$W/sim.json" >&2; fail "NET-006 did not report the scanner"; }
ok "NET-006 reports the scanning process ($(jq -r '.findings[] | select(.rule_id == "NET-006") | .severity' "$W/sim.json"))"
has "$W/sim.json" NET-004 "| select(.evidence.state == \"syn-sent\")" || fail "NET-004 missing for the IOC attempt"
ok "NET-004 reports the connection attempt to the IOC address"

echo "all runtime simulation checks passed"
