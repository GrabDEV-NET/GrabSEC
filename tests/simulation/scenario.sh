#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) GrabDEV.NET
#
# Userland rootkit simulation (libprocesshider technique) for GrabSEC.
# Runs as root INSIDE A DISPOSABLE CONTAINER: it writes /etc/ld.so.preload,
# which would affect every dynamically linked program on a real system.
# Usage: scenario.sh <path-to-static-grabsec> <dir-with-processhider.c>
set -eu

B=$1
SRC=$2
if [ ! -f /.dockerenv ] && [ "${GRABSEC_SIM_DISPOSABLE:-}" != "yes" ]; then
    echo "refusing to run: not inside a container (set GRABSEC_SIM_DISPOSABLE=yes in a throwaway VM)" >&2
    exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 2; }

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok:   $*"; }
scan() { "$B" scan -m linux-rootkit,persistence -f json -q -o "$1" || [ $? -eq 1 ]; }
has() { jq -e --arg r "$2" "[.findings[] | select(.rule_id == \$r) $3] | length > 0" "$1" >/dev/null; }

W=$(mktemp -d)
cc -shared -fPIC -O2 -DHIDDEN_NAME='"sim_hidden"' -o /usr/local/lib/libsimhide.so "$SRC/processhider.c" -ldl
cp "$(command -v sleep)" "$W/sim_hidden"
cp "$(command -v sleep)" "$W/sim_envpre"
"$W/sim_hidden" 600 &
HIDDEN=$!
LD_PRELOAD=/usr/local/lib/libsimhide.so "$W/sim_envpre" 600 &
ENVPRE=$!
sleep 1

# 1. control run: clean system state, the process is visible everywhere
ps -e -o comm= | grep -qx sim_hidden || fail "control: ps does not show sim_hidden"
scan "$W/clean.json"
has "$W/clean.json" LNX-RK-002 "" && fail "control: LNX-RK-002 without a rootkit"
has "$W/clean.json" PERS-002 "" && fail "control: PERS-002 without /etc/ld.so.preload"
ok "control run is clean"

# 2. activate the rootkit system-wide
echo /usr/local/lib/libsimhide.so > /etc/ld.so.preload
if ps -e -o comm= | grep -qx sim_hidden; then fail "simulation broken: ps still lists sim_hidden"; fi
ok "rootkit active: ps no longer lists pid $HIDDEN"

scan "$W/infected.json"
has "$W/infected.json" LNX-RK-002 "| select(.evidence.name == \"sim_hidden\")" \
    || fail "LNX-RK-002 did not report the hidden process"
ok "LNX-RK-002 reports the process hidden from ps"
has "$W/infected.json" PERS-002 "| select(.evidence.command | contains(\"libsimhide.so\"))" \
    || fail "PERS-002 did not report /etc/ld.so.preload"
ok "PERS-002 reports the /etc/ld.so.preload entry"
has "$W/infected.json" LNX-RK-010 "| select(.location == \"pid $ENVPRE\")" \
    || fail "LNX-RK-010 did not report the LD_PRELOAD environment"
ok "LNX-RK-010 reports the process started with LD_PRELOAD"

rm -f /etc/ld.so.preload
kill "$HIDDEN" "$ENVPRE" 2>/dev/null || true
echo "all simulation checks passed"
