#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) GrabDEV.NET
#
# Kernel-side simulation for GrabSEC (eBPF and ftrace hooks). Runs as root
# on a DISPOSABLE VM (e.g. a CI runner): it loads an unattached eBPF
# program that calls bpf_probe_write_user and puts a kprobe on getdents64.
# Both are removed at the end.
# Usage: ebpf-scenario.sh <path-to-static-grabsec> <dir-with-ebpf_loader.c>
set -eu

B=$1
SRC=$2
[ "${GRABSEC_SIM_DISPOSABLE:-}" = "yes" ] || { echo "refusing to run: set GRABSEC_SIM_DISPOSABLE=yes on a throwaway VM" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 2; }

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok:   $*"; }
scan() { "$B" scan -m linux-rootkit,linux-ebpf --min-severity info -f json -q -o "$1" || [ $? -eq 1 ]; }
has() { jq -e --arg r "$2" "[.findings[] | select(.rule_id == \$r) $3] | length > 0" "$1" >/dev/null; }

W=$(mktemp -d)
T=/sys/kernel/tracing
[ -d "$T/events" ] || T=/sys/kernel/debug/tracing
LOADER=
cleanup() {
    [ -n "$LOADER" ] && kill "$LOADER" 2>/dev/null || true
    if [ -d "$T/events/kprobes/grabsec_sim" ]; then
        echo 0 > "$T/events/kprobes/grabsec_sim/enable" || true
        echo '-:grabsec_sim' >> "$T/kprobe_events" || true
    fi
}
trap cleanup EXIT

cc -O2 -o "$W/ebpf_loader" "$SRC/ebpf_loader.c"

# 1. control run
scan "$W/clean.json"
jq -e '.modules[] | select(.id == "linux-ebpf") | .status.state != "skipped"' "$W/clean.json" >/dev/null \
    || fail "linux-ebpf was skipped as root"
has "$W/clean.json" LNX-BPF-001 "" && fail "control: LNX-BPF-001 without a simulation"
has "$W/clean.json" LNX-BPF-004 "" && fail "control: LNX-BPF-004 (hidden program) on a clean runner"
has "$W/clean.json" LNX-RK-013 "" && fail "control: LNX-RK-013 without a hook"
ok "control run is clean ($(jq '[.findings[] | select(.rule_id == "LNX-BPF-000")] | length' "$W/clean.json") eBPF programs inventoried)"

# 2. load the eBPF program, hook getdents64
"$W/ebpf_loader" > "$W/loader.out" 2>&1 &
LOADER=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q loaded "$W/loader.out" && break; sleep 0.5; done
grep -q loaded "$W/loader.out" || { cat "$W/loader.out" >&2; fail "eBPF program did not load"; }
ok "eBPF program with bpf_probe_write_user loaded (pid $LOADER)"

SYM=$(grep -m1 -E ' [Tt] __(x64|arm64)_sys_getdents64$' /proc/kallsyms | awk '{print $3}')
[ -n "$SYM" ] || fail "getdents64 syscall symbol not found"
echo "p:grabsec_sim $SYM" >> "$T/kprobe_events"
echo 1 > "$T/events/kprobes/grabsec_sim/enable"
grep -q "$SYM" "$T/enabled_functions" || fail "simulation broken: $SYM not in enabled_functions"
ok "kprobe on $SYM active"

scan "$W/sim.json"
has "$W/sim.json" LNX-BPF-001 "| select(.evidence.name == \"grabsec_sim_pwu\" and (.evidence.held_by | contains(\"ebpf_loader\")))" \
    || { jq '.findings[] | select(.module == "linux-ebpf")' "$W/sim.json" >&2; fail "LNX-BPF-001 did not report the program"; }
ok "LNX-BPF-001 reports bpf_probe_write_user and the loading process"
has "$W/sim.json" LNX-RK-013 "| select(.evidence.function == \"$SYM\")" \
    || { jq '.findings[] | select(.module == "linux-rootkit")' "$W/sim.json" >&2; fail "LNX-RK-013 did not report the hook"; }
ok "LNX-RK-013 reports the hook on $SYM"
has "$W/sim.json" LNX-BPF-004 "" && fail "LNX-BPF-004 false positive"

echo "all eBPF/ftrace simulation checks passed"
