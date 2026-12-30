#!/usr/bin/env bash
# QEMU boot smoke for the minimal real `driver-host-win64` (Ring-3 .sys host).
#
# `HUESOS_WIN64_SMOKE=1` (exported below) gates the host ELF into BOOTFS
# and init's `win64-smoke` feature; generic boot smokes skip all of it
# (the debug job is within a few MiB of OOM). Init spawns the parent
# from its BOOTFS entry,
# which spawns a guest copy of itself from BOOTFS, maps the synthetic PE32+
# kernel driver into the guest VMAR, patches its IAT to the guest shim
# thunks (pool + HAL loopback BAR + NDIS loopback echo), and finishes with
# a graceful KeBugCheckEx so the guest extracts the ShadowProxy journal.
# A second scenario dereferences an unmapped address and must be contained
# as a guest-only #PF.
#
# Success requires the standard boot markers (via ci-qemu-smoke.sh) AND:
#   * WIN64_HOST_PASS from the parent,
#   * the bugcheck report line with the happy-path code, a journaled BAR
#     op, and exactly one loopback-echoed frame,
#   * the hard-fault containment line,
#   * init's "[init] win64 driver-host smoke OK" (and no FAILED line).
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-120}"

artifact_dir="${ARTIFACT_DIR:-ci-artifacts/win64-host}"
mkdir -p "$artifact_dir"
export ARTIFACT_DIR="$artifact_dir"

export HUESOS_WIN64_SMOKE=1

set +e
bash "$(dirname "$0")/ci-qemu-smoke.sh" \
    "$profile" "$cpus" "$timeout_seconds" 2>&1 | tee build/win64-host-output.txt
smoke_status=${PIPESTATUS[0]}
set -e
if [ "$smoke_status" -ne 0 ]; then
    echo "::error::ci-qemu-smoke.sh failed (exit $smoke_status) for win64-host smoke"
    grep -E 'error(\[|:| )' build/win64-host-output.txt | head -30 |
        while IFS= read -r line; do printf '::error::%s\n' "$line"; done
    exit "$smoke_status"
fi

log="$artifact_dir/qemu-${profile}-smp${cpus}.log"

annotate() {
    printf '::%s::%s\n' "$1" "$2"
}

dump_win64_lines() {
    {
        echo "markers: pass=$(grep -c 'WIN64_HOST_PASS' "$log" || true)"
        echo "markers: init_ok=$(grep -c 'win64 driver-host smoke OK' "$log" || true)"
        echo "markers: init_failed=$(grep -c 'win64 driver-host smoke FAILED' "$log" || true)"
        grep -E 'driver-host-win64|WIN64|win64 driver-host' "$log" | tail -8
    } | while IFS= read -r line; do printf '::error::%s\n' "$line"; done
}

if ! grep -q 'WIN64_HOST_PASS' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing WIN64_HOST_PASS (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi
if grep -q 'win64 driver-host smoke FAILED' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: init reported FAILED (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi
if ! grep -q '\[init\] win64 driver-host smoke OK' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing init OK line (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi

# Graceful bugcheck: happy-path code 0xE1000001 = 3774873601, at least one
# journaled BAR write, exactly one loopback-echoed frame.
if ! grep -Eq 'WIN64BUGCHECK code=3774873601 journal_ops=[1-9][0-9]* bar_ops=[1-9][0-9]* net_ops=[0-9]+ echoed=1' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing/incorrect bugcheck journal report (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi

# Hard fault containment: the unmapped dereference kills only the guest.
if ! grep -q 'hardfault: guest contained' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing hard-fault containment line (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi

echo "ci-qemu-win64-host-smoke: OK (profile=$profile smp=$cpus)"
