#!/usr/bin/env bash
# QEMU boot smoke for the minimal real `driver-host-win64` (Ring-3 .sys host).
#
# `HUESOS_WIN64_SMOKE=1` (exported below) gates the host ELF into BOOTFS
# and the `win64-smoke` features of init / driver-manager / pci-manager;
# generic boot smokes skip all of it (the debug job is within a few MiB
# of OOM). ci-qemu-smoke.sh adds a dedicated e1000e (8086:10D3) under the
# same gate. Two parents then run the synthetic PE32+ driver scenarios:
#   * init spawns one for the loopback transports (fake BAR + echo), and
#   * driver-manager spawns one over the REAL bridges — pci-manager
#     leases the e1000e (MMIO window mapped in the guest for HAL BAR
#     access) and net-service answers the synthetic ARP probe over a
#     dedicated uplink — proving BAR readback and L2 round-trip on
#     hardware paths. Both finish with a graceful KeBugCheckEx; a second
#     scenario dereferences an unmapped address (guest-only #PF).
#
# `HUESOS_WIFI_SMOKE=1` swaps the staged fixture bundle for the
# KMDF-shaped Wi-Fi one (`huesos-test-wifi`, build.rs env): the dm
# parent then proves the `WdfVersionBind` function-table bind +
# OID_802_11 sequence ending in bugcheck 0xE2000010 (p1=0xab) with
# journaled WDF/SSID class ops and no BAR/RX traffic. Bundle asserts
# below switch on the mode; synthetic/init asserts are shared.
#
# The dm-spawned parent additionally runs the Phase-4 bundle scenario
# FIRST over the real bridges: driver-manager verifies the staged
# clean-room `huesos-test-drv.sys` bundle (SHA-256 pin + generated
# private HIVE), forwards sys + HIVE VMOs, and the guest loads the
# arbitrary PE — miniport registration, OID query/set, MmMapIoSpace,
# registry seed read, ARP round-trip — ending in its own happy-path
# bugcheck (0xE1000010 = 3774873616) with BAR + net journal ops. The
# synthetic bugcheck scenario then runs over loopback (bridges spent).
#
# Success requires the standard boot markers (via ci-qemu-smoke.sh) AND:
#   * WIN64_HOST_PASS from the parent(s),
#   * the bugcheck report line with the happy-path code, a journaled BAR
#     op, and exactly one received frame (loopback echo or ARP reply),
#   * real-mode evidence: pci-manager win64 handoff + dm net bridge +
#     the bundle `mode=real` bugcheck line (code 3774873616),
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
wifi_mode="${HUESOS_WIFI_SMOKE:-0}"
if [ "$wifi_mode" = "1" ]; then
    export HUESOS_WIN64_WIFI_SMOKE=1
fi
dxgk_mode="${HUESOS_DXGK_SMOKE:-0}"
if [ "$dxgk_mode" = "1" ]; then
    export HUESOS_WIN64_DXGK_SMOKE=1
fi

set +e
# `tee` opens its target before the smoke creates `build/` itself;
# without this it fails once and the whole run goes uncaptured.
mkdir -p build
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
        grep -E 'driver-host-win64|WIN64|win64 driver-host|obs win64|bridged net-service|bridged audio-service|@caps diag|enforcement' "$log" | tail -25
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
# journaled BAR write, exactly one received frame. The init-spawned
# parent echoes it over loopback; the dm-spawned parent receives
# net-service's ARP reply over the real uplink (mode=real).
if ! grep -Eq 'WIN64BUGCHECK code=3774873601 journal_ops=[1-9][0-9]* bar_ops=[1-9][0-9]* net_ops=[0-9]+ echoed=[0-9]+ rx_frames=1 mode=(loopback|real)' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing/incorrect bugcheck journal report (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi

# Phase 6 portcls: the synthetic driver registers a subdevice,
# walks PAUSE->RUN, streams 4 PCM frames and sets volume before the
# happy bugcheck; the report carries the counters.
if ! grep -Eq 'WIN64BUGCHECK code=3774873601 .* audio_frames=4 audio_state=2' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing portcls audio report (audio_frames=4 audio_state=2)"
    dump_win64_lines
    exit 1
fi

# Real bridges end to end: pci-manager handed the e1000e to
# driver-host-win64, dm bridged net-service <-> win64 parent, and the
# dm-spawned guest completed its BAR + ARP round-trip in mode=real.
if ! grep -Eq 'obs win64 .* status=handed-off' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing pci-manager win64 e1000e handoff"
    dump_win64_lines
    exit 1
fi
if ! grep -q 'bridged net-service <-> driver-host-win64' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing net-service <-> win64 uplink bridge"
    dump_win64_lines
    exit 1
fi
if ! grep -Eq 'WIN64BUGCHECK code=3774873601 .* rx_frames=1 mode=real' "$log" && \
   ! grep -Eq 'WIN64BUGCHECK code=3774873616 .* rx_frames=1 mode=real' "$log" && \
   ! grep -Eq 'WIN64BUGCHECK code=3791650832 .* mode=real' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing real-mode bugcheck report (mode=real)"
    dump_win64_lines
    exit 1
fi

# Bundle end to end: dm verified the staged clean-room fixture bundle
# (SHA-256 pin) and forwarded sys + HIVE to the win64 host, whose guest
# reached the bundle happy-path bugcheck. Ethernet fixture: BAR + net
# journal ops + ARP rx over the real bridges. Wi-Fi fixture: WDF bind
# + desired-SSID journal ops, no BAR/RX by design.
bundle_id="huesostestdrv"
if [ "$wifi_mode" = "1" ]; then
    bundle_id="huesostestwifi"
elif [ "$dxgk_mode" = "1" ]; then
    bundle_id="huesostestdxgk"
fi
if ! grep -q "win64 bundle $bundle_id verified" "$log"; then
    annotate error "ci-qemu-win64-host-smoke: driver-manager did not verify the test-driver bundle"
    dump_win64_lines
    exit 1
fi
if ! grep -q "win64 bundle $bundle_id forwarded to driver-host-win64 for device 8086:10d3" "$log"; then
    annotate error "ci-qemu-win64-host-smoke: driver-manager did not forward the test-driver bundle"
    dump_win64_lines
    exit 1
fi
if [ "$wifi_mode" = "1" ]; then
    if ! grep -Eq 'WIN64BUGCHECK code=3791650832 journal_ops=[1-9][0-9]* bar_ops=0 net_ops=[0-9]+ echoed=0 rx_frames=0 mode=real .* p1=0xab' "$log"; then
        annotate error "ci-qemu-win64-host-smoke: missing wifi bundle happy-path bugcheck report"
        dump_win64_lines
        exit 1
    fi
elif [ "$dxgk_mode" = "1" ]; then
    # DXGK display-only fixture: happy-path bugcheck 0xE3000010 =
    # 3791651856, p1=0xcd, display class ops (config + present + escape)
    # journaled, BAR marker round-trip, no net/RX by design.
    if ! grep -Eq 'WIN64BUGCHECK code=3791651856 journal_ops=[1-9][0-9]* bar_ops=[1-9][0-9]* net_ops=0 echoed=0 rx_frames=0 mode=real .* p1=0xcd' "$log"; then
        annotate error "ci-qemu-win64-host-smoke: missing dxgk bundle happy-path bugcheck report"
        dump_win64_lines
        exit 1
    fi
elif ! grep -Eq 'WIN64BUGCHECK code=3774873616 journal_ops=[1-9][0-9]* bar_ops=[1-9][0-9]* net_ops=[1-9][0-9]* echoed=[0-9]+ rx_frames=1 mode=real' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing bundle happy-path bugcheck report"
    dump_win64_lines
    exit 1
fi

# Hard fault containment: the unmapped dereference kills only the guest.
if ! grep -q 'hardfault: guest contained' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: missing hard-fault containment line (profile=$profile smp=$cpus)"
    dump_win64_lines
    exit 1
fi

# Zero-copy arena: the hard-fault guest committed one BAR write
# before dereferencing the dead VA; the parent recovered it from the
# shared journal VMO even though the guest never ran again.
if ! grep -Eq 'hardfault: guest contained.*journal_ops_recovered=[1-9][0-9]*' "$log"; then
    annotate error "ci-qemu-win64-host-smoke: no journal entry recovered from arena after #PF"
    dump_win64_lines
    exit 1
fi

echo "ci-qemu-win64-host-smoke: OK (profile=$profile smp=$cpus)"
