#!/usr/bin/env bash
# QEMU boot smoke for the simulated EC (PR-1 part 3).
#
# Two halves of one test boot:
#   * the HBI cmdline carries `ec_sim=1` so the kernel loops byte
#     accesses to the EC ports (0x62/0x66) back into the in-kernel
#     huesos-ec-vm model instead of hardware;
#   * the build carries `HUESOS_EC_SMOKE=1` so init embeds and launches
#     the ec-sim service, which holds the exclusive IoPort grant and
#     runs the ec_smoke protocol suite (shared huesos-ec-proto client
#     on the userspace side).
#
# Success requires the standard boot markers (via ci-qemu-smoke.sh)
# AND the suite's EC_SMOKE_PASS, with no EC_SMOKE_FAIL and exactly the
# five deliberate EC_VIOLATION damage lines (BIG EC Update: the suite
# also provokes the 0xDC flash-entry command and a GodMode write into
# the GPIO power-rail red zone — against the model only, behind the
# dual sim-magic proof).
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-120}"

artifact_dir="${ARTIFACT_DIR:-ci-artifacts/ec-sim}"
mkdir -p "$artifact_dir"
export ARTIFACT_DIR="$artifact_dir"

# Install the ec_sim=1 cmdline BEFORE building the HBI image and restore
# the dev default afterwards (same contract as ci-qemu-irq-level-smoke).
mkdir -p build
echo "ec_sim=1" > build/cmdline.txt
trap 'echo "init_args=foo" > build/cmdline.txt' EXIT

# Boot the image and capture the serial log. Keep the sub-script output so a
# build failure (make exits 2) is annotated for the Actions UI instead of
# hiding inside a raw step log.
set +e
HUESOS_EC_SMOKE=1 bash "$(dirname "$0")/ci-qemu-smoke.sh" \
    "$profile" "$cpus" "$timeout_seconds" 2>&1 | tee build/ec-smoke-output.txt
smoke_status=${PIPESTATUS[0]}
set -e
if [ "$smoke_status" -ne 0 ]; then
    echo "::error::ci-qemu-smoke.sh failed (exit $smoke_status) under HUESOS_EC_SMOKE=1"
    grep -E 'error(\[|:| )' build/ec-smoke-output.txt | head -30 |
        while IFS= read -r line; do printf '::error::%s\n' "$line"; done
    exit "$smoke_status"
fi

log="$artifact_dir/qemu-${profile}-smp${cpus}.log"

annotate() {
    printf '::%s::%s\n' "$1" "$2"
}

dump_ec_lines() {
    {
        echo "markers: start=$(grep -c 'ec-smoke: starting' "$log" || true)"
        echo "markers: ready=$(grep -c 'ec-smoke: ready' "$log" || true)"
        echo "markers: panic=$(grep -ci 'panic' "$log" || true)"
        echo "markers: init_launch=$(grep -c 'init. ec-sim' "$log" || true)"
        echo "markers: spawned=$(grep -c 'entering userspace' "$log" || true)"
        grep -E 'ec-smoke|EC_SMOKE|EC_VIOLATION|\[ec-sim\]|ec-sim:' "$log" | tail -4
    } | while IFS= read -r line; do printf '::error::%s\n' "$line"; done
}

if ! grep -q 'EC_SMOKE_PASS' "$log"; then
    annotate error "ci-qemu-ec-sim: missing EC_SMOKE_PASS (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if grep -q 'EC_SMOKE_FAIL' "$log"; then
    annotate error "ci-qemu-ec-sim: EC_SMOKE_FAIL present (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

# Exactly five deliberate violations (UnauthorizedWrite,
# ReadWithoutData, UnknownCommand, FlashCommand, GpioRedZone) are
# injected by the suite and echoed by the kernel as EC_VIOLATION lines.
violations=$(grep -c 'EC_VIOLATION' "$log" || true)
if [[ "$violations" -ne 5 ]]; then
    annotate error "ci-qemu-ec-sim: expected 5 EC_VIOLATION lines, saw $violations"
    grep 'EC_VIOLATION' "$log" >&2 || true
    exit 1
fi
if ! grep -q 'EC_VIOLATION kind=FlashCommand' "$log"; then
    annotate error "ci-qemu-ec-sim: missing FlashCommand violation line"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'EC_VIOLATION kind=GpioRedZone' "$log"; then
    annotate error "ci-qemu-ec-sim: missing GpioRedZone violation line"
    dump_ec_lines
    exit 1
fi

# PR-2: the userspace EC driver claims the ports after the suite
# releases them, probes the loopback model, and answers the uACPI
# runtime's ec-host channel ping.
if ! grep -q 'driver-host:ec] ready mode=sim' "$log"; then
    annotate error "ci-qemu-ec-sim: missing driver-host:ec mode=sim (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'ec-host: driver channel online' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ec-host driver channel (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
# The EmbeddedControl region must be armed THROUGH the driver channel, not
# by the direct-port simulator fallback. Before the 2026-12-24 fix the
# handler was only installed when direct port probing succeeded, which is
# exactly what the ec_sim=1 kernel model provides — so the QEMU gate
# passed while real hardware (no direct port grants in acpi-manager) never
# got an EmbeddedControl handler at all and `acpi -b` found no battery.
# This assert pins the channel-armed path that bare metal actually uses.
if ! grep -q 'ec-host: EmbeddedControl region armed via driver channel' "$log"; then
    annotate error "ci-qemu-ec-sim: EmbeddedControl region not armed via driver channel (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

# PR-3: read-only discovery. The chip-ID probe selects index registers
# 0x20..=0x2F on 0x2E and reads 0x2F back; the RAM sweep reads every
# cell 0x00..=0xFF; the console gate drives both through `ecctl`. None
# of it writes anywhere — the violation count must still be exactly 5.
if ! grep -q 'driver-host:ec] chip-id' "$log"; then
    annotate error "ci-qemu-ec-sim: missing chip-id discovery (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'driver-host:ec] sweep f0:' "$log"; then
    annotate error "ci-qemu-ec-sim: missing RAM sweep (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'hsh] ecctl id + sweep OK' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ecctl console gate (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

# PR-4 + BIG EC Update: full EC RAM control on the REAL register map.
# The sim selftest writes authorized cells through the console path
# (ecctl -> ec-ctl -> driver -> WR_EC): scratch 0x25, fan manual mode
# 0x4f=0x40 + duty 0x4b=0x60, charge limit 0x93=80, then restores fan
# auto (0x4f=0x00 + mailbox 0xcc) and charge limit 100. None of it is
# damage, so the violation count must still be exactly 5.
if ! grep -q 'driver-host:ec] write 25=ab' "$log"; then
    annotate error "ci-qemu-ec-sim: missing control write (scratch) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'driver-host:ec] write 4f=40' "$log"; then
    annotate error "ci-qemu-ec-sim: missing fan-mode write (0x4f=0x40) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'driver-host:ec] write 4b=60' "$log"; then
    annotate error "ci-qemu-ec-sim: missing fan-duty write (0x4b=0x60) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'driver-host:ec] write 93=50' "$log"; then
    annotate error "ci-qemu-ec-sim: missing charge-limit write (0x93=80) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'hsh] ecctl control OK' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ecctl control gate (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

# BIG EC Update: the extended console surface. Discovery now also reads
# the GodMode silicon identity (read-only service commands 0xA3/0xA2/
# 0xA4), and the console gates drive `ecctl sensors` and `ecctl
# gm-read 0x2000` end to end against the model.
if ! grep -q 'driver-host:ec] gm chip-id 85 31 01' "$log"; then
    annotate error "ci-qemu-ec-sim: missing GodMode chip-id read (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'hsh] ecctl sensors OK' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ecctl sensors gate (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'hsh] ecctl gm-read OK' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ecctl gm-read gate (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

echo "ci-qemu-ec-sim: OK (profile=$profile smp=$cpus)"
