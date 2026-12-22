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
# three deliberate EC_VIOLATION damage lines.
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

# Exactly three deliberate violations (UnauthorizedWrite,
# ReadWithoutData, UnknownCommand) are injected by the suite and echoed
# by the kernel as EC_VIOLATION lines.
violations=$(grep -c 'EC_VIOLATION' "$log" || true)
if [[ "$violations" -ne 3 ]]; then
    annotate error "ci-qemu-ec-sim: expected 3 EC_VIOLATION lines, saw $violations"
    grep 'EC_VIOLATION' "$log" >&2 || true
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

# PR-3: read-only discovery. The chip-ID probe selects index registers
# 0x20..=0x2F on 0x2E and reads 0x2F back; the RAM sweep reads every
# cell 0x00..=0xFF; the console gate drives both through `ecctl`. None
# of it writes anywhere — the violation count must still be exactly 3.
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

# PR-4: full EC RAM control. The sim selftest writes two authorized
# cells through the console path (ecctl -> ec-ctl -> driver -> WR_EC)
# and the driver logs every write; neither write is damage, so the
# violation count must still be exactly 3.
if ! grep -q 'driver-host:ec] write 25=ab' "$log"; then
    annotate error "ci-qemu-ec-sim: missing control write (scratch) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'driver-host:ec] write 34=60' "$log"; then
    annotate error "ci-qemu-ec-sim: missing control write (fan) (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi
if ! grep -q 'hsh] ecctl control OK' "$log"; then
    annotate error "ci-qemu-ec-sim: missing ecctl control gate (profile=$profile smp=$cpus)"
    dump_ec_lines
    exit 1
fi

echo "ci-qemu-ec-sim: OK (profile=$profile smp=$cpus)"
