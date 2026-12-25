#!/usr/bin/env bash
# QEMU boot smoke for the synthetic I2C-HID touchpad (mock/sim I2C bus).
#
# Two halves of one test boot:
#   * the HBI cmdline carries `i2c_sim=1` so the kernel loops byte
#     accesses to the simulated I2C controller ports (0x6A/0x6B) back
#     into the in-kernel register-based controller whose bus hosts the
#     huesos-i2c-hid SyntheticI2cHidTouchpad model instead of hardware;
#   * the build carries `HUESOS_TOUCHPAD_SMOKE=1` so init embeds and
#     launches driver-host-touchpad, which holds the exclusive IoPort
#     grant and speaks the real HID-over-I2C register protocol
#     (shared huesos-i2c-hid client on the userspace side).
#
# Success requires the standard boot markers (via ci-qemu-smoke.sh)
# AND the touchpad driver's report-OK line with the synthetic contact
# coordinates (x=512 y=768), proving the whole path: userspace
# IoPort syscalls -> kernel loopback -> I2C-HID model -> input report
# parse. Any driver-host:touchpad:error line fails the gate.
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-120}"

artifact_dir="${ARTIFACT_DIR:-ci-artifacts/i2c-hid}"
mkdir -p "$artifact_dir"
export ARTIFACT_DIR="$artifact_dir"

# Install the i2c_sim=1 cmdline BEFORE building the HBI image and
# restore the dev default afterwards (same contract as ci-qemu-ec-sim).
mkdir -p build
echo "i2c_sim=1" > build/cmdline.txt
trap 'echo "init_args=foo" > build/cmdline.txt' EXIT

# Boot the image and capture the serial log. Keep the sub-script output
# so a build failure (make exits 2) is annotated for the Actions UI
# instead of hiding inside a raw step log.
set +e
HUESOS_TOUCHPAD_SMOKE=1 bash "$(dirname "$0")/ci-qemu-smoke.sh" \
    "$profile" "$cpus" "$timeout_seconds" 2>&1 | tee build/i2c-hid-smoke-output.txt
smoke_status=${PIPESTATUS[0]}
set -e
if [ "$smoke_status" -ne 0 ]; then
    echo "::error::ci-qemu-smoke.sh failed (exit $smoke_status) under HUESOS_TOUCHPAD_SMOKE=1"
    grep -E 'error(\[|:| )' build/i2c-hid-smoke-output.txt | head -30 |
        while IFS= read -r line; do printf '::error::%s\n' "$line"; done
    exit "$smoke_status"
fi

log="$artifact_dir/qemu-${profile}-smp${cpus}.log"

annotate() {
    printf '::%s::%s\n' "$1" "$2"
}

dump_i2c_lines() {
    {
        echo "markers: start=$(grep -c 'driver-host:touchpad] started' "$log" || true)"
        echo "markers: descriptor=$(grep -c 'I2C-HID descriptor OK' "$log" || true)"
        echo "markers: report_ok=$(grep -c 'I2C-HID touchpad report OK' "$log" || true)"
        echo "markers: panic=$(grep -ci 'panic' "$log" || true)"
        grep -E 'touchpad|i2c-sim|I2C-HID' "$log" | tail -6
    } | while IFS= read -r line; do printf '::error::%s\n' "$line"; done
}

# The kernel loopback must have armed the simulated bus.
if ! grep -q 'i2c-sim] kernel I2C loopback active' "$log"; then
    annotate error "ci-qemu-i2c-hid: missing kernel i2c-sim loopback marker (profile=$profile smp=$cpus)"
    dump_i2c_lines
    exit 1
fi

# The userspace driver must have run the full I2C-HID bring-up and
# parsed one synthetic contact.
if ! grep -q 'driver-host:touchpad] I2C-HID descriptor OK vendor=0x1234 product=0x5678' "$log"; then
    annotate error "ci-qemu-i2c-hid: missing I2C-HID descriptor marker (profile=$profile smp=$cpus)"
    dump_i2c_lines
    exit 1
fi
if ! grep -q 'driver-host:touchpad] touch contact id=0 x=512 y=768 tip=true' "$log"; then
    annotate error "ci-qemu-i2c-hid: missing synthetic contact marker x=512 y=768 (profile=$profile smp=$cpus)"
    dump_i2c_lines
    exit 1
fi
if ! grep -q 'driver-host:touchpad] I2C-HID touchpad report OK' "$log"; then
    annotate error "ci-qemu-i2c-hid: missing touchpad report OK marker (profile=$profile smp=$cpus)"
    dump_i2c_lines
    exit 1
fi

# No protocol step may have failed anywhere in the boot. The patterns
# are the driver's own serial lines (its bootstrap messages go to init,
# not to the log), and 'no contact pending' is included because the
# demo contact must arrive on the first read.
if grep -q 'driver-host:touchpad] missing IoPort grants\|driver-host:touchpad] I2C-HID bring-up failed\|driver-host:touchpad] input report failed\|driver-host:touchpad] no contact pending' "$log"; then
    annotate error "ci-qemu-i2c-hid: touchpad driver reported an error (profile=$profile smp=$cpus)"
    dump_i2c_lines
    exit 1
fi

echo "[i2c-hid-smoke] all synthetic I2C-HID touchpad markers verified"
