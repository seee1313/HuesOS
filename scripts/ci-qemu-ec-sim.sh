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

HUESOS_EC_SMOKE=1 bash "$(dirname "$0")/ci-qemu-smoke.sh" \
    "$profile" "$cpus" "$timeout_seconds"

log="$artifact_dir/qemu-${profile}-smp${cpus}.log"

annotate() {
    printf '::%s::%s\n' "$1" "$2"
}

dump_ec_lines() {
    grep -E 'ec-smoke|EC_SMOKE|EC_VIOLATION|\[ec-sim\]' "$log" | tail -40 >&2 || true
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

echo "ci-qemu-ec-sim: OK (profile=$profile smp=$cpus)"
