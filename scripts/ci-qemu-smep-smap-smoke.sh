#!/usr/bin/env bash
set -euo pipefail
profile="${1:-release}"
seconds="${2:-120}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"
log="$artifact_dir/qemu-smep-smap-${profile}.log"
mkdir -p "$artifact_dir"
rm -f "$log"
HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE="$profile"
set +e
# CPU model: qemu64 plus exactly the two feature bits under test.
# Plain qemu64 does not advertise SMEP/SMAP (the kernel reports a
# degraded boot and the markers below never print), while `-cpu max`
# also advertises PKU: the kernel then enables it and executes
# RDPKRU/WRPKRU, which raise #UD under QEMU TCG -- the boot panics
# during init (verified). (`max,pku=off` hangs even earlier under
# TCG; do not use it either.) qemu64,+smep,+smap keeps the proven
# generic-smoke CPU path and adds only the bits this gate verifies.
timeout "${seconds}s" qemu-system-x86_64 \
    -machine q35 -cpu qemu64,+smep,+smap -smp 4 -m 512M \
    -bios third_party/ovmf/OVMF.fd -cdrom build/huesos.iso \
    -net none -display none -serial "file:$log" -no-reboot -no-shutdown
status=$?
set -e
if [[ "$status" != 0 && "$status" != 124 ]]; then
    exit 1
fi
grep -Fq '[security] BSP SMEP=on SMAP=on' "$log"
grep -Eq '\[security\] AP [0-9]+ SMEP=on SMAP=on' "$log"
grep -Fq '[init] user pointer guard smoke OK' "$log"
! grep -Fq 'KERNEL PANIC' "$log"
echo "SMEP/SMAP SMP4 smoke passed: profile=$profile"
