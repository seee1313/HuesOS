#!/usr/bin/env bash
# A/B rollback fault-injection smoke (ROADMAP Part I.1).
#
# Proves the rollback half of the A/B boot contract end to end:
#
#   Phase 1 — install: ISO boot with `install.auto=1` against a bare NVMe
#     image (slot a, single conf entry — a fresh install has no fallback).
#   Host step — `tools/ab-gpt.py hide-root` rewrites the HXFS partition
#     entry's type GUID and repairs both GPT CRC32s. The ESP entry stays
#     intact, so firmware still boots the ESP, but hxfs-service now classifies
#     the disk as deterministically *unprovisioned* — which is exactly the
#     state that lets the `install.auto=1` path run a SECOND install over the
#     existing ESP. The installer reuses the volume, flips to slot b and keeps
#     slot a as the conf fallback (entries=2). Rollback needs two entry
#     blocks, so this second install is the gate's prerequisite.
#   Phase 2 — disk boot, no ISO: the auto-install fires (no-root), the second
#     install flips to slot b with fallback a, the fresh root live-mounts and
#     the boot confirms health.
#   Phase 3 — the fault: cold-boot the installed disk and hard-kill QEMU the
#     moment the ESP marker pass logs `ESP boot state active (slot b`. The
#     attempt marker for slot b is then on disk while `/boot-confirm` still
#     names the older slot-a record — the exact "previous boot died before
#     the health point" state. The kill is deterministic, not racy: the
#     marker pass runs on the first NVMe-online tick, while `boot health
#     confirmed` requires hxfs-service to spawn, hand off the block device,
#     mount, and then survive STORAGE_HEALTH_TICKS run-loop iterations — all
#     strictly seconds later. The phase also rejects `boot health confirmed`
#     in its log, so a too-late kill fails loudly instead of passing silently.
#   Phase 4 — the rollback: cold boot. The conf's first block is slot b, so
#     slot b's kernel runs; DriverManager sees attempt.slot == active with a
#     mismatched confirm, swaps the two conf blocks, re-syncs the backup
#     copy, points /default_entry at slot a and logs `never confirmed;
#     rolled back to a`. The already-running system keeps going and confirms
#     health for its own (pre-rollback) record. Host-side ESP assertions
#     verify the swapped conf, /default_entry=a and the marker pair on disk.
#   Phase 5 — adoption: cold boot. The conf now leads with slot a; the marker
#     pass sees attempt.slot (b) != active (a) and ADOPTS instead of rolling
#     back twice. The boot must confirm health with no second rollback.
#
# No product code is modified: the fault is the gate's own hard kill between
# the marker pass and the health point — the same class of death (power loss
# before the health window closes) that the rollback path exists to survive.
#
# Usage: ci-qemu-ab-rollback-smoke.sh [profile=release] [cpus=2] [timeout=900]
# Tunables: AB_PHASE2_TIMEOUT (900), AB_PHASE3_TIMEOUT (180),
#           AB_PHASE4_TIMEOUT (300), AB_PHASE5_TIMEOUT (300)
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-900}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"
mkdir -p "$artifact_dir" build
log1="$artifact_dir/qemu-ab-rollback-${profile}-smp${cpus}-phase1.log"
log2="$artifact_dir/qemu-ab-rollback-${profile}-smp${cpus}-phase2.log"
log3="$artifact_dir/qemu-ab-rollback-${profile}-smp${cpus}-phase3.log"
log4="$artifact_dir/qemu-ab-rollback-${profile}-smp${cpus}-phase4.log"
log5="$artifact_dir/qemu-ab-rollback-${profile}-smp${cpus}-phase5.log"
img="${NVME_IMG:-build/ab-rollback-nvme.img}"
rm -f "$log1" "$log2" "$log3" "$log4" "$log5"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "[ab-rollback] qemu-system-x86_64 unavailable; skipping" | tee "$log1"
    exit 0
fi

# Memory-lean release build (same contract as ci-qemu-installer-smoke.sh):
# one job by default, and never export CARGO_TARGET_DIR — the kernel's
# build.rs spawns nested cargo builds per userspace crate, and a shared
# target dir deadlocks the nested cargo on the package-cache lock.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"

# A bare 512 MiB namespace, sparse so it costs nothing on the host.
rm -f "$img"
truncate -s 512M "$img"

# Bake the auto-install token into the HBI (phase 1 installs it; phases 2-5
# read it back from the installed disk), then restore the placeholder so a
# later `make iso` does not inherit it.
echo "install.auto=1" > build/cmdline.txt
trap 'echo "init_args=foo" > build/cmdline.txt' EXIT

case "$profile" in
    debug)   HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE=debug ;;
    release) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso-release ;;
    *) echo "unsupported profile: $profile" >&2; exit 2 ;;
esac

if [[ ! -s build/iso/boot/limine/limine.conf ]]; then
    echo "ab-rollback: build/iso/boot/limine/limine.conf is empty (stale ISO?)" >&2
    exit 1
fi

run_qemu() {
    # $1 = log file, $2 = timeout, rest = qemu device args
    local log="$1" tmo="$2"; shift 2
    set +e
    timeout "$tmo" qemu-system-x86_64 \
        -machine q35 -cpu qemu64 -smp "$cpus" -m 1G \
        "$@" \
        -net none -display none -serial "file:$log" \
        -no-reboot -no-shutdown
    local status=$?
    set -e
    if [[ "$status" != 0 && "$status" != 124 ]]; then
        echo "QEMU exited unexpectedly with status $status" >&2
        tail -200 "$log" >&2 || true
        exit 1
    fi
    if grep -q 'KERNEL PANIC' "$log"; then
        echo "kernel panic detected in $log" >&2
        tail -200 "$log" >&2
        exit 1
    fi
}

require_markers() {
    local log="$1"; shift
    for marker in "$@"; do
        if ! grep -Fq "$marker" "$log"; then
            echo "missing marker in $log: $marker" >&2
            tail -200 "$log" >&2
            exit 1
        fi
    done
}

reject_markers() {
    local log="$1"; shift
    for marker in "$@"; do
        if grep -Fq "$marker" "$log"; then
            echo "forbidden marker present in $log: $marker" >&2
            tail -200 "$log" >&2
            exit 1
        fi
    done
}

esp_file() {
    # Print one ESP file's contents (no trailing newline games: markers are
    # exact byte strings like "b 2").
    python3 tools/ab-fs.py cat "$img" "$1"
}

require_esp_file() {
    # $1 = path, $2 = expected exact content
    local path="$1" expected="$2" actual
    actual="$(esp_file "$path")"
    if [[ "$actual" != "$expected" ]]; then
        echo "ESP assertion failed: $path = '$actual', expected '$expected'" >&2
        exit 1
    fi
}

# Disk-boot firmware: prefer the system OVMF (pflash CODE + fresh VARS copy)
# so EDK2 deterministically discovers the disk ESP on a cold variable store;
# fall back to the vendored read-only OVMF.fd otherwise (boot then depends on
# firmware defaults, same trade-off as the installer smoke's phase 2).
firmware_args=()
select_disk_firmware() {
    # $1 = unique VARS copy name (fresh per phase)
    local vars_copy="build/ab-rollback-$1-ovmf-vars.fd"
    rm -f "$vars_copy"
    if [[ -f /usr/share/OVMF/OVMF_CODE_4M.fd && -f /usr/share/OVMF/OVMF_VARS_4M.fd ]]; then
        cp /usr/share/OVMF/OVMF_VARS_4M.fd "$vars_copy"
        firmware_args=(
            -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
            -drive if=pflash,format=raw,file="$vars_copy"
        )
        echo "[ab-rollback] disk boot: system OVMF pflash (fresh VARS: $1)"
    else
        firmware_args=(-bios third_party/ovmf/OVMF.fd)
        echo "[ab-rollback] disk boot: vendored OVMF.fd (firmware-default boot order)" >&2
    fi
}

nvme_args=(-drive id=nvme0,if=none,format=raw,file="$img" -device nvme,serial=huesosnvme,drive=nvme0)

# ---------------------------------------------------------------------------
# Phase 1: ISO boot + install.auto=1 against the bare disk (slot a).
# ---------------------------------------------------------------------------
echo "[ab-rollback] phase 1: ISO boot, automatic install (timeout ${timeout_seconds}s)"
run_qemu "$log1" "$timeout_seconds" \
    -bios third_party/ovmf/OVMF.fd -cdrom build/huesos.iso "${nvme_args[@]}"

require_markers "$log1" \
    '[driver-manager] launched installer' \
    '[install] ESP flipped to slot a (entries=1)' \
    '[driver-manager] installer finished successfully' \
    '[driver-manager] Hxfs service ready'

reject_markers "$log1" \
    'installer reported failure' \
    'ESP flipped to slot b'

launch_count="$(grep -Fc '[driver-manager] launched installer' "$log1")"
if [[ "$launch_count" != 1 ]]; then
    echo "phase 1: expected exactly 1 installer launch, saw $launch_count" >&2
    tail -200 "$log1" >&2
    exit 1
fi

echo "[ab-rollback] phase 1 passed"

# ---------------------------------------------------------------------------
# Host step: hide the HXFS GPT entry so the next disk boot reports the disk
# unprovisioned and the auto-install path runs a SECOND install (the
# dual-entry conf the rollback needs). The ESP entry stays intact, so the
# firmware still boots it.
# ---------------------------------------------------------------------------
echo "[ab-rollback] host: hiding the HXFS GPT entry (CRC-repaired)"
python3 tools/ab-gpt.py hide-root "$img"
python3 tools/ab-gpt.py dump "$img" | grep -q 'entry 0: ESP' || {
    echo "ab-rollback: ESP GPT entry missing after hide-root" >&2
    exit 1
}
# The ESP must still be readable by the marker pass (FAT untouched).
require_esp_file /default_entry a

# ---------------------------------------------------------------------------
# Phase 2: disk boot — second install (flip to slot b, fallback a).
# ---------------------------------------------------------------------------
phase2_timeout="${AB_PHASE2_TIMEOUT:-$timeout_seconds}"
select_disk_firmware phase2
echo "[ab-rollback] phase 2: second install over the provisioned ESP (timeout ${phase2_timeout}s)"
run_qemu "$log2" "$phase2_timeout" "${firmware_args[@]}" "${nvme_args[@]}"

require_markers "$log2" \
    '[init] install.auto requested' \
    '[driver-manager] init requested automatic install' \
    '[driver-manager] storage unprovisioned (no root volume); reporting degraded' \
    '[driver-manager] launched installer' \
    '[install] ESP flipped to slot b with fallback a (entries=2)' \
    '[driver-manager] installer finished successfully' \
    '[driver-manager] ESP boot state active (slot a attempt a 1)' \
    '[driver-manager] Hxfs service ready' \
    '[driver-manager] boot health confirmed (marker a 1)'

reject_markers "$log2" \
    'installer reported failure' \
    'rolled back to'

launch_count="$(grep -Fc '[driver-manager] launched installer' "$log2")"
if [[ "$launch_count" != 1 ]]; then
    echo "phase 2: expected exactly 1 installer launch, saw $launch_count" >&2
    tail -200 "$log2" >&2
    exit 1
fi

# Disk state after the second install: conf leads with slot b, fallback a.
require_esp_file /default_entry b
first_slot="$(python3 tools/ab-fs.py cat "$img" /limine.conf | grep -m1 -o '/slots/[ab]/' || true)"
if [[ "$first_slot" != "/slots/b/" ]]; then
    echo "phase 2: conf first block is '$first_slot', expected /slots/b/" >&2
    exit 1
fi

echo "[ab-rollback] phase 2 passed"

# ---------------------------------------------------------------------------
# Phase 3: the fault — cold boot, hard-kill at the marker-pass line.
# ---------------------------------------------------------------------------
# The machine must die AFTER the attempt marker for slot b is on disk and
# BEFORE the health point. The marker pass logs on the first NVMe-online
# tick; confirmation needs hxfs ready + STORAGE_HEALTH_TICKS loop iterations,
# strictly seconds later, so waiting for the marker line and killing then is
# deterministic. The `boot health confirmed` rejection below is the tripwire
# that turns a too-late kill into a loud failure.
phase3_timeout="${AB_PHASE3_TIMEOUT:-180}"
select_disk_firmware phase3
echo "[ab-rollback] phase 3: fault injection (cap ${phase3_timeout}s)"
# NOTE: no `timeout` wrapper here — $! would name the wrapper, and killing
# it would orphan the VM. The deadline below bounds the run instead.
set +e
qemu-system-x86_64 \
    -machine q35 -cpu qemu64 -smp "$cpus" -m 1G \
    "${firmware_args[@]}" "${nvme_args[@]}" \
    -net none -display none -serial "file:$log3" \
    -no-reboot -no-shutdown &
qemu_pid=$!
marker_seen=0
deadline=$((SECONDS + phase3_timeout))
while (( SECONDS < deadline )); do
    if grep -Fq 'ESP boot state active (slot b' "$log3" 2>/dev/null; then
        marker_seen=1
        break
    fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        break
    fi
    sleep 0.25
done
# Let the serial log flush, then hard-kill: power-cut semantics.
sleep 1
kill -9 "$qemu_pid" 2>/dev/null || true
wait "$qemu_pid" 2>/dev/null || true
set -e

if [[ "$marker_seen" != 1 ]]; then
    echo "phase 3: marker line 'ESP boot state active (slot b' never appeared" >&2
    tail -200 "$log3" >&2
    exit 1
fi
if grep -q 'KERNEL PANIC' "$log3"; then
    echo "kernel panic detected in $log3" >&2
    tail -200 "$log3" >&2
    exit 1
fi

require_markers "$log3" \
    '[driver-manager] ESP boot state active (slot b attempt b 2)'

reject_markers "$log3" \
    'boot health confirmed' \
    'rolled back to' \
    'launched installer' \
    'storage unprovisioned'

# Disk state at the moment of the kill: slot b's attempt recorded, the older
# slot-a confirm still in place — the mismatched pair rollback keys on.
require_esp_file /default_entry b
require_esp_file /boot-attempt 'b 2'
require_esp_file /boot-confirm 'a 1'

echo "[ab-rollback] phase 3 passed (attempt/confirm mismatch on disk, VM hard-killed)"

# ---------------------------------------------------------------------------
# Phase 4: the rollback boot.
# ---------------------------------------------------------------------------
phase4_timeout="${AB_PHASE4_TIMEOUT:-300}"
select_disk_firmware phase4
echo "[ab-rollback] phase 4: rollback boot (timeout ${phase4_timeout}s)"
run_qemu "$log4" "$phase4_timeout" "${firmware_args[@]}" "${nvme_args[@]}"

require_markers "$log4" \
    '[driver-manager] boot markers: slot b never confirmed; rolled back to a' \
    '[driver-manager] ESP boot state active (slot b attempt b 3)' \
    '[driver-manager] Hxfs service ready' \
    '[driver-manager] boot health confirmed (marker b 3)' \
    '[init] launched terminal'

reject_markers "$log4" \
    'launched installer' \
    'storage unprovisioned' \
    'installer reported failure'

rollback_count="$(grep -Fc 'rolled back to' "$log4")"
if [[ "$rollback_count" != 1 ]]; then
    echo "phase 4: expected exactly 1 rollback log line, saw $rollback_count" >&2
    tail -200 "$log4" >&2
    exit 1
fi

# Disk state after the rollback: conf swapped (slot a leads), the record
# follows, and this boot confirmed its own pre-rollback record.
require_esp_file /default_entry a
require_esp_file /boot-attempt 'b 3'
require_esp_file /boot-confirm 'b 3'
first_slot="$(python3 tools/ab-fs.py cat "$img" /limine.conf | grep -m1 -o '/slots/[ab]/' || true)"
if [[ "$first_slot" != "/slots/a/" ]]; then
    echo "phase 4: conf first block is '$first_slot', expected /slots/a/" >&2
    exit 1
fi

echo "[ab-rollback] phase 4 passed"

# ---------------------------------------------------------------------------
# Phase 5: adoption — no second rollback.
# ---------------------------------------------------------------------------
phase5_timeout="${AB_PHASE5_TIMEOUT:-300}"
select_disk_firmware phase5
echo "[ab-rollback] phase 5: adopt boot (timeout ${phase5_timeout}s)"
run_qemu "$log5" "$phase5_timeout" "${firmware_args[@]}" "${nvme_args[@]}"

require_markers "$log5" \
    '[driver-manager] ESP boot state active (slot a attempt a 4)' \
    '[driver-manager] Hxfs service ready' \
    '[driver-manager] boot health confirmed (marker a 4)' \
    '[init] launched terminal'

reject_markers "$log5" \
    'rolled back to' \
    'launched installer' \
    'storage unprovisioned'

require_esp_file /default_entry a
require_esp_file /boot-attempt 'a 4'
require_esp_file /boot-confirm 'a 4'

sha="$(sha256sum "$img" | awk '{print $1}')"
echo "QEMU A/B rollback smoke passed: profile=$profile smp=$cpus image=$sha"