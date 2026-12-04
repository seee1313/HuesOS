#!/usr/bin/env bash
# Two-phase A/B installer smoke (ROADMAP Part I.1).
#
# Phase 1 — install: boot the ISO with `install.auto=1` against a *bare*
#   512 MiB NVMe image. DriverManager must report the disk unprovisioned
#   (`storage:degraded`, no 30 s splash timeout), launch the installer, and
#   the installer must partition + format + flip the ESP to slot `a` and
#   report success; DriverManager must then live-mount the fresh root
#   without a reboot (`Hxfs service ready` after `installer finished
#   successfully`).
#
# Phase 2 — boot the installed disk: cold-boot the same NVMe image with no
#   ISO attached. The machine must boot from the ESP slot the installer
#   flipped to, HxFS must mount (no `storage unprovisioned`), the ESP
#   boot-marker pass must come up (`ESP boot state active`), the boot must
#   be confirmed healthy (`boot health confirmed`), and — critically — the
#   installer must NOT run again even though `install.auto=1` is baked into
#   the installed HBI's cmdline (the unprovisioned gate must hold).
#
# Phase 2 uses the system OVMF (pflash CODE + fresh VARS copy) when
# available so EDK2 deterministically discovers the disk ESP on a cold
# variable store; it falls back to the vendored read-only OVMF.fd otherwise
# (disk boot then depends on firmware defaults).
#
# Usage: ci-qemu-installer-smoke.sh [profile=release] [cpus=2] [timeout=900]
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-900}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"
mkdir -p "$artifact_dir" build
log1="$artifact_dir/qemu-installer-smoke-${profile}-smp${cpus}-phase1.log"
log2="$artifact_dir/qemu-installer-smoke-${profile}-smp${cpus}-phase2.log"
img="${NVME_IMG:-build/installer-smoke-nvme.img}"
rm -f "$log1" "$log2"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "[installer-smoke] qemu-system-x86_64 unavailable; skipping" | tee "$log1"
    exit 0
fi

# Memory-lean release build: userspace sub-builds default to one job
# (overridable). Note: do NOT export CARGO_TARGET_DIR here — the kernel's
# build.rs spawns a nested `cargo build` per userspace crate while the
# parent cargo still holds the shared `.package-cache-mutate` lock, and a
# shared target dir deadlocks the nested cargo on the exclusive lock
# (observed 2026-12-04). Each crate keeps its own private target dir;
# warm them with the direct builds above so the kernel build relinks
# instead of recompiling every dependency.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"

# A bare 512 MiB namespace: big enough for the 256 MiB A/B ESP plus a
# meaningful root partition (the installer refuses smaller disks), sparse
# so it costs nothing on the host until written.
rm -f "$img"
truncate -s 512M "$img"

# Same cmdline pattern as the extable/storage-off smokes: bake the token
# into the HBI, restore the placeholder so a later `make iso` does not
# inherit it. The token stays baked into the *installed* disk's HBI too —
# phase 2 deliberately proves the unprovisioned gate blocks the reinstall.
echo "install.auto=1" > build/cmdline.txt
trap 'echo "init_args=foo" > build/cmdline.txt' EXIT

case "$profile" in
    debug)   HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE=debug ;;
    release) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso-release ;;
    *) echo "unsupported profile: $profile" >&2; exit 2 ;;
esac

# The ISO must carry the token in its HBI *and* the corrected limine.conf
# (a pre-fix ISO would have an empty config: the heredoc once contained
# unquoted backticks, which made the shell try to run `timeout` as a
# command and killed the `cat`).
if [[ ! -s build/iso/boot/limine/limine.conf ]]; then
    echo "installer smoke: build/iso/boot/limine/limine.conf is empty (stale ISO?)" >&2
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

nvme_args=(-drive id=nvme0,if=none,format=raw,file="$img" -device nvme,serial=huesosnvme,drive=nvme0)

# ---------------------------------------------------------------------------
# Phase 1: ISO boot + install.auto=1 against the bare disk.
# ---------------------------------------------------------------------------
echo "[installer-smoke] phase 1: ISO boot, automatic install (timeout ${timeout_seconds}s)"
run_qemu "$log1" "$timeout_seconds" \
    -bios third_party/ovmf/OVMF.fd -cdrom build/huesos.iso "${nvme_args[@]}"

require_markers "$log1" \
    '[init] hello from ring3 userspace, via libcanvas' \
    '[init] install.auto requested' \
    '[driver-manager] init requested automatic install' \
    '[driver-manager] storage unprovisioned (no root volume); reporting degraded' \
    '[driver-manager] launched installer' \
    '[install] ESP flipped to slot a' \
    '[driver-manager] installer finished successfully' \
    '[driver-manager] Hxfs service ready' \
    '[init] launched terminal'

reject_markers "$log1" \
    'installer reported failure' \
    'ESP flipped to slot b' \
    'disk too small'

# Exactly one installer launch: the auto path fires once, and a second
# launch (e.g. an auto-retry after success) would be a lifecycle bug.
launch_count="$(grep -Fc '[driver-manager] launched installer' "$log1")"
if [[ "$launch_count" != 1 ]]; then
    echo "phase 1: expected exactly 1 installer launch, saw $launch_count" >&2
    tail -200 "$log1" >&2
    exit 1
fi

# Phase 1 ran the boot-marker pass while the ESP was still bare (or mid-
# format); it must have settled as inactive, never as a crash.
reject_markers "$log1" 'ESP state: unsupported block geometry'

sha1="$(sha256sum "$img" | awk '{print $1}')"
echo "[installer-smoke] phase 1 passed (image sha256 $sha1)"

# ---------------------------------------------------------------------------
# Phase 2: cold-boot the installed disk, no ISO.
# ---------------------------------------------------------------------------
# Prefer the system OVMF with a fresh writable VARS store: EDK2 then
# initializes its variable database, enumerates the NVMe ESP and boots it
# deterministically. The vendored OVMF.fd is read-only under -bios, so a
# cold firmware there falls back to boot-order defaults (kept as fallback).
ovmf_code="/usr/share/OVMF/OVMF_CODE_4M.fd"
ovmf_vars_template="/usr/share/OVMF/OVMF_VARS_4M.fd"
phase2_firmware=()
if [[ -f "$ovmf_code" && -f "$ovmf_vars_template" ]]; then
    vars_copy="build/installer-smoke-ovmf-vars.fd"
    rm -f "$vars_copy"
    cp "$ovmf_vars_template" "$vars_copy"
    phase2_firmware=(
        -drive if=pflash,format=raw,readonly=on,file="$ovmf_code"
        -drive if=pflash,format=raw,file="$vars_copy"
    )
    echo "[installer-smoke] phase 2: system OVMF pflash (fresh VARS)"
else
    phase2_firmware=(-bios third_party/ovmf/OVMF.fd)
    echo "[installer-smoke] phase 2: vendored OVMF.fd (firmware-default boot order)" >&2
fi

phase2_timeout="${PHASE2_TIMEOUT:-300}"
echo "[installer-smoke] phase 2: disk boot (timeout ${phase2_timeout}s)"
run_qemu "$log2" "$phase2_timeout" "${phase2_firmware[@]}" "${nvme_args[@]}"

# `install.auto requested` (init parse) proves the installed HBI still
# carries the baked token, so the reinstall block is what has to hold.
require_markers "$log2" \
    '[init] hello from ring3 userspace, via libcanvas' \
    '[init] install.auto requested' \
    '[driver-manager] ESP boot state active (slot a' \
    '[driver-manager] Hxfs service ready' \
    '[driver-manager] boot health confirmed' \
    '[init] launched terminal'

# The installed disk must boot straight into HxFS, and the baked-in
# install.auto token must NOT trigger a reinstall (the unprovisioned gate).
reject_markers "$log2" \
    'storage unprovisioned' \
    'launched installer' \
    'rolled back to' \
    'ESP boot markers inactive'

sha2="$(sha256sum "$img" | awk '{print $1}')"
echo "QEMU installer smoke passed: profile=$profile smp=$cpus phase1=$sha1 phase2=$sha2"