#!/usr/bin/env bash
# Build a bootable hybrid BIOS+UEFI ISO for HuesOS.
#
# Limine's prebuilt binary files (bootloader stages + BOOTX64.EFI/etc) are
# vendored directly into this repo under third_party/limine/, so this
# script works out of the box after a fresh `git clone` with no extra
# downloads. Set LIMINE_BIN to point elsewhere if you want to use a
# different/newer Limine release instead.
set -euo pipefail

# Resolve paths relative to the repo root regardless of the caller's cwd.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PROFILE="${1:-debug}"
KERNEL="target/x86_64-huesos/${PROFILE}/huesos-boot"
LIMINE_BIN="${LIMINE_BIN:-$REPO_ROOT/third_party/limine}"
ISO_DIR="build/iso"
ISO_FILE="build/huesos.iso"

# ROADMAP Part I.1: where the installed A/B ESP layout keeps its kernel and
# HBI copies (mirrors crates/huesos-userspace/install/src/main.rs
# `slot_kernel_path`/`slot_hbi_path`; keep both in sync). The installer
# hashes these per slot and writes /limine.conf with both entries; the
# ISO-time config generated here mirrors the same shape with `boot()` so a
# single Limine image boots either layout.
SLOT_A_KERNEL="slots/a/boot/huesos-boot"
SLOT_A_HBI="slots/a/boot/huesos.hbi"
SLOT_B_KERNEL="slots/b/boot/huesos-boot"
SLOT_B_HBI="slots/b/boot/huesos.hbi"

if [ ! -f "$KERNEL" ]; then
    echo "error: kernel not found at $KERNEL (run 'make build' first)" >&2
    exit 1
fi

for f in limine-bios.sys limine-bios-cd.bin limine-uefi-cd.bin BOOTX64.EFI BOOTIA32.EFI; do
    if [ ! -f "$LIMINE_BIN/$f" ]; then
        echo "error: missing $LIMINE_BIN/$f" >&2
        echo "       (expected vendored Limine binaries under third_party/limine/;" >&2
        echo "       set LIMINE_BIN=/path/to/limine to use a different copy)" >&2
        exit 1
    fi
done

# Generate and sign HBI image.
bash scripts/mkhbi.sh "$PROFILE"
if [[ "${HBI_TAMPER_AFTER_SIGN:-0}" == "1" ]]; then
    # Signature-negative QEMU gate: keep the file structurally intact and let
    # Limine hash the tampered bytes, so rejection is proven in the kernel's
    # Ed25519 verifier rather than at the bootloader hash layer.
    python3 - <<'PY'
from pathlib import Path
path = Path("build/huesos.hbi")
data = bytearray(path.read_bytes())
if len(data) < 256:
    raise SystemExit("HBI too small to tamper")
data[len(data) // 2] ^= 1
path.write_bytes(data)
PY
    echo "[ISO] intentionally tampered signed HBI for negative verification gate"
fi

rm -rf "$ISO_DIR"
mkdir -p "$ISO_DIR/boot/limine"
mkdir -p "$ISO_DIR/EFI/BOOT"

cp "$KERNEL" "$ISO_DIR/boot/huesos-boot"
cp "build/huesos.hbi" "$ISO_DIR/boot/huesos.hbi"
KERNEL_B2="$(b2sum "$ISO_DIR/boot/huesos-boot" | awk '{print $1}')"
HBI_B2="$(b2sum "$ISO_DIR/boot/huesos.hbi" | awk '{print $1}')"
cat > "$ISO_DIR/boot/limine/limine.conf" <<EOF
# HuesOS ISO configuration (ROADMAP Part I.1).
#
# The installed A/B ESP layout (/limine.conf written by the installer) uses
# a 3-second timeout and two entries naming /slots/a and /slots/b; this ISO
# config mirrors the same shape with a single /HuesOS entry. The timeout +
# serial console are the documented manual escape hatch when an automatic
# boot is suspect: Limine then waits 3 s for a serial keypress before
# autobooting. hash_mismatch_panic stays yes so a tampered config or module
# refuses to boot instead of degrading to a warning.
timeout: 3
serial: yes
hash_mismatch_panic: yes
default_entry: 1

/HuesOS
    protocol: limine
    path: boot():/boot/huesos-boot#${KERNEL_B2}
    module_path: boot():/boot/huesos.hbi#${HBI_B2}

# Slots are populated by the installer at /slots/a and /slots/b — see
# crates/huesos-userspace/install/src/main.rs and
# crates/huesos-userspace/driver-manager/src/esp_state.rs.
EOF
cp "$LIMINE_BIN/limine-bios.sys" "$ISO_DIR/boot/limine/"
cp "$LIMINE_BIN/limine-bios-cd.bin" "$ISO_DIR/boot/limine/"
cp "$LIMINE_BIN/limine-uefi-cd.bin" "$ISO_DIR/boot/limine/"
cp "$LIMINE_BIN/BOOTX64.EFI" "$ISO_DIR/EFI/BOOT/"
cp "$LIMINE_BIN/BOOTIA32.EFI" "$ISO_DIR/EFI/BOOT/"
if [[ "${HUESOS_SECURE_BOOT:-0}" == "1" ]]; then
    bash scripts/sign-secure-boot.sh \
        "$ISO_DIR/EFI/BOOT" "$ISO_DIR/boot/limine/limine.conf" \
        "$ISO_DIR/boot/limine/limine-uefi-cd.bin"
fi

mkdir -p build
xorriso -as mkisofs -R -r -J -b boot/limine/limine-bios-cd.bin \
    -no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
    -apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
    -efi-boot-part --efi-boot-image --protective-msdos-label \
    "$ISO_DIR" -o "$ISO_FILE" 2>&1 | tail -20

echo "[ISO] Created $ISO_FILE"
