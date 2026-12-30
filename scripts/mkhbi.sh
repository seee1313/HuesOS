#!/usr/bin/env bash
# Generate HuesOS Boot Image (HBI) using hbi-gen.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PROFILE="${1:-debug}"
KERNEL_SRC="target/x86_64-huesos/${PROFILE}/huesos-boot"
OUTPUT_DIR="build"
OUTPUT_HBI="${OUTPUT_DIR}/huesos.hbi"
# Packaged kernel copy (stripped; see below). mkiso.sh boots this exact
# file so the ISO kernel and the HBI kernel module stay byte-identical.
KERNEL="${OUTPUT_DIR}/huesos-boot-${PROFILE}.packaged"

mkdir -p "${OUTPUT_DIR}"

if [[ ! -f "$KERNEL_SRC" ]]; then
    echo "error: kernel not found at $KERNEL_SRC (run 'make build' first)" >&2
    exit 1
fi

# Strip a copy of the kernel for packaging (the target binary keeps its
# symbols for host-side debugging). A dev-profile kernel carries ~25 MiB
# of DWARF/symtab that no loader maps, but the HBI module is loaded whole
# into RAM by Limine and copied again into init's verified-HBI VMO — in a
# 512 MiB debug boot that dead weight was the difference between a healthy
# PMM plateau and spawn failures in the hsh pipeline (~2200 free frames).
# The kernel loader and the PCR12 measurement only consume PT_LOAD
# segments, so stripping changes neither boot nor measurement. Mirrors
# strip_userspace_binary() in crates/huesos-kernel/build.rs (best-effort:
# hosts without a strip tool package the unstripped copy with a warning).
cp "$KERNEL_SRC" "$KERNEL"
strip_packaged_kernel() {
    local candidate="" libdir bin_dir name
    if command -v llvm-strip >/dev/null 2>&1; then
        candidate="$(command -v llvm-strip)"
    elif command -v rustc >/dev/null 2>&1; then
        libdir="$(rustc --print target-libdir 2>/dev/null || true)"
        bin_dir="$(dirname "$libdir")/bin"
        for name in llvm-strip llvm-strip.exe; do
            if [[ -x "$bin_dir/$name" ]]; then
                candidate="$bin_dir/$name"
                break
            fi
        done
    fi
    if [[ -n "$candidate" ]] && "$candidate" "$KERNEL"; then
        return 0
    fi
    if command -v strip >/dev/null 2>&1 && strip "$KERNEL"; then
        return 0
    fi
    return 1
}
if ! strip_packaged_kernel; then
    echo "[HBI] warning: no working strip tool; packaging unstripped kernel (debug boots carry extra DWARF in RAM)" >&2
fi
chmod +x "$KERNEL" 2>/dev/null || true

# 1. Compile hbi-gen
echo "[HBI] Building hbi-gen..."
if [ -f ".cargo/config.toml" ]; then
    mv .cargo/config.toml .cargo/config.toml.bak
fi

# Always restore config.toml even if compilation fails
trap 'if [ -f ".cargo/config.toml.bak" ]; then mv .cargo/config.toml.bak .cargo/config.toml; fi' EXIT

# hbi-gen is a host tool: build it for the machine it runs on. The triple
# was pinned to x86_64-unknown-linux-gnu, which cannot execute on Windows;
# HUESOS_HOST_TARGET overrides, otherwise rustc reports the host triple.
HOST_TARGET="${HUESOS_HOST_TARGET:-$(rustc -vV | sed -n 's/^host: //p')}"
# On Windows shells (Git Bash/MSYS2) link.exe needs a real Windows TMP path
# or it dies with LNK1104 trying C:\WINDOWS — see scripts/win-tmp-env.sh.
eval "$(bash scripts/win-tmp-env.sh)"
cargo build --manifest-path tools/hbi-gen/Cargo.toml --target "${HOST_TARGET}" --release

if [ -f ".cargo/config.toml.bak" ]; then
    mv .cargo/config.toml.bak .cargo/config.toml
fi

# 2. Locate generated bootfs. Prefer the newest file so debug/release or stale
# target trees cannot accidentally package an old BOOTFS image with the current
# kernel profile.
echo "[HBI] Locating bootfs..."
BOOTFS_PATH=$(find target -name "huesos.bootfs" -type f -printf '%T@ %p\n' | sort -nr | head -n 1 | cut -d' ' -f2-)

if [ -z "${BOOTFS_PATH}" ] || [ ! -f "${BOOTFS_PATH}" ]; then
    echo "error: bootfs not found. Run 'make build' first." >&2
    exit 1
fi

# 3. Create cmdline and platform dummy files if they don't exist.
# STORAGE_OFF=1 / HUESOS_EXTRA_CMDLINE overwrite the file so a leftover
# token cannot sneak into a hardware ISO or poison the next ordinary
# `make iso`.
CMDLINE_TXT="${OUTPUT_DIR}/cmdline.txt"
CMDLINE_PARTS=()
if [ "${STORAGE_OFF:-}" = "1" ]; then
    CMDLINE_PARTS+=("init.storage=off")
    echo "[HBI] command line: init.storage=off (STORAGE_OFF=1)"
fi
if [ -n "${HUESOS_EXTRA_CMDLINE:-}" ]; then
    CMDLINE_PARTS+=("${HUESOS_EXTRA_CMDLINE}")
    echo "[HBI] extra command line: ${HUESOS_EXTRA_CMDLINE}"
fi
if [ "${#CMDLINE_PARTS[@]}" -gt 0 ]; then
    printf '%s\n' "${CMDLINE_PARTS[*]}" > "${CMDLINE_TXT}"
elif [ ! -f "${CMDLINE_TXT}" ]; then
    echo "init_args=foo" > "${CMDLINE_TXT}"
fi

PLATFORM_BIN="${OUTPUT_DIR}/platform.bin"
if [ ! -f "${PLATFORM_BIN}" ]; then
    echo -n -e "\x01\x02\x03\x04" > "${PLATFORM_BIN}"
fi

# 4. Sign with the same Ed25519 key whose public half was embedded at kernel
# build time. The helper rejects an external/private-key mismatch.
bash scripts/ensure-hbi-signing-key.sh
SIGNING_KEY="$(cat build/hbi-signing-key.path)"
SEALED_ARGS=()
if [[ -n "${HUESOS_SEALED_KEY_MODULE:-}" ]]; then
    [[ -f "$HUESOS_SEALED_KEY_MODULE" ]] || {
        echo "sealed-key module not found: $HUESOS_SEALED_KEY_MODULE" >&2
        exit 1
    }
    SEALED_ARGS=(--sealed-key "$HUESOS_SEALED_KEY_MODULE")
fi
echo "[HBI] Generating signed HBI image at ${OUTPUT_HBI}..."
./tools/hbi-gen/target/${HOST_TARGET}/release/hbi-gen \
    --kernel "${KERNEL}" \
    --bootfs "${BOOTFS_PATH}" \
    --cmdline "${CMDLINE_TXT}" \
    --platform "${PLATFORM_BIN}" \
    --signing-key "${SIGNING_KEY}" \
    "${SEALED_ARGS[@]}" \
    --output "${OUTPUT_HBI}"

echo "[HBI] Done!"
