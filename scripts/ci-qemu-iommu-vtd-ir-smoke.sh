#!/usr/bin/env bash
# VT-d Interrupt Remapping (N.3) QEMU smoke — intremap=on.
# Builds HBI ISO with iommu_test=1 and boots Q35 with intel-iommu,intremap=on,caching-mode=on
# + edu + NVMe + virtio-net (iommu_platform=on). Verifies:
#  - VT-d active + Isolated
#  - At least one [pci-manager] obs i1-ir ... status=remapped (MSI remapped via IRTE)
#  - Same DMA isolation guarantees as the intremap=off leg (authorized OK, canary blocked, revoke blocked)
#  - pci-manager / acpi-manager Isolated + IommuDomain + driver DMA attach + hxfs/net online
# Usage: ci-qemu-iommu-vtd-ir-smoke.sh [profile=release] [cpus=2] [timeout=150]
set -euo pipefail
profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-150}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"
mkdir -p "$artifact_dir" build
ir_log="$artifact_dir/qemu-iommu-vtd-ir-${profile}-smp${cpus}.log"
nvme_img="build/nvme-iommu-vtd-ir.img"
rm -f "$ir_log" "$nvme_img"
annotate_failure() {
    local reason="$1"
    local log_path="$2"
    printf '::error::ci-qemu-iommu-vtd-ir-smoke: %s (profile=%s smp=%s)\n' "$reason" "$profile" "$cpus"
    while IFS= read -r line; do printf '::error::iommu| %s\n' "$line"; done < <(grep -E '\[(iommu|vtd|pci-manager)' "$log_path" 2>/dev/null | tail -n 20 || true)
    while IFS= read -r line; do printf '::error::serial| %s\n' "$line"; done < <(tail -n 40 "$log_path" 2>/dev/null || true)
}
echo "iommu_test=1" > build/cmdline.txt
trap 'echo "init_args=foo" > build/cmdline.txt' EXIT
build_log="build/iommu-ir-smoke-build.log"
set +e
case "$profile" in
    debug) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE=debug >"$build_log" 2>&1 ;;
    release) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso-release >"$build_log" 2>&1 ;;
    *) echo "unsupported profile: $profile" >&2; exit 2 ;;
esac
build_status=$?
set -e
if [[ "$build_status" != 0 ]]; then cat "$build_log" >&2 || true; while IFS= read -r line; do printf '::error::build| %s\n' "$line"; done < <(grep -E 'error(\[E[0-9]+\])?:|-->' "$build_log" | head -n 30 || tail -n 40 "$build_log"); exit "$build_status"; fi
python3 tools/mkhxfs.py --output "$nvme_img" --blocks 16384 >/dev/null
echo "[iommu-ir-smoke] booting Q35 with intel-iommu,intremap=on,caching-mode=on + edu + NVMe + virtio-net"
set +e
timeout "${timeout_seconds}s" qemu-system-x86_64 \
    -machine q35 -cpu qemu64 -smp "$cpus" -m 512M \
    -device intel-iommu,intremap=on,caching-mode=on \
    -bios third_party/ovmf/OVMF.fd -cdrom build/huesos.iso \
    -device edu,dma_mask=0xffffffffffffffff \
    -drive "id=nvme0,if=none,format=raw,file=${nvme_img}" \
    -device nvme,serial=huesosnvme,id=nvme-ctrl \
    -device nvme-ns,drive=nvme0,bus=nvme-ctrl,nsid=1 \
    -netdev user,id=n0 \
    -device virtio-net-pci,netdev=n0,disable-legacy=on,disable-modern=off,iommu_platform=on \
    -display none -serial "file:$ir_log" \
    -no-reboot -no-shutdown
status=$?
set -e
if [[ "$status" != 0 && "$status" != 124 ]]; then echo "QEMU (vtd-ir) exited $status" >&2; annotate_failure "QEMU exited $status" "$ir_log"; tail -250 "$ir_log" >&2 || true; exit 1; fi
if grep -Fq 'KERNEL PANIC' "$ir_log" || grep -Fq '[iommu-test] FAILED:' "$ir_log"; then echo "panic or FAILED" >&2; annotate_failure "panic or [iommu-test] FAILED" "$ir_log"; tail -300 "$ir_log" >&2; exit 1; fi
markers=(
    '[iommu] Intel VT-d active:'
    'mode=Isolated'
    '[iommu-test] authorized DeviceLease DMA read/write OK'
    '[iommu-test] unmapped canary DMA blocked by hardware VT-d OK'
    '[iommu-test] post-revoke DMA blocked after synchronous IOTLB flush OK'
    '[iommu-test] Intel VT-d hardware isolation self-test OK'
    '[acpi-manager] published HIOM'
    'active_isolation=Isolated'
    'isolation=IommuDomain'
    '[driver-manager] attached DmaPool to DeviceLease for'
    '[hxfs] service started'
    '[net-service] virtio-net 1.0 modern MMIO online'
    'obs i1-ir'
    'status=remapped'
)
for m in "${markers[@]}"; do
    if ! grep -Fq "$m" "$ir_log"; then echo "missing ir marker: $m" >&2; annotate_failure "missing marker: $m" "$ir_log"; tail -300 "$ir_log" >&2; exit 1; fi
done
echo "[iommu-ir-smoke] PASS ($ir_log)"
