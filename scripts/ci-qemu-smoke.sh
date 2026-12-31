#!/usr/bin/env bash
# Deterministic serial-only QEMU boot smoke for CI.
#
# Usage: ci-qemu-smoke.sh [profile] [cpus] [timeout] [ecam|legacy]
# The optional scenario selects which PCI-manager readiness markers the
# happy-path boot gate requires. It defaults to `legacy` when
# HUESOS_PCI_FORCE_LEGACY=1 is set, and to `ecam` otherwise. Explicitly
# requesting a scenario that disagrees with that build knob is an error.
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-120}"
scenario="${4:-}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"

if [[ -z "$scenario" ]]; then
    if [[ "${HUESOS_PCI_FORCE_LEGACY:-}" == "1" ]]; then
        scenario="legacy"
    else
        scenario="ecam"
    fi
fi

case "$scenario" in
    ecam|legacy) ;;
    *)
        echo "unsupported PCI scenario: $scenario (expected ecam|legacy)" >&2
        exit 2
        ;;
esac

if [[ "$scenario" == "legacy" && "${HUESOS_PCI_FORCE_LEGACY:-}" != "1" ]]; then
    echo "legacy PCI scenario requires HUESOS_PCI_FORCE_LEGACY=1" >&2
    exit 2
fi
if [[ "$scenario" == "ecam" && "${HUESOS_PCI_FORCE_LEGACY:-}" == "1" ]]; then
    echo "ecam PCI scenario conflicts with HUESOS_PCI_FORCE_LEGACY=1" >&2
    exit 2
fi

# Annotations for the PR page.
#
# The serial log is uploaded as an artifact, which is the right place for the
# full transcript but a poor place to look when a job goes red: a reviewer (or
# an agent driving the branch) sees "missing boot marker" and nothing else. The
# GitHub workflow-command form below turns the verdict into a check annotation
# while keeping the same text on stdout for a local run.
annotate() {
    printf '::%s::%s\n' "$1" "$2"
}

annotate_verdict() {
    local verdict="$1"
    annotate error "ci-qemu-smoke: $verdict (profile=$profile smp=$cpus scenario=$scenario)"
    # The last lines of the serial log are what localises a stall: the smokes
    # print one line per check, so the missing marker is almost always the line
    # after the last one shown here.
    while IFS= read -r line; do
        annotate error "serial| ${line}"
    done < <(grep -E 'FAILED|PANIC|\[std\] FAIL|\[scudo\]|user-fault' "$log" 2>/dev/null | tail -n 6 || true)
    while IFS= read -r line; do
        annotate error "serial| ${line}"
    done < <(tail -n 8 "$log" 2>/dev/null || true)
}

mkdir -p "$artifact_dir"
log="$artifact_dir/qemu-${profile}-smp${cpus}.log"
rm -f "$log"

if [[ "${HUESOS_SMOKE_SKIP_BUILD:-0}" == "1" ]]; then
    # A second scenario (e.g. the NVMe boot) reuses the ISO the first run built.
    if [[ ! -f build/huesos.iso ]]; then
        echo "HUESOS_SMOKE_SKIP_BUILD=1 but build/huesos.iso is missing" >&2
        exit 2
    fi
    echo "[smoke] reusing existing build/huesos.iso"
else
    case "$profile" in
        debug) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE=debug ;;
        release) HUESOS_BOOT_SELFTEST=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso-release ;;
        *) echo "unsupported profile: $profile" >&2; exit 2 ;;
    esac
fi

# Optional NVMe volume. The disk boot exercises the storage path (HxFS service,
# raw superfloppy detection in fdisk, block-service capability grants), so it
# carries its own extra markers below.
nvme_args=()
if [[ -n "${HUESOS_SMOKE_NVME:-}" ]]; then
    if [[ ! -f "${HUESOS_SMOKE_NVME}" ]]; then
        echo "HUESOS_SMOKE_NVME=${HUESOS_SMOKE_NVME} does not exist" >&2
        exit 2
    fi
    nvme_args=(
        -drive "id=nvme0,if=none,format=raw,file=${HUESOS_SMOKE_NVME}"
        -device "nvme,serial=huesosnvme,drive=nvme0"
    )
fi

win64_args=()
if [[ "${HUESOS_WIN64_SMOKE:-0}" == "1" ]]; then
    # Dedicated e1000e (8086:10D3) for the driver-host-win64 real-bridge
    # smoke; pci-manager's win64-smoke manifest claims it (exact match
    # outscores driver-host-eth's class match) in gated builds only.
    win64_args=(
        -netdev user,id=n1,net=10.0.5.0/24
        -device e1000e,netdev=n1
    )
fi

snd_args=()
if [[ "${HUESOS_NO_SND:-0}" != "1" ]] && qemu-system-x86_64 -device help 2>/dev/null | grep -q '"virtio-snd-pci"'; then
    snd_args=(
        -audiodev "none,id=snd0"
        -device "virtio-snd-pci,audiodev=snd0"
    )
fi

# Require stable markers for the full happy-path boot chain, from bootloader
# through the terminal shell. These checks catch stalled service launches.
# Ring-3 and kernel serial writes can interleave on SMP. Check ACPI validation
# with stable fragments; terminal readiness below replaces its splittable
# "[init] launched terminal" line as proof of successful startup.
#
# The PCI readiness pair is scenario-specific: the ECAM build reports mapped
# read-only windows, while the conformance-only forced-legacy build reports
# the CF8/CFC common subset. Requiring the ECAM strings in the legacy smoke
# made `qemu-pci-mediation` fail even though the legacy boot was healthy.
required=(
    '[HBI] Ed25519 signature verified (v2.2)'
    '[uACPI] validated ACPI table graph and MADT'
    '[uACPI] built immutable Ring-3 table archive v2'
    '[uACPI] derived bounded FADT SystemIO policy'
    '[acpi-manager] validated ACPI archive v'
    'physical mappings, snapshot'
    '[init] hello from ring3 userspace, via libcanvas'
    '[init] VMO read/write round-trip OK'
    '[init] channel IPC round-trip OK'
    '[init] monotonic clock OK'
    '[init] ProcessWait lifecycle smoke OK (32 blocked wakes)'
    '[init] ProcessWait repeated observation OK'
    '[init] waitset self-test OK'
    '[smoke-plugin] ctor'
    '[smoke-plugin] dtor'
    '[dyn-c-smoke] PASS'
    '[dyn-c-smoke] atexit OK'
    '[dyn-rust-smoke] PASS'
    '[dyn-rust-smoke] futex OK (compare, park+timeout, cross-thread wake)'
    '[dyn-rust-smoke] atexit OK'
    '[init] dynamic linking smoke OK'
    '[key-broker] kernel key moved; state=plain-only'
    '[init] delegated unique KeyBroker authority to DriverManager'
    '[driver-manager] received unique KeyBroker generation authority'
    '[driver-manager] BOOTFS hash manifest verified and mounted'
    '[driver-manager] launched DriverHost input-host'
    '[driver-host:input] started'
    '[driver-host:input] retained'
    '[driver-host:input] keyboard IRQ bound to Port'
    '[shutdown-broker] ready'
    '[acpi-manager] broker deny-by-default self-test OK'
    '[acpi-manager] AML namespace loaded (snapshot'
    '[acpi-manager] AML namespace initialized (snapshot'
    '[acpi-manager] published HPCI:'
    '[driver-manager] retained HPCI:'
    '[driver-manager] ACPI manager ready generation'
    '[driver-manager] ACPI namespace initialized generation'
    '[driver-manager] launched ring-3 PCI hotplug syscall-98 test'
    '[driver-manager] pci-hotplug-test: syscall=98 event=40 bytes bdf=00:00.0 status=ok'
    '[acpi-manager] published HIOM'
    '[driver-manager] retained HIOM:'
    '[driver-manager] forwarded HIOM IOMMU snapshot to PCI manager'
    '[driver-manager] forwarded HPCI root table to PCI manager'
    '[pci-manager] obs n1-iommu '
    '[pci-manager] accepted HPCI root table:'
    '[pci-manager] obs k1-l1 hotplug_queue=true nvme_reloc_fixed=true'
    '[driver-manager] PCI manager accepted HPCI root table:'
    '[pci-manager] published diagnostic PCI inventory:'
    '[pci-manager] obs d3-inventory '
    '[driver-manager] retained HPIN inventory VMO:'
    'config-writes=0'
    '[driver-manager] PCI diagnostic inventory published:'
    '[acpi-manager] pci-mediation self-test: write=denied'
    '[pci-manager] obs mediation op=write status=denied reason=policy'
    '[pci-manager] obs b4-write class=CommandControl bdf=00:00.0 offset=0x04 width=2'
    '[pci-manager] write-capable config authority ready:'
    'b4-policy=verified'
    '[driver-manager] PCI manager ready (write-capable config authority'
    '[acpi-manager] published HMCF'
    '[driver-manager] retained HMCF'
    '[acpi] config mint authority installed: snapshot'
    '[init] installed PciConfigMint capability (handle 8)'
    '[init] delegated unique PciConfigMint authority to DriverManager'
    '[driver-manager] received unique PciConfigMint authority'
)

case "$scenario" in
    ecam)
        required+=(
            '[driver-manager] PCI manager ready (read-only config authority'
            '[pci-manager] read-only config authority ready'
            'write-capable config capability(ies) for PCI manager'
            '[hsh] netctl + ping 10.0.2.2 OK'
        )
        ;;
    legacy)
        required+=(
            '[driver-manager] PCI manager ready (legacy CF8/CFC backend)'
            '[pci-manager] legacy CF8/CFC config reads ready'
        )
        ;;
esac

required+=(
    '[pci-manager] ready without root descriptors; fail-closed'
    '[driver-manager] PCI manager ready (no roots; fail-closed)'
    '[terminal] spawned /bin/hsh.elf'
    '[hsh] core language/cls/fn smoke OK'
    '[hsh] concurrent external pipeline OK'
    '[hsh] ls.elf pipe OK'
    '[hsh] pci.elf pipe OK'
    '[hsh] pci.elf -v HPIN+IOMMU OK'
    '[hsh] hxfs.elf status OK'
    '[hsh] fdisk.elf pipe OK'
    '[hsh] @caps(hxfs=ro) enforcement OK'
    '[hsh] @caps(hxfs=none,bootfs=none) enforcement OK'
    '[hsh] consecutive spawn stress OK (30 spawns)'
    '[hsh] post-stress query channel OK'
    '[hsh] ProcessTerminate smoke OK'
    '[hsh] Ctrl-C child kill smoke OK'
    '[hsh] capability-owned background job lifecycle OK'
    '[hsh] KOID job-control + 8-stage PeerClosed pipeline OK'
    '[hsh] ps live KOID table OK'
    '[hsh] fdisk gpt-init dry-run OK'
    '[hsh] fdisk gpt init/add/del/verify OK'
    '[hsh] huesos-std smoke OK'
    '[hsh] PE64 win-hello.exe OK'
    '[hsh] PE64 win-threads.exe OK'
    '[hsh] PE64 win-crt-smoke.exe OK'
    '[native-pe-smoke] ok backend=huesos-native abi=v1 syscalls=huesos'
    '[hsh] PE64 native-pe-smoke.exe OK'
    '[hsh] wlanctl scan + WPA2 connect OK'
    '[hsh] @caps(net=ro,wlan=ro) enforcement OK'
    '[hsh] btctl SSP + SDP + btsnoop OK'
    '[hsh] audioctl A2DP + HARB VMO aplay OK'
    '[hsh] @caps(btl=ro,audio=ro) enforcement OK'
    '[hsh] surf browser engine smoke OK'
    '[hsh] df usage OK'
    '[terminal] keyboard service online, starting /bin/hsh.elf session'
    '[init] FrameDraw duplicate self-check OK'
    '[init] stage selftest ok'
    '[init] stage summary ok selftest'
    '[init] stage summary ok terminal'
    '[init] boot stages complete:'
)

if [[ -n "${HUESOS_SMOKE_NVME:-}" ]]; then
    required+=(
        '[hxfs] service started'
        '[hsh] NVMe Identify model/serial plumbing OK'
        '[hsh] fdisk raw-hxfs list OK'
        '[hsh] fdisk raw-hxfs dry-run OK'
        '[hsh] fdisk raw-hxfs gpt-init guard OK'
    )
fi


boot_markers_complete() {
    local marker
    for marker in "${required[@]}"; do
        grep -Fq "$marker" "$log" || return 1
    done
    return 0
}

# Run QEMU in the background and poll the serial log. A healthy boot used
# to burn the entire budget even after every marker had printed (the guest
# never shuts down), which left the tightest matrix cells (debug, smp=8, on
# a loaded runner) no headroom for slow-boot variance: the marker they were
# killed waiting for was often the very next line (netctl + ping). Stop the
# guest as soon as the marker set is complete; the checks below still run
# against the final log, so the verdict is unchanged.
qemu-system-x86_64 \
    -machine q35 -cpu qemu64 -smp "$cpus" -m 512M \
    -bios third_party/ovmf/OVMF.fd -cdrom build/huesos.iso \
    "${nvme_args[@]}" \
    "${win64_args[@]}" \
    "${snd_args[@]}" \
    -netdev user,id=n0 \
    -device virtio-net-pci,netdev=n0,disable-legacy=off,disable-modern=on \
    -display none -serial "file:$log" \
    -no-reboot -no-shutdown &
qemu_pid=$!
smoke_deadline=$((SECONDS + timeout_seconds))
smoke_killed=0
while kill -0 "$qemu_pid" 2>/dev/null; do
    if boot_markers_complete; then
        smoke_killed=1
        break
    fi
    if (( SECONDS >= smoke_deadline )); then
        smoke_killed=1
        break
    fi
    sleep 1
done
if kill -0 "$qemu_pid" 2>/dev/null; then
    kill "$qemu_pid" 2>/dev/null || true
fi
status=0
wait "$qemu_pid" || status=$?

# QEMU exiting on its own is never healthy here (-no-reboot -no-shutdown
# and the guest has no shutdown path on the happy path). When the poll
# loop stopped the guest (budget spent or markers complete), `status` is
# our own SIGTERM and the marker checks below are the verdict.
if [[ "$smoke_killed" != 1 && "$status" != 0 ]]; then
    echo "QEMU exited unexpectedly with status $status" >&2
    annotate_verdict "QEMU exited unexpectedly with status $status"
    tail -200 "$log" >&2 || true
    exit 1
fi
if grep -q 'KERNEL PANIC' "$log"; then
    echo "kernel panic detected" >&2
    annotate_verdict "kernel panic detected"
    tail -200 "$log" >&2
    exit 1
fi
for marker in "${required[@]}"; do
    if ! grep -Fq "$marker" "$log"; then
        echo "missing boot marker: $marker" >&2
        annotate_verdict "missing boot marker: $marker"
        # FAILED lines pinpoint the failing leg even when it scrolled
        # out of the tail window (serial-log artifacts are not always
        # downloadable; the job log is the reliable channel).
        grep -n "FAILED" "$log" | tail -30 >&2 || true
        tail -200 "$log" >&2
        exit 1
    fi
done

# The stage markers above are the boot-progress model's own output: a
# stage that never settles, or a splash that stops driving the progress
# bar, no longer hides behind an otherwise green log. 'boot stages
# complete:' is matched without its verdict because a serial-only smoke
# legitimately reports 'degraded' (no framebuffer, no NVMe).

# Regressions that must NOT appear on the happy path. These messages
# indicate a subsystem the user-visible flow depends on failed silently
# — the historical bug shape where CI stayed green because we only
# checked positive early-boot markers.
regressions=(
    '[init] FrameDraw duplicate self-check FAILED:'
    '[init] FrameDraw duplicate for '
    '[driver-manager] input DriverHost did not become ready in time'
    '[driver-manager] keyboard service requested before ready'
    '[driver-manager] ACPI manager restart budget exhausted'
    '[driver-manager] malformed ACPI manager control message'
    '[driver-manager] HMCF rejected'
    '[driver-manager] HPCI rejected'
    '[driver-manager] HPCI consistency rejected'
    '[pci-manager] rejected HPCI root table'
    '[acpi] config mint authority disabled:'
    '[init] failed to install PciConfigMint capability'
    '[init] config mint authority transfer failed'
    '[driver-manager] duplicate PciConfigMint authority rejected'
    '[driver-manager] config capability mint rejected'
    '[driver-manager] config authority transfer failed'
    '[pci-manager] HMCF rejected'
    '[pci-manager] no firmware snapshot'
    '[pci-manager] read-only config authority map rejected'
    '[driver-manager] write config authority mint rejected'
    '[driver-manager] write config authority transfer failed'
    '[pci-manager] write upgrade rejected'
    '[pci-manager] write authority rejected'
    '[pci-manager] write-capable config authority map rejected'
    '[pci-manager] b4-policy negative check failed'
    '[pci-manager] b4-policy idempotent write failed'
    '[acpi-manager] PANIC'
    '[driver-manager] PCI manager restart budget exhausted'
    '[driver-manager] malformed PCI manager control message'
    '[pci-manager] PANIC'
    '[init] shutdown-broker: IoPort resource mint failed'
    '[init] shutdown-broker: PowerControl mint failed'
    '[terminal] failed to open keyboard service'
    '[init] waitset self-test FAILED'
    '[init] dynamic linking smoke FAILED'
    '[dyn-c-smoke] FAIL'
    '[dyn-rust-smoke] FAIL'
    '[init] stage selftest FAILED'
    '[init] stage terminal FAILED'
    '[init] stage shutdown-broker FAILED'
    '[init] stage storage FAILED'
)

# A scenario must not silently boot with the other backend's readiness
# markers: that would mean the nested userspace builds got out of sync with
# the kernel build knob.
case "$scenario" in
    ecam)
        regressions+=(
            '[driver-manager] PCI manager ready (legacy CF8/CFC backend)'
            '[pci-manager] legacy CF8/CFC config reads ready'
            '[pci-manager] obs backend=legacy-cf8-cfc'
        )
        ;;
    legacy)
        regressions+=(
            '[driver-manager] PCI manager ready (read-only config authority'
            '[pci-manager] read-only config authority ready'
            '[pci-manager] obs backend=ecam'
        )
        ;;
esac

for regression in "${regressions[@]}"; do
    if grep -Fq "$regression" "$log"; then
        echo "regression marker present: $regression" >&2
        annotate_verdict "regression marker present: $regression"
        tail -200 "$log" >&2
        exit 1
    fi
done

echo "QEMU smoke passed: profile=$profile smp=$cpus scenario=$scenario"
