# Orderly Shutdown and Hardware Power Transitions

HuesOS implements three related paths: graceful ACPI S5 power-off (`shutdown`
/ `poweroff`), graceful hardware reboot (`reboot`), and a capability-gated
software halt used as a conservative fallback. The ordinary interactive HuesOS
shell (`hsh`) owns these commands; running the standalone `/bin/poweroff.elf` or
`/bin/reboot.elf` from a subprocess is intentionally not an alternate authority
path.

## Command behavior

| `hsh` command | Result |
|---|---|
| `shutdown`, `poweroff` | Request ACPI S5 power-off after device/storage quiescing. If S5 data or the broker path is unavailable, fall back to an orderly software halt; physical power may remain on. |
| `reboot` | Flush storage and request a hardware reset. |
| `shutdown -r` | Alias for `reboot`. |

The 8042 command `0xFE` is a reset pulse, not a power-off command. HuesOS only
uses it as the last-resort hardware reboot fallback, never to implement
`shutdown`/`poweroff`.

## Power-off flow

1. `hsh` delegates the command through `terminal` to the init supervisor.
2. Init asks `driver-manager` to quiesce the system. The manager requests an
   HxFS checkpoint/flush and, for power-off, asks the isolated Ring-3
   `acpi-manager` to prepare ACPI S5 using uACPI. The S5 preparation evaluates
   `_PTS(5)` and `_SST(0)` and obtains the firmware's `\_S5_` sleep types.
   The quiesce operation is bounded; if storage or ACPI preparation cannot
   complete, the path proceeds with the available information rather than
   waiting forever.
3. Init forwards the S5 parameters to `shutdown-broker`, which owns a
   `PowerControl` resource and the narrowly scoped 8042 `IoPort` resource. The
   broker disables the PS/2 keyboard and mouse interfaces and invokes the
   capability-checked kernel power-transition syscall.
4. The kernel stops local timers, sends the shutdown-stop IPI to peer CPUs,
   and then programs the FADT sleep control / PM1 control registers for S5.
   On virtual machines only, standard hypervisor soft-off ports are a fallback
   when firmware S5 information is unavailable.

If firmware does not provide usable S5 information on bare metal, HuesOS
finishes the CPU halt but cannot remove power; use the physical power button.
The kernel does not guess sleep types or use emulator ports on bare metal.

## Reboot flow

`reboot` goes through the same `terminal` → init → driver-manager →
`shutdown-broker` chain. `driver-manager` requests an HxFS checkpoint/flush
before the transition. After PS/2 quiescing and the SMP stop sequence, the
kernel tries the firmware-advertised FADT `RESET_REG`, then the standard x86
PCH reset-control port `0xCF9`, then the legacy 8042 reset pulse `0xFE`. A
triple-fault reset is the final fallback if those writes return. These are
kernel hardware operations reachable only through the broker's `PowerControl`
capability.

## Authority and fallback

The interactive shell does not receive raw power-control authority. Init
forwards requests to the critical `shutdown-broker`; the broker receives a
`PowerControl` resource for transitions and an `IoPort` resource limited to
8042 quiescing. The kernel validates that capability at the syscall boundary.

If the broker is missing or cannot be reached, init retains the legacy
`SystemShutdown` fallback, restricted to the registered init process. That path
stops the CPUs and halts safely but does not promise ACPI S5 power-off. A
software halt is not evidence that the machine has physically powered down.

The normal transition sequence quiesces HxFS and stops other CPUs before the
final register writes. As with any OS shutdown, a failed device or filesystem
flush is logged and must not be mistaken for verified storage persistence.

## Verification

`scripts/ci-qemu-power-transition-smoke.sh` boots a release SMP image with an
NVMe-backed HxFS volume and without QEMU's `-no-reboot` or `-no-shutdown`
options. It types `reboot`, verifies that HuesOS flushes the volume and OVMF
starts a second boot, then types `poweroff` and requires QEMU to exit naturally
with status 0 after ACPI S5. The gate checks the transition and flush log
markers. The test is wired into `.github/workflows/hardening.yml`; a configured
workflow is not itself evidence that a particular commit's run passed.

Physical qualification: full ACPI S5 soft power-off is confirmed on bare
metal on the Infinix YL51A5 (AMI UEFI, tester `seee1313`, PR #322) — the
degraded-load path recovers `SLP_TYPa/b` from raw DSDT/SSDT AML
(`huesos-amlscan`, kernel `PM1a_CNT` fallback) and evaluates `_PTS(5)`/
`_SST(0)` unconditionally. Hardware `reboot` and the transitions on
additional firmware/platforms remain to be qualified per platform.
