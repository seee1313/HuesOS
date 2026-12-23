# Building HuesOS on Windows

HuesOS builds from Linux and Windows. Two supported paths:

1. **WSL2 (recommended, fully exercised by CI):** the exact Linux flow from
   [BUILD.md](BUILD.md) inside an Ubuntu WSL distro. Everything — ISO,
   QEMU smoke gates, `make test` — works unchanged.
2. **Native Windows (PowerShell + Git Bash):** the kernel, every embedded
   userspace service, and the PE32+ win64 runtime compile with the MSVC
   host toolchain and `clang`. Proven by the `windows-build` CI job on
   `windows-latest`. The ISO/QEMU steps run in Git Bash; `make test` and
   the CI gates still expect Linux (use WSL for those).

## Path 1: WSL2 (works today, zero repo changes)

In PowerShell (admin):

```powershell
wsl --install -d Ubuntu
```

Reboot if asked, then inside the Ubuntu shell:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/seee1313/HuesOS.git
cd HuesOS
bash scripts/restore-dev-env.sh     # rustup toolchain, qemu, xorriso, mtools, gcc
source "$HOME/.cargo/env"
make run                            # build + ISO + boot in QEMU (TCG, no KVM needed)
```

`make iso` alone produces `build/huesos.iso`; `make run PROFILE=release`
builds the release kernel. The QEMU invocation in `scripts/run.sh` is pure
TCG (no `-enable-kvm`), so it boots fine inside WSL2 without nested
virtualization.

## Path 2: native Windows

### Prerequisites

- **rustup** (https://rustup.rs) — the pinned `nightly-2026-03-01` toolchain
  and its components are fetched automatically by `rust-toolchain.toml`.
- **Visual Studio Build Tools** with the "Desktop development with C++"
  workload — MSVC host linker for build scripts.
- **LLVM** so `clang`/`clang++` are on `PATH` (https://releases.llvm.org or
  `winget install LLVM.LLVM`). The freestanding C/C++ objects (DoomGeneric,
  Scudo allocator, uACPI) are ELF for the HuesOS target; `gcc`/`g++` on
  Windows only emit COFF, so the build uses `clang`/`clang++` with an
  explicit `--target=x86_64-unknown-none-elf` there.
- **Git for Windows** (https://gitforwindows.org) — provides `bash`,
  `openssl`, `b2sum`, and the GNU coreutils the ISO scripts need. Run the
  shell steps below in **Git Bash**.
- Optional, for ISO and QEMU: **xorriso** and **QEMU** Windows builds
  (MSYS2 `pacman -S xorriso qemu`, or the standalone Windows ports), and
  GNU make (`pacman -S make`) if you want the `make` targets.

### Build the kernel + userspace (PowerShell)

```powershell
git clone https://github.com/seee1313/HuesOS.git
cd HuesOS
cargo build -p huesos-boot -Z build-std=core,compiler_builtins,alloc -Z build-std-features=compiler-builtins-mem
```

That single command compiles the kernel, every userspace service
(init, driver-manager, driver-host-ec, hsh, coreutils including
`ecctl`, ...), the `ld-huesos`/`ld-pe` loaders, and the PE32+ win64
runtime DLLs (`kernel32`, `msvcrt`, `ntdll`, `ucrtbase`, `advapi32`,
`bcrypt`, `ws2_32`, ...). The HBI verification key is optional at build
time (unset → unsigned dev image).

### Build a bootable ISO (Git Bash)

```bash
cd /c/path/to/HuesOS
bash scripts/ensure-hbi-signing-key.sh    # Ed25519 dev key via openssl
export HUESOS_HBI_VERIFY_KEY_HEX=$(cat build/hbi-verify-key.hex)
cargo build -p huesos-boot -Z build-std=core,compiler_builtins,alloc \
    -Z build-std-features=compiler-builtins-mem
bash scripts/mkiso.sh debug               # -> build/huesos.iso (needs xorriso)
```

`scripts/mkhbi.sh` now builds its `hbi-gen` host tool for the machine it
runs on (`rustc -vV`), not a pinned Linux triple, so the ISO chain works
from Git Bash on Windows.

### Boot in QEMU (Git Bash, no mtools needed)

```bash
HUESOS_NO_NVME=1 bash scripts/run.sh debug
```

`HUESOS_NO_NVME=1` skips the NVMe disk image (its builder wants `mtools`,
which Git Bash does not ship). For a real USB stick, write
`build/huesos.iso` with Rufus (DD mode) and boot the laptop — see the
EC notes in [EC_INFINIX_YL51A5.md](EC_INFINIX_YL51A5.md) for what to run
once HuesOS is up (`ecctl id`, `ecctl dump`, `ecctl fan <duty>`).

### PE32+ subsystem development

HuesOS runs Windows-style PE32+ binaries through `ld-pe` and its own
win64 runtime (`crates/huesos-userspace/win64-runtime/`). Both halves
build natively on Windows: the runtime DLLs are `cargo` custom-target
builds (`x86_64-huesos-pe64.json` → `rust-lld`/`lld-link`), and test
programs built with real MSVC or mingw load in HuesOS the same way the
bundled `win-hello`/`win-threads`/`win-bench`/`win-crt-smoke` apps do.

### What still wants Linux / WSL

- `make test` and the host test suite (`scripts/test-host.sh` pins
  `x86_64-unknown-linux-gnu`).
- The CI gates under `scripts/ci-*.sh` (QEMU smoke/soak, sanitizers).
- `make build-test` (`--features boot-selftest`): the C smoke plugin and
  `dyn-c-smoke` objects still compile with `gcc` there.

Use WSL2 for those; the kernel and ISO flow above does not need them.

## Troubleshooting

- **`clang` not found** while building the doom port: install LLVM and
  put it on `PATH`; `clang --version` must work in the same shell.
- **link.exe / MSVC not found**: install VS Build Tools with the C++
  workload and run from a "Developer PowerShell" if the shell predates it.
- **`xorriso: command not found`**: install it in MSYS2 or build the ISO
  in WSL2 from the same checkout and write it with Rufus.
- **Long path errors**: enable Win32 long paths
  (`reg add HKLM\SYSTEM\CurrentControlSet\Control\FileSystem /v LongPathsEnabled /t REG_DWORD /d 1`)
  or clone to a short path such as `C:\huesos`.
- **A tool builds for the wrong target**: the host-tool scripts honour
  `HUESOS_HOST_TARGET` (e.g. `HUESOS_HOST_TARGET=x86_64-pc-windows-msvc`).
