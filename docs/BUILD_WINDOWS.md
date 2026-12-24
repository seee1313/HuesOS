# Building HuesOS on Windows

**The officially recommended way to compile HuesOS on Windows is WSL2
with an Ubuntu or Debian distribution.** It is the path exercised by CI
end to end and the one used for every verified release image, including
the bare-metal ones. Native Windows compilation also exists and is
CI-proven, but it is best-effort: expect rough edges in the ISO chain and
use WSL2 whenever you can.

Two supported paths, in order of recommendation:

1. **WSL2 with Ubuntu/Debian (the official recommended way, fully
   exercised by CI):** the exact Linux flow from [BUILD.md](BUILD.md)
   inside an Ubuntu (or Debian) WSL distro. Everything — ISO, QEMU smoke
   gates, `make test` — works unchanged.
2. **Native Windows (PowerShell + Git Bash, best-effort):** the kernel,
   every embedded userspace service, and the PE32+ win64 runtime compile
   with the MSVC host toolchain and `clang`. Proven by the `windows-build`
   CI job on `windows-latest`. The ISO/QEMU steps run in Git Bash and are
   known to need occasional hand-holding (missing `binutils`/`ar`,
   `link.exe` temp-dir quirks — see Troubleshooting); `make test` and the
   CI gates still expect Linux (use WSL for those).

## Path 1: WSL2 — the official recommended way (Ubuntu/Debian, zero repo changes)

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
- Optional, for ISO and QEMU: **xorriso** and **QEMU** Windows builds, and
  GNU make if you want the `make` targets. The easiest source is **MSYS2**
  (https://www.msys2.org, or `winget install MSYS2.MSYS2`). Important:
  `pacman` is the **MSYS2** package manager — it does not exist in
  PowerShell or cmd even after MSYS2 is installed. Open the **MSYS2
  UCRT64** shell from the Start menu (a separate window) and run there:

  ```bash
  pacman -Syu                      # refresh the package database first
  pacman -S --needed xorriso make binutils
  pacman -S --needed mingw-w64-ucrt-x86_64-qemu   # QEMU, for the `run.sh` path
  ```

  `binutils` is not optional: the freestanding C objects (uACPI, Scudo,
  DoomGeneric) are archived with `ar`, and without it the build dies in
  `cc-rs` with `failed to find tool "ar": program not found`.

  If the `pacman -Syu` step asks to close the terminal, reopen MSYS2
  UCRT64 and repeat it. Do **not** add `C:\msys64\usr\bin` to the global
  Windows PATH (it shadows Git for Windows' own tools); instead append it
  inside Git Bash only when building an ISO or booting QEMU:

  ```bash
  export PATH="$PATH:/c/msys64/usr/bin:/c/msys64/ucrt64/bin"
  ```

### Build the kernel + userspace (PowerShell)

```powershell
git clone https://github.com/seee1313/HuesOS.git
cd HuesOS
cargo build -p huesos-boot -Z build-std=core,compiler_builtins,alloc -Z build-std-features=compiler-builtins-mem
```

This step does not need MSYS2, `pacman`, `xorriso`, or QEMU — only the four
prerequisites above. Those extra tools are required solely for the ISO and
QEMU steps below.

That single command compiles the kernel, every userspace service
(init, driver-manager, driver-host-ec, hsh, coreutils including
`ecctl`, ...), the `ld-huesos`/`ld-pe` loaders, and the PE32+ win64
runtime DLLs (`kernel32`, `msvcrt`, `ntdll`, `ucrtbase`, `advapi32`,
`bcrypt`, `ws2_32`, ...). The HBI verification key is optional at build
time (unset → unsigned dev image).

### Build a bootable ISO (Git Bash)

```bash
export PATH="$PATH:/c/msys64/usr/bin:/c/msys64/ucrt64/bin"   # xorriso from MSYS2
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
export PATH="$PATH:/c/msys64/usr/bin:/c/msys64/ucrt64/bin"   # qemu from MSYS2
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
- **`failed to find tool "ar": program not found`** in `cc-rs`: install
  `binutils` in the MSYS2 shell (`pacman -S --needed binutils`) and make
  sure `/c/msys64/usr/bin` is on `PATH` in the building shell — that is
  where `ar.exe` lands.
- **`LINK : fatal error LNK1104: cannot open file "C:\WINDOWS\lnk{...}.tmp"`**
  while linking a host tool (for example `hbi-gen`): the POSIX shell
  (Git Bash/MSYS2) hands native tools a POSIX `TMP` path that `link.exe`
  cannot use, so it falls back to `C:\WINDOWS` — which is not writable.
  The build scripts now fix this themselves (`scripts/win-tmp-env.sh`
  points `TMP`/`TEMP` at an existing Windows temp dir and passes the
  linker's own `/LTMPDIR` option on the command line). To fix an older
  checkout by hand in the building shell (Git Bash or MSYS2 UCRT64) run:

  ```bash
  mkdir -p /c/huestmp
  export TMP='C:\huestmp' TEMP='C:\huestmp'
  export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C link-arg=/LTMPDIR:C:\huestmp'
  ```
- **Long path errors**: enable Win32 long paths
  (`reg add HKLM\SYSTEM\CurrentControlSet\Control\FileSystem /v LongPathsEnabled /t REG_DWORD /d 1`)
  or clone to a short path such as `C:\huesos`.
- **A tool builds for the wrong target**: the host-tool scripts honour
  `HUESOS_HOST_TARGET` (e.g. `HUESOS_HOST_TARGET=x86_64-pc-windows-msvc`).
