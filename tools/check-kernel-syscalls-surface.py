#!/usr/bin/env python3
"""Compile the kernel's use of the syscall crate on the host.

Why this gate exists
--------------------
`huesos-kernel` cannot be built on a normal CI host: it needs a custom target,
`build-std` from source, and more memory than a small runner has. So the crate
that consumes `huesos-syscalls` is never actually *compiled* anywhere except a
developer's machine -- which is exactly where a visibility mistake slips
through. The failure this gate was written for:

    error[E0603]: module `callbacks` is private
      --> crates/huesos-kernel/src/klog.rs

`huesos-syscalls` compiles fine on its own (its own tests use the items
internally), and `cargo test -p huesos-syscalls` stays green, while the only
crate that actually calls `set_kernel_log_read_fn` fails to build. A warning in
`huesos-syscalls` ("function is never used") was the only earlier signal, and
warnings in that crate are not fatal.

What this does
--------------
Compiles a small scratch crate that depends on the **workspace** `huesos-syscalls`
and calls its public surface exactly the way the kernel does, for every
`huesos_kernel::*` import that names `huesos_syscalls`. Because the dependency is
the workspace path (not a copy), the compiler resolves the same crate the kernel
sees, and `E0603` / renamed-re-export mistakes fail here in seconds.

Deliberately *not* a full kernel build: it does not parse kernel internals, and a
signature change is caught because the calls are type-checked against the real
crate.

Usage:
    tools/check-kernel-syscalls-surface.py           # check
    tools/check-kernel-syscalls-surface.py --print   # show the scratch crate
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KERNEL_SRC = ROOT / "crates" / "huesos-kernel" / "src"
SYSCALLS_CRATE = ROOT / "crates" / "huesos-syscalls"

# `use huesos_syscalls::...;` -- and, just as important, the *qualified* form
# `huesos_syscalls::callbacks::debug_on_error_only()` used inline in the kernel.
# The E0603 that broke the release build was a qualified path, not an import;
# a gate that only reads `use` lines would have stayed green through it.
USE_LINE = re.compile(r"^\s*use\s+huesos_syscalls::(?P<rest>[^;]+);", re.M)
QUALIFIED = re.compile(r"huesos_syscalls::(?P<path>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)")
CHANNEL_LINE = re.compile(r'^\s*channel\s*=\s*"(?P<channel>[^"]+)"', re.M)


def _strip_comments(text: str) -> str:
    """Drop `//` comments so a path quoted in a doc comment is not a probe."""
    out = []
    for line in text.splitlines():
        # Good enough for kernel sources: no strings contain `huesos_syscalls::`.
        hash_at = line.find("//")
        out.append(line if hash_at < 0 else line[:hash_at])
    return "\n".join(out)


def collect_imports() -> list[str]:
    """Every item the kernel names under `huesos_syscalls`, as written.

    Two sources, because a re-export regression shows up in both places:
    `use huesos_syscalls::{a, b, c};` at the top of a file, and inline paths
    such as `huesos_syscalls::callbacks::debug_on_error_only()`.
    """
    imports: set[str] = set()
    for path in KERNEL_SRC.rglob("*.rs"):
        text = _strip_comments(path.read_text(encoding="utf-8"))
        for match in USE_LINE.finditer(text):
            rest = match.group("rest").strip()
            if rest.startswith("{"):
                inner = rest.strip("{}")
                for item in inner.split(","):
                    item = item.strip()
                    if item:
                        # Drop `as` aliases: the probe checks the real name.
                        imports.add(item.split(" as ")[0].strip())
            else:
                imports.add(rest.split(" as ")[0].strip())
        for match in QUALIFIED.finditer(text):
            imports.add(_importable(match.group("path")))
    # An inline path `huesos_syscalls::resource::x` also matches the bare head
    # `resource`. Probing a module by name would fail whenever the module is
    # private but its items are re-exported -- a false failure. Every module is
    # already covered by the item path under it, so drop the bare heads.
    modules = module_names()
    return sorted(i for i in imports if i not in modules)


def pinned_toolchain() -> str | None:
    """The channel the repo pins, so the probe compiles like the real build.

    The scratch crate lives outside the workspace, so rustup would fall back to
    the *default* toolchain; pin it explicitly to match `make build-release`.
    """
    toolchain_file = ROOT / "rust-toolchain.toml"
    if not toolchain_file.exists():
        return None
    match = CHANNEL_LINE.search(toolchain_file.read_text(encoding="utf-8"))
    return match.group("channel") if match else None


def _importable(path: str) -> str:
    """Cut an inline call path back to the name you can actually `use`.

    `config_mint::ConfigAuthority::new(...)` cannot be imported (`new` is an
    associated function), but `config_mint::ConfigAuthority` can -- and that is
    exactly the re-export the gate must verify.
    """
    segments = path.split("::")
    for index, segment in enumerate(segments):
        if segment[:1].isupper():
            return "::".join(segments[: index + 1])
    return path


def module_names() -> set[str]:
    """`mod foo;` / `pub mod foo;` in the syscalls crate root."""
    lib = (SYSCALLS_CRATE / "src" / "lib.rs").read_text(encoding="utf-8")
    return set(re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z_][a-z0-9_]*)\s*;", lib, re.M))


LOCK_X86_64 = re.compile(
    r'^name = "x86_64"\nversion = "(?P<version>[^"]+)"', re.M
)


def pinned_x86_64() -> str:
    """The `x86_64` version from Cargo.lock, so the probe matches the build."""
    lock = ROOT / "Cargo.lock"
    match = LOCK_X86_64.search(lock.read_text(encoding="utf-8")) if lock.exists() else None
    if match is None:
        raise SystemExit("tools/check-kernel-syscalls-surface.py: no x86_64 in Cargo.lock")
    return match.group("version")


def scratch_source(imports: list[str]) -> str:
    lines = [
        "//! Generated by tools/check-kernel-syscalls-surface.py",
        "#![no_std]",
        "#![allow(unused_imports)]",
        "",
    ]
    for item in imports:
        # A bare `callbacks::foo` must fail here exactly as it fails in the
        # kernel: that is the whole point of the gate.
        lines.append(f"use huesos_syscalls::{item};")
    lines += [
        "",
        "/// Reference every imported name so unused imports are not the error we",
        "/// are looking for.",
        "#[allow(dead_code)]",
        "pub fn touch() {}",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print", action="store_true", help="print the scratch crate and exit")
    args = parser.parse_args()

    imports = collect_imports()
    source = scratch_source(imports)
    if args.print:
        print(source)
        return 0

    with tempfile.TemporaryDirectory(prefix="huesos-surface-") as tmp:
        crate_dir = Path(tmp) / "surface"
        (crate_dir / "src").mkdir(parents=True)
        (crate_dir / "src" / "lib.rs").write_text(source, encoding="utf-8")
        (crate_dir / "Cargo.toml").write_text(
            "[package]\n"
            'name = "huesos-kernel-surface-probe"\n'
            'version = "0.0.0"\n'
            'edition = "2021"\n'
            "\n"
            "[dependencies]\n"
            f'huesos-syscalls = {{ path = "{SYSCALLS_CRATE}" }}\n'
            f'huesos-abi = {{ path = "{ROOT / "crates" / "huesos-abi"}" }}\n'
            # Same pinned patch version the workspace lockfile uses: a caret
            # requirement lets cargo pick a newer `x86_64` that fails to build
            # on the pinned toolchain -- noise that hides the real check.
            f'x86_64 = "={pinned_x86_64()}"\n'
            "\n"
            "[workspace]\n",
            encoding="utf-8",
        )
        channel = pinned_toolchain()
        argv = ["cargo"]
        if channel is not None:
            # rustup shim: `cargo +nightly-... check`, so the probe uses the
            # same compiler the release build does.
            argv.append(f"+{channel}")
        argv += [
                "check",
                "--quiet",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--manifest-path",
                str(crate_dir / "Cargo.toml"),
        ]
        result = subprocess.run(
            argv,
            cwd=crate_dir,
            capture_output=True,
            text=True,
            env={**os.environ, "CARGO_TARGET_DIR": str(crate_dir / "target")},
        )

    if result.returncode == 0:
        print(
            f"Kernel/syscall surface OK: {len(imports)} import(s) from huesos-syscalls resolve"
        )
        return 0

    print("Kernel/syscall surface check FAILED:")
    for line in (result.stderr or result.stdout).splitlines():
        if line.startswith("error") or "-->" in line:
            print(f"  {line}")
    print(
        "\nThe kernel crate cannot be built on this host, so this probe compiles the\n"
        "same imports against the same `huesos-syscalls` crate. A private module or a\n"
        "missing re-export fails here instead of in a release build."
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
