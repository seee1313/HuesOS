# hxc — Cross-platform Hues Compression CLI (Linux & Windows)

Standalone zero-dependency CLI wrapping `crates/huesos-hxc` (`#![no_std]`, `#![forbid(unsafe_code)]`) with a seekable, CRC32C-verified `HXCF` v1 container format.

## Build

### Linux
```bash
cargo build --manifest-path tools/hxc/Cargo.toml --release --target x86_64-unknown-linux-gnu
```

### Windows (MSVC or GNU)
```powershell
cargo build --manifest-path tools/hxc/Cargo.toml --release --target x86_64-pc-windows-msvc
# or
cargo build --manifest-path tools/hxc/Cargo.toml --release --target x86_64-pc-windows-gnu
```

> Note: pass `--target` when building inside the HuesOS repo so Cargo overrides the root `.cargo/config.toml` default (`x86_64-huesos.json`).

## Usage
```bash
hxc compress <input> <output> [--block-size N]
hxc decompress <input> <output>
hxc info <file>
hxc bench <file> [--block-size N]
```

## Tests
```bash
cargo test --manifest-path tools/hxc/Cargo.toml
```
