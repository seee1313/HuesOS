# huesos-hxc-ffi — Cross-platform C99 ABI for HxC v1

Thin `cdylib` / `staticlib` wrapper around `crates/huesos-hxc` so C, C++, Python (`ctypes`), Go (`cgo`), and other languages can call HxC on Linux and Windows while keeping `crates/huesos-hxc` strictly `#![forbid(unsafe_code)]`.

## Build

### Linux (`.so` + `.a`)
```bash
cargo build --manifest-path tools/hxc-ffi/Cargo.toml --release --target x86_64-unknown-linux-gnu
```

### Windows (`.dll` + `.lib`)
```powershell
cargo build --manifest-path tools/hxc-ffi/Cargo.toml --release --target x86_64-pc-windows-msvc
```

Link with `-DHXC_STATIC` when consuming the static library on Windows.

## C99 smoke test (Linux)
```bash
gcc -O2 -Wall -Wextra -Itools/hxc-ffi/include tools/hxc-ffi/tests/smoke.c \
    tools/hxc-ffi/target/x86_64-unknown-linux-gnu/release/libhuesos_hxc_ffi.a \
    -lpthread -ldl -lm -o /tmp/hxc-c-smoke && /tmp/hxc-c-smoke
```
