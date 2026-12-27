# HIVE — Compiled Registry (`.hcr` v1)

Self-contained, zero-external-dependency cross-platform subtree mirroring `hsh/`.
Export standalone with:

```sh
git subtree split --prefix=hive -b hive-standalone
```

## Crates

| Crate | Target | Notes |
| --- | --- | --- |
| `hive-reader` | `#![no_std]`, zero alloc, `#![forbid(unsafe_code)]` | Single source of truth for `.hcr` v1 format constants, header/entry codecs, and bounds/overflow-checked zero-alloc `HiveImage` / `for_each_value`. Shared by HuesOS `bootux`, Win64 `advapi32`, and `hive-core`. |
| `hive-core` | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | In-tree RFC 7693 BLAKE2b-512, canonical length-prefixed Merkle root (dirs/caps/encrypted/values), real DAG commit graph (`parent_hash` may reference any earlier commit `< i`), `.hrl` & modified-JSON compilers with linear handle ownership checking, hardened line-protocol server (`MAX_LINE_BYTES = 16 KiB`, `\r`/`\n`/`\\` escaping, `END`-terminated `LOG`/`DIFF`, rollback on persist failure). |
| `hive-host` | `std` (Linux / macOS / BSD / Windows) | `hived` daemon and `hivectl` CLI: atomic persistence (temp `0600` + `sync_all` + `rename` + parent fsync), bounded line reader, owner-only `0600` Unix sockets, owner+SYSTEM SDDL DACL + non-deadlocking `PeekNamedPipe` Windows named pipes, and TCP listener. |

## Build & Test

```sh
cd hive
cargo test --workspace
cargo build --release
```

On Windows, override the Linux default target in `hive/.cargo/config.toml`:

```sh
cargo build --release --target x86_64-pc-windows-msvc
```

## CLI Quickstart

```sh
hivectl compile config.hrl -o config.hcr --timestamp 0
hivectl verify config.hcr
hivectl ls config.hcr /
hivectl get config.hcr /services/wlan/channel
hivectl set config.hcr /services/wlan/channel int=11
hivectl log config.hcr
hivectl rollback config.hcr <commit-hash>

hived --hive config.hcr --endpoint unix:///tmp/hived.sock
hived --hive config.hcr --endpoint tcp://127.0.0.1:7742 --create
```

## Security Notes

- Default builds have **zero external crate dependencies**.
- AES-256-GCM encryption for `Value::Encrypted` values is provided by `huesos-hive`'s optional `crypto` feature inside the HuesOS workspace.
- For full protocol details, see `docs/HIVE_FORMAT.md` and `docs/HIVE_TRANSPORT.md` in the parent repository.
