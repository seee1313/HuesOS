# `hsh` — Capability-First Structured Shell for Linux & HuesOS

`hsh` is a portable, zero-bloat systems shell combining four ideas that belong together:

1. **Plan 9 `rc` predictability** — clean quoting with **no implicit POSIX `$var` word-splitting** (`rm $file` removes `"my notes.txt"` as one path, never two).
2. **Rust-style structured control flow** — `let`, `if ... { ... } else { ... }`, `for x in ... { ... }`, `fn name(args) { ... }`.
3. **Nushell-inspired structured `Table` pipelines** — native tabular `ls`, `ps`, `env`, `caps` plus zero-dependency converters (`from-json`, `from-tsv`, `from-csv`, `from-cols`, `to-json`, `to-tsv`, `to-csv`) feeding `where`, `select`, `sort`, `head`, `tail`, `count`, and `grep` alongside zero-copy OS byte-stream pipes.
4. **First-class `@caps(...)` capability attenuation** — identical capability syntax across **HuesOS** (kernel capability handles) and **Linux** (unprivileged **Landlock LSM + Seccomp-BPF**, strictly **fail-closed**).

---

## Install & Run on Linux

`hsh/` is a self-contained Rust workspace with **zero external crates.io dependencies** and **zero HuesOS kernel dependencies**:

```bash
# Install `hsh` into ~/.cargo/bin on any Linux x86_64 or aarch64 system:
cargo install --path hsh/crates/hsh-linux

# Or build & test directly from inside `hsh/`:
cd hsh
cargo test --workspace
cargo run -p hsh-linux
```

Check live kernel sandboxing support at any time:

```bash
hsh --caps-info
```

Because `hsh/` is completely self-contained, it can also be mirrored or extracted into a standalone repository at any time with a single command:

```bash
git subtree split --prefix=hsh -b hsh-standalone
```

---

## `@caps(...)` Capability Model (Linux vs HuesOS)

Every command or pipeline stage can be prefixed with `@caps(...)`. Omitted capability classes default to least privilege (`fs=none, bootfs=ro, net=none, wlan=none, btl=none, audio=none, fb=none, block=none`).

| Attribute | Values | Linux Enforcement (`hsh-linux`) | HuesOS Enforcement (`hsh.elf`) |
| --- | --- | --- | --- |
| `fs` *(alias `hxfs`)* | `none \| ro \| rw` | **Landlock LSM** (`/*` read-only / read-write excluding raw `/dev`) | Root `HxFS` directory capability (`NONE` / `READ` / `ALL`) |
| `dir` | `/path:ro \| /path:rw` | **Landlock LSM** `path_beneath` rule on `/path` (fail-closed if missing) | Scoped `HxFS` subdirectory capability handle |
| `bootfs` *(alias `sys`)* | `none \| ro` | **Landlock LSM** read+exec on `/usr`, `/bin`, `/lib*`, `/etc/ld.so*`, `/nix/store` | `BOOTFS` VMO handle (`PA_BOOTFS_VMO`) |
| `net` | `none \| ro \| rw` | **Seccomp-BPF** (`AF_INET`/`AF_INET6`/`AF_PACKET`/`AF_NETLINK` + `listen`/`accept`) | `net-service` IPC channel (`none` / `open:net:ro` / `open:net`) |
| `wlan` | `none \| ro \| admin` | **Seccomp-BPF** (`AF_NETLINK` `NETLINK_GENERIC` `nl80211` + `AF_PACKET`) | `wlan-service` capability channel |
| `btl` | `none \| ro \| admin` | **Seccomp-BPF** (`AF_BLUETOOTH`) | `bt-service` capability channel |
| `audio` | `none \| ro \| rw` | **Landlock LSM** on `/dev/snd` + `$XDG_RUNTIME_DIR/{pipewire-0,pulse}` + `IOCTL_DEV` | `audio-service` capability channel |
| `fb` | `none \| rw` | **Landlock LSM** on `/dev/dri`, `/dev/fb0`, Wayland & X11 sockets | Framebuffer / compositor capability |
| `block` | `none \| ro \| rw` | **Landlock LSM** on `/dev/{nvme*,sd*,vd*,mmcblk*,loop*,dm-*}` | Raw NVMe block channel |

### Fail-Closed Guarantee

`hsh-linux` **never** falls back to running a `@caps(...)` command unsandboxed. If the host kernel lacks Landlock LSM when filesystem/device attenuation is requested, if a granted `dir=/path` does not exist, or if `PR_SET_NO_NEW_PRIVS` / Landlock / Seccomp-BPF fails in `pre_exec`, `hsh` aborts execution before `execve` with exit status `126`.

---

## Examples

```sh
# 1. Run an untrusted build tool with read-only source access, write access ONLY to ./dist, and zero network:
@caps(fs=none, dir=./dist:rw, net=none) ./scripts/package-artifact.sh

# 2. Query structured Linux process & filesystem tables natively:
ls | where size > 4096 | sort -desc size | head 10
ps | where rss_kib > 50000 | select pid name rss_kib | sort -desc rss_kib

# 3. Convert JSON / CSV / classic UNIX column output into structured tables:
cat Cargo.Metadata.json | from-json | select name version
df -h | from-cols | where Use% ~= 8 | select Filesystem Size Avail Mounted

# 4. Per-stage sandboxed OS streaming pipeline:
@caps(fs=ro, net=none) tar -cf - ./crates | @caps(fs=none, dir=/tmp:rw, net=none) gzip -c > /tmp/crates.tar.gz
```

---

## Crate Layout

- `hsh/crates/hsh-core` — `#![no_std]`, `#![forbid(unsafe_code)]` lexer, parser, AST, `@caps(...)` specification, structured `Value::Table` engine, JSON/CSV/TSV/column converters, and evaluator. Shared directly by both `hsh-linux` and HuesOS's `crates/huesos-hsh`.
- `hsh/crates/hsh-linux` — Zero-dependency Linux binary (`hsh`) implementing Landlock + Seccomp-BPF sandboxing (`sandbox.rs`), concurrent OS pipelines & job control (`host.rs`), structured `/proc` & filesystem builtins (`builtins.rs`), and the Fish-style raw-mode TTY editor (`tty.rs`).
