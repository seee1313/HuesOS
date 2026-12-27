# HIVE transports and the `hived` daemon

All semantics live in the transport-agnostic core
(`hive_core::server::RegistryServer`, re-exported via `huesos_hive::server`);
transports only move bounded UTF-8 lines (`MAX_LINE_BYTES = 16 KiB`).

Hardened framing rules:
- Raw `\r`, `\n`, or `\0` inside a request line is rejected (`ERR bad-request`).
- String, handle, and caps values escape `\`, `\n`, and `\r` as `\\`, `\n`, and `\r`.
- Multi-line responses (`LOG`, `DIFF`) always terminate with a literal `END` line.
- `WATCH` matches whole path boundaries (`/services/wlan` matches `/services/wlan` and `/services/wlan/x`, never `/services/wlan2`).
- Oversized requests return `ERR line-too-long` and drain safely without disconnecting.

```text
PING                          -> PONG hive/1
HEAD                          -> OK <commit-hex>
GET /services/wlan/ssid       -> OK str=<escaped>   | ERR not-found
SET /p str=HomeNet            -> OK <new-commit-hex>   (type=value: str|int|bool|bytes|handle|caps|enc)
LS /services/wlan             -> OK <name1> <name2> ...
WATCH /services/wlan          -> OK watching   (then CHANGED <path> <type>=<escaped>)
LOG                           -> OK *|- <hex> <ts> <parent8> <msg> ...  \nEND
DIFF <hexA> <hexB>            -> OK <path> <old> -> <new> ...           \nEND
ROLLBACK <hex>                -> OK <hex>
```

On host daemons (`hive-host::hived`), `SET`/`ROLLBACK` persist atomically
(sibling `0600` temp file + `sync_all` + `rename` + parent-dir `fsync`). If
persistence fails, the in-memory DAG is rolled back, queued notifications are
dropped, and the client receives `ERR persist-failed`. On HuesOS ring 3, the
BOOTFS-loaded hive is currently in-memory only (volatile across reboot) until
HxFS backing is wired.

## Transports

| Platform | Transport | Entry point |
|----------|-----------|-------------|
| HuesOS | bootstrap `Channel` (message-oriented, 4 KiB heap buffer); init spawns hived after key-broker, hands it the BOOTFS VMO (`bootfs-vmo`) so hived loads `services.hcr`, waits for `hived:ready`, probes `PING` | `crates/huesos-userspace/hived` (`cfg(target_os = "none")`) |
| Linux | Unix socket (`0600`, `unix:///run/hived/hive.sock`) / TCP loopback (`tcp://127.0.0.1:7717`) | `hive/crates/hive-host` (`hived`) / `crates/huesos-userspace/hived` |
| Windows | Named Pipe (`pipe:\\.\pipe\hive`, owner+SYSTEM SDDL DACL, non-deadlocking `PeekNamedPipe` loop) / TCP loopback | same binary |

Per-service client channels on HuesOS are handed out by init the same
way key-broker's manager channel is delegated (init → service
`write_handle`); drivers that only *read* a shipped hive use
`HiveImage` directly over the BOOTFS `VMO` with no daemon round-trip
(driver-manager and wlan-service do exactly this today).

## Shipped wiring (Big Bang migration, hard cutover complete)

- **init** reads `/etc/init.hcr` (`huesos-bootux::hive_config`,
  no-alloc walker) — the only shipped boot configuration:
  `init.conf` is neither shipped in BOOTFS nor read. Kernel cmdline
  still wins over the hive. Init also reads the service registry in
  `/etc/hives/services.hcr` (same walker, `for_each_hive_value`) and
  skips launching any init-launched service declared
  `critical=false` (key-broker, hived, driver-manager, terminal,
  shutdown-broker), and mints input-host resource grants from
  `/manifests/drivers.hcr` instead of a text manifest.
- **driver-manager** loads driver manifests only from
  `/manifests/drivers.hcr` (`hive_manifest`); `/manifests/*.hdriver`
  files are neither shipped nor parsed any more. All four manifests
  (input-host, driver-host-nvme, xhci, shutdown-broker) live in
  `hives/drivers/drivers.hrl`; the BOOTFS sha256 manifest trusts
  `drivers.hcr` in their place.
- **wlan-service** reads its regulatory domain from
  `/etc/hives/services.hcr` at startup and mirrors profile *metadata*
  (ssid/security/autoconnect) into `/etc/wlan/profiles.hcr` on every
  save. PMKs deliberately stay only in the `HWLP0001` store — see
  [HIVE_SECURITY_FUTURE.md](HIVE_SECURITY_FUTURE.md).
- **btl-service** mirrors link-key *metadata* (count/version only, no
  key material or fingerprints) into `/etc/btl/link_keys.hcr` after
  every successful save of its `link_keys.bin` store.
- **advapi32** (Win64) resolves `RegOpenKeyEx*`/`RegQueryValueEx*`
  against the embedded `win64.hcr`; create/set return
  `ERROR_ACCESS_DENIED`. See `hives/win64/win64.hrl`.
- **hived** is built by `huesos-kernel/build.rs` into init
  (`HUESOS_HIVED_PATH`) and launched at boot.

Offline inspection/mutation: standalone zero-dependency `hivectl`
(`hive/crates/hive-host/src/bin/hivectl.rs`, syntax
`compile <in> -o <out> [--timestamp <n>]`) or the HuesOS workspace wrapper
(`tools/hivectl`, which adds optional `--key <64-hex>` AES-256-GCM encryption
via `huesos-hive`'s `crypto` feature).
