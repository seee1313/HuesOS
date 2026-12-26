# HIVE transports and the `hived` daemon

All semantics live in the transport-agnostic core
(`huesos_hive::server::RegistryServer`); transports only move lines.
The protocol is one request per line, one response per line:

```text
PING                          -> PONG hive/1
HEAD                          -> OK <commit-hex>
GET /services/wlan/ssid       -> OK string <value>   ERR not-found
SET /p str=HomeNet            -> OK <new-commit-hex>   (kind=value;
SET /p int=6 | bool=true | hex=.. | handle=.. | caps=..)
LS /services/wlan             -> OK ssid,channel,...
WATCH /services/wlan          -> OK watching   (then CHANGED <path> lines)
LOG                           -> OK <hex> <ts> <msg>   (one line per commit)
DIFF <hexA> <hexB>            -> OK <path> <old> -> <new>
ROLLBACK <hex>                -> OK <hex>
```

`SET`/`ROLLBACK` append a commit and persist the `.hcr` file before the
reply is sent.

## Transports

| Platform | Transport | Entry point |
|----------|-----------|-------------|
| HuesOS | bootstrap `Channel` (message-oriented); init spawns hived after key-broker, hands it the BOOTFS VMO (`bootfs-vmo`) so hived loads `services.hcr`, waits for `hived:ready`, probes `PING` | `crates/huesos-userspace/hived` (`cfg(target_os = "none")`) |
| Linux | Unix socket (`unix:///run/hived/hive.sock`, production) / TCP loopback (dev default `127.0.0.1:7717`) | same binary, `hived [file.hcr] [endpoint]` |
| Windows | Named Pipe (`pipe:\\.\pipe\hive`, message mode via `CreateNamedPipeW` in hived) / TCP loopback | same binary |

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

Offline inspection/mutation: `hivectl` (`tools/hivectl`).
