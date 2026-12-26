# HIVE format (`.hcr` v1)

HIVE (HuesOS Compiled Registry) is the compiled registry/config/IPC-contract
format for HuesOS, Linux, and Windows. Sources are `.hrl`
([HIVE_HRL.md](HIVE_HRL.md)) or modified JSON; the compiled artifact is a
single `.hcr` file. One hive maps to one read-only `VMO` on HuesOS and is
read zero-heap by ring-3 drivers (`huesos-hive::HiveImage`).

Reference implementation: `crates/huesos-hive` (`format.rs`, `writer.rs`,
`reader.rs`, `commit.rs`). `tools/hive/make_hives.py` is an independent
Python implementation used to regenerate/check the shipped hives.

## File layout

```text
+------------------+ 0
| header (96 B)    |
+------------------+ 96
| commit table     | commit_count * 128 B
+------------------+
| snapshot 0       | (head snapshot described by its commit entry)
| snapshot 1       |
| ...              |
+------------------+
```

All integers are little-endian. All offsets inside a snapshot are relative
to the snapshot start.

### Header (96 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 8 | magic `HUESHCR1` |
| 8 | 4 | version (`1`) |
| 12 | 4 | flags (`FLAG_COMMIT_GRAPH`=2 always in v1; `FLAG_ENCRYPTED`=1 reserved) |
| 16 | 4 | header length (96) |
| 20 | 4 | node_count of HEAD snapshot |
| 24 | 4 | value_count of HEAD snapshot |
| 28 | 4 | commit_count |
| 32 | 4 | head_commit index |
| 36 | 4 | reserved (0) |
| 40 | 8 | generation (increments on commit/rollback) |
| 48 | 8 | HEAD commit timestamp (s) |
| 56 | 32 | HEAD Merkle root |
| 88 | 8 | reserved (0) |

### Commit table entry (128 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 32 | commit hash |
| 32 | 32 | parent hash (zeros for genesis) |
| 64 | 32 | Merkle root of the snapshot |
| 96 | 8 | timestamp (s) |
| 104 | 8 | snapshot offset (file-absolute) |
| 112 | 8 | snapshot length |
| 120 | 4 | node_count |
| 124 | 4 | value_count |

`hash = Blake2b-512("hive-commit-v1" || parent_hash || merkle_root ||
timestamp_le64 || snapshot)[..32]`. Readers must verify the full chain and
every Merkle root before trusting a file (`HiveFile::from_bytes` does;
malformed files fail closed).

### Snapshot

```text
[node table: node_count * 64 B][value table: value_count * 32 B][data pool]
```

Nodes are stored **breadth-first** (root = index 0, name `""`), so the
children of every node form one contiguous run `[first_child,
first_child + child_count)`. Values are grouped by owning node in node
order; a node's value run is `[first_value, next valued node's
first_value)` (or `value_count`).

Node entry (64 B): `key_hash:u64 (FNV-1a of name)`, `name_offset:u32`,
`name_len:u16`, `flags:u16` (`NODE_IS_DIR`=1, `NODE_ENCRYPTED`=2,
`NODE_HAS_CAPS`=4), `first_value:u32`, `first_child:u32`, `child_count:u32`,
`parent:u32`, `data_offset:u32`/`data_len:u32` (optional `@caps` blob),
padding.

Value entry (32 B): `name_offset:u32`, `name_len:u16`, `kind:u8`, `flags:u8`,
`data_offset:u32`, `data_len:u32`, `int_value:i64`, `key_hash:u64`.

Value kinds: `0` string (UTF-8), `1` int (`int_value`), `2` bool
(`int_value != 0`), `3` bytes, `4` handle ref (`Kind:id` string),
`5` `@caps(...)` annotation, `6` encrypted blob (`nonce||ct||tag`,
AES-256-GCM — see [HIVE_SECURITY_FUTURE.md](HIVE_SECURITY_FUTURE.md)).

### Paths

Paths are `/`-separated ( `\` also accepted on read). A path's last
component is a *value name on the parent node*; earlier components are
directory nodes. Example: `/services/wlan/ssid` = value `ssid` on node
`/services/wlan`.

### Merkle root

`Blake2b-512("hive-merkle-v1" || for each (path, value) sorted by path:
path || 0 || kind_name || 0 || payload || 0)[..32]`, where payload is the
string bytes, the i64 LE bytes, one bool byte, or the raw byte string.

## Versioning

Every `SET` appends a commit (full snapshot, copy-on-write by generation);
`HEAD` is an index. Rollback is O(1) (move HEAD). `hivectl log|diff|rollback`
and the `LOG`/`DIFF`/`ROLLBACK` daemon commands operate on the graph.
Commit messages are kept by the daemon in memory; the v1 binary format
stores hashes/timestamps only (see `commit.rs`).

## Shipped hives

| Source | Artifact | BOOTFS path | Consumer |
|--------|----------|-------------|----------|
| `hives/init.hrl` | `hives/init.hcr` | `/etc/init.hcr` | init (via `huesos-bootux::hive_config`) |
| `hives/services/services.hrl` | `hives/services/services.hcr` | `/etc/hives/services.hcr` | hived, wlan-service |
| `hives/drivers/drivers.hrl` | `hives/drivers/drivers.hcr` | `/manifests/drivers.hcr` | driver-manager (`hive_manifest`) |
| `hives/win64/win64.hrl` | `hives/win64/win64.hcr` | `/etc/hives/win64.hcr` + embedded in `advapi32.dll` | Win64 registry redirection |

Regenerate with `python3 tools/hive/make_hives.py` (byte-identical to
`hivectl compile --timestamp 0`) or with `hivectl compile`.
