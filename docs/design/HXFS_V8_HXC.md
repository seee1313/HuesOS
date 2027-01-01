# HxFS v8 and Hues Compression (`HxC`) v1

Status: **landed; the current format is HxFS v9 (`FORMAT_VERSION = 9`), which
carries every feature described here** (`FEATURE_INCOMPAT_V8_HXC_SEEK_DIR` and
`FEATURE_RO_COMPAT_CHECKSUM_TREE`). Prior `v8`, `v7`, and `v6` volumes mount
read-only and migrate explicitly via `tools/hxfs-migrate --commit`. See
[../HXFS_DESIGN.md](../HXFS_DESIGN.md) §40.

Supersedes the forward compression roadmap of
[ADR_ZSTD_BACKEND.md](ADR_ZSTD_BACKEND.md). `COMPRESSION_ZSTD = 2` remains
reserved and disabled so legacy volumes never silently mis-decode.

## 1. Why `HxC` replaces Zstd in HxFS

The three blockers recorded in `ADR_ZSTD_BACKEND.md` for linking `zstd` inside
`hxfs-service` were:

1. **No-heap constraint:** `zstd` allocates dynamic contexts/windows, whereas
   `hxfs-service` runs with bounded stack scratch (`BLOCK_SIZE + 512`).
2. **Decoder attack surface:** full Zstd state machines on unencrypted volumes
   carry disproportionate parser risk for a microkernel storage service.
3. **4 KiB single-block ceiling:** without structural pre-transforms, seekable
   multi-block units, or dictionaries, LZ77-only codecs plateau on tables and
   small metadata/config blocks.

**`HxC` (`crates/huesos-hxc`)** solves all three directly:

- `#![no_std]`, `#![forbid(unsafe_code)]`, **zero external dependencies**,
  **zero heap allocations**, zero `unwrap`/`expect`/`panic!` in library code;
- strict fail-closed framing: every frame header prefix (`0..12`) and payload
  (`16..`) is protected by CRC32C, exact `raw_len` is enforced, unknown DAG /
  backend / version / `dict_id` values fail closed, and incompressible blocks
  return `Err(HxcError::Incompressible)` (stored verbatim as `Plain` extents);
- combines three 2025–2026 compression techniques tuned for HxFS workloads:
  1. **OpenZL-inspired transform DAG (`dag.rs`)** — self-describing 1–2 stage
     reversible pre-transforms (`ByteShuffle4/8`, `Delta1/4/8`, `XorPrev4`)
     encoded in a single header byte (no bytecode VM, no dynamic graph);
  2. **TCA-TBE triple-bitmap tiles (`tbe.rs`)** — 64-lane `u16` tiles encoded
     with three `u64` bitmaps (`b0`, `b1`, `b2`), supporting `Dictionary`
     (top-7 `u16` values) and `DenseRange` (`base + code - 1`) modes with
     branch-free `popcount`-indexed escape lookup and a safe-Rust `nth_set_bit`
     helper (semantic equivalent of BMI1/BMI2 `TZCNT(PDEP(1 << n, mask))`);
  3. **ZXC-style block LZ + `PivCo` entropy + `SEK1` O(1) seek table
     (`zxc.rs`, `pivco.rs`)** — aligned `literals` and packed `u32` sequence
     streams `(lit_len: u8, match_code: u8, offset: u16)`, optional immutable
     `CompressionDict<'a>` pre-load, length-limited canonical Huffman (≤ 11
     bits, single-lookup 2048-entry stack decode table, `RLE1` uniform fast
     path), and `K = 64` seek groups for O(1) random access.

## 2. `HxC` v1 frame wire format

```text
0x00  u32  magic = 0x3143_5848 ("HXC1")
0x04  u8   version = 1
0x05  u8   dag (low nibble: first transform, high nibble: second transform)
0x06  u8   backend (1=PivCo, 2=Zxc, 3=ZxcPivCo, 4=Tbe, 5=TbePivCo)
0x07  u8   reserved (must be 0)
0x08  u16  dict_id (0 = none)
0x0A  u16  raw_len_minus_1 (encodes 1..=65536 bytes)
0x0C  u32  frame_crc32c (Castagnoli over bytes[0..12] || bytes[16..])
0x10  ..   payload
```

For two-stage entropy backends (`ZxcPivCo`, `TbePivCo`), the first two payload
bytes carry `inner_len: u16` (LE) so the intermediate stream length is strictly
bounded before running the inner decoder.

### `SEK1` seek table (multi-block extents)

```text
Header (16 bytes):
  0x00  u32  magic = 0x314B_4553 ("SEK1")
  0x04  u32  block_count
  0x08  u32  uncompressed_block_bytes
  0x0C  u32  body_crc32c (over group records)

Group record (264 bytes, covers K = 64 blocks):
  0x00  u64  anchor_offset (from start of payload region)
  0x08  u32[64]  on-disk compressed byte size per block
```

`seek_block_range(table, block_index)` resolves `(offset, size)` in **O(1)**
time (one group lookup + at most 63 integer additions), allowing random 4 KiB
reads inside 256 KiB..16 MiB compressed extents without decompressing preceding
blocks.

## 3. Measured `HxC` vs `LZ4` (`lz4_flex`) on 4 KiB HxFS blocks

Measured by `huesos_hxfs::compression::tests::hxc_roundtrips_and_beats_lz4_on_structured_blocks`
(strict round-trip verified on every case):

| Pattern (4096 B raw) | `LZ4` (`lz4_flex`) | `HxC` v1 (`huesos-hxc`) | Ratio vs raw | Notes |
| --- | ---: | ---: | ---: | --- |
| `zeros` (sparse metadata) | 27 B | **18 B** | 227.6× | `PivCo RLE1` |
| `u64_monotonic` (LBA / gen / ts) | 2056 B | **88 B** | 46.5× | `Delta8 -> ByteShuffle8` (**23.4× smaller than LZ4**) |
| `u16_sparse_tbe` (clustered tiles) | 661 B | **576 B** | 7.1× | `TCA-TBE` (`DenseRange`/`Dictionary`) |
| `config_text` (repeated ASCII) | **144 B** | 211 B | 19.4× | `Zxc` (fixed `u32` seq + 16 B framing overhead) |
| `random` (high entropy / encrypted) | 4096 B | **4096 B** | 1.0× | Early-exit fail-closed to `Plain` |

## 4. HxFS v8 target architecture (staged constants in `format.rs`)

Historical: at v8 design time the on-disk `FORMAT_VERSION` was `7`. The current
value is `9` (see [../HXFS_DESIGN.md](../HXFS_DESIGN.md) §40). The following
additive constants were reserved in `crates/huesos-hxfs/src/format.rs`:

- `V8_TARGET_FORMAT_VERSION = 8`
- `FEATURE_INCOMPAT_V8_HXC_SEEK_DIR = 1 << 9`
- `FEATURE_RO_COMPAT_CHECKSUM_TREE = 1 << 0`

Target v8 additions beyond `HxC` single-block extents:

1. **Multi-block compressed extents with `SEK1` seek tables:** group up to 64
   logical 4 KiB blocks (256 KiB compression unit) with an embedded/side `SEK1`
   table. This closes the 4 KiB ceiling noted in `ADR_ZSTD_BACKEND.md` while
   preserving O(1) random reads.
2. **Prefix-compressed directory leaves (front-coding + restart points):**
   sorted directory entries store `(shared_prefix_len: u8, suffix_len: u8,
   suffix_bytes, object_id: u64)` with full-name restart entries every 8
   records, keeping O(log n) binary search inside a 4 KiB leaf while roughly
   doubling directory density for hierarchical paths and packages.
3. **Optional plaintext data-checksum side tree (`FEATURE_RO_COMPAT_CHECKSUM_TREE`):**
   encrypted volumes already authenticate data blocks with AES-GCM; plaintext
   volumes currently rely on CRC32C only for metadata and compressed payloads.
   A RO-compat side tree stores per-extent CRC32C (or RapidHash/BLAKE3-128)
   checksums so `hxfs-scrub` detects silent bit-rot in uncompressed plaintext
   user data without breaking older read-only mounts.
4. **Per-volume / per-object `dict_id` immutable dictionary blocks:**
   a volume policy may point to an immutable 2–16 KiB dictionary object stored
   inside Hxblob or a policy-table block. Small 4 KiB config/log/Hive/JSON
   files reference `dict_id` in their `HxC` header, failing closed with
   `DictionaryMismatch` if the dictionary is missing or rotated.
5. **Additional 2025–2026 storage roadmap ideas for v8.x:**
   - **Inline tail-merging / small extents** (avoid burning a full 4 KiB block
     for files in `1025..=2048` bytes by packing tails into shared sub-block
     slabs);
   - **Folio-aligned multi-block decompression** (EROFS/Btrfs style: decode a
     contiguous multi-block unit directly into `page_cache` slots in one I/O);
   - **NVMe Write Streams / Flexible Data Placement (FDP) hints** (tag hot
     checkpoint/journal metadata vs cold compressed extents vs write-once
     Hxblob objects to cut SSD write amplification);
   - **ZNS (Zoned Namespaces) profile extension** (append-only journal/Hxblob
     zones recorded as a storage-profile descriptor without altering core trees);
   - **Fast content hashing option for Hxblob** (keep SHA-256 authoritative
     while permitting BLAKE3 Merkle verification for large package installs).

## 5. Tech-debt reconciliation (`docs/HXFS_DESIGN.md`)

| Item originally deferred in `HXFS_DESIGN.md` | Status | Where closed / tracked |
| --- | --- | --- |
| Full free-space reuse inside `hxfs-service` | **Closed** | `STORAGE_PRODUCTION_GATE.md` (quarantined reuse + gen-bound nonce) |
| Snapshot deletion reclaim via persistent refcounts | **Closed** | `STORAGE_PRODUCTION_GATE.md` (refcount barrier) |
| Full report-only scrub over every tree | **Closed** | `hxfs-scrub` / `scrub.rs` (on-target trace in gate doc) |
| Repair policy before destructive `fsck --repair` | **Closed** | `docs/design/HXFS_REPAIR_POLICY.md` (Class A/B/C) |
| Coherent writable mmap decision | **Closed (rejected)** | `docs/design/ADR_WRITABLE_MMAP.md` |
| No-heap Zstd backend selection | **Closed (superseded by `HxC`)** | `ADR_ZSTD_BACKEND.md` + `crates/huesos-hxc` |
| `hxfs-service` BlobView native operations | **Closed** | `STORAGE_PRODUCTION_GATE.md` (`blob-view-native-ok`) |
| DriverManager / Hxblob package resolver | **Closed** | `STORAGE_PRODUCTION_GATE.md` (`package-resolve-ok`) |
| TPM/bootloader KeyProvider integration | **Closed (optional HW profile)** | `VERIFIED_BOOT_TPM.md` (Mode 6 TPM-less verified) |
| Prefix compression for directory names | **Active (`HXPD` v1)** | `crates/huesos-hxfs/src/prefix_dirent.rs` + `FixedHxfsWriter` helpers |
| Data-checksum side tree for plaintext volumes | **Active (`HXCS` v1)** | `crates/huesos-hxfs/src/checksum_tree.rs` + `scrub::scrub_plaintext_checksum_leaf` (`FEATURE_RO_COMPAT_CHECKSUM_TREE`) |
| Multi-block compressed units + seek table | **Active (`SEK1` + `SeekTableView`)** | `crates/huesos-hxc/src/zxc.rs` + `compression::encode_hxc_seek_unit` |
| Inline tail-merging slab (1..=2048 B) | **Active (`HXTL` v1)** | `crates/huesos-hxfs/src/tail_slab.rs` + `FixedHxfsWriter` helpers |
| Folio-aligned `SEK1` decode into `FixedPageCache` | **Active (`v8.1` perf)** | `page_cache::decode_hxc_seek_unit_into_cache` |
| Fast BLAKE3-256 content hash for Hxblob (alongside SHA-256) | **Active (`v8.1` perf)** | `crates/huesos-hxfs/src/hxblob_fast_hash.rs` (zero-dep `no_std`) |
| NVMe 2.0 FDP / Write Streams placement hints | **Active (`v8.1` perf)** | `huesos_nvme::cmd::build::write_with_directive` + `io_policy::WriteHint::nvme_directive` |
| Cross-platform C99 ABI & bindings | **Active (`tools/hxc-ffi`)** | `hxc.h`, `.so/.a/.dll/.lib`, CMake, `pkg-config`, Python `ctypes`, SSE4.2 CRC32C |
| Multi-level tree rebalancing beyond root-leaf | **Active (`v8.1` no-heap)** | `crates/huesos-hxfs/src/btree.rs` (`BPlusTree`, iterative split/borrow/merge) |
| Cross-volume quota management ABI | **Protocol and dispatcher landed; no runtime caller yet** | `crates/huesos-hxfs/src/quota.rs` (`CrossVolumeQuotaPool`) + `huesos-hxfs-proto` (`dispatch_cross_volume_quota_frame`) |
| Multi-vendor real-hardware NVMe lab soak & v9 freeze | **Open release gate** | `STORAGE_PRODUCTION_GATE.md` |

## 6. Migration strategy (`v6 -> v7 -> v8 -> v9`)

- `v9` is the active writable on-disk format (`FORMAT_VERSION = 9`, `TYPE_SYSTEM_VERSION = 9`, `FEATURE_INCOMPAT_V9_MULTILEVEL_BTREE = 1 << 10`). It adds universal on-disk `BTIN` multi-level B+-tree internal nodes (`BLOCK_TYPE_BTREE_INTERNAL = 34`, `height >= 3`), BLAKE3-256 default Hxblob hashing, NVMe 2.0 FDP/Streams directive gating in `Controller::prepare_write_with_directive`, folio `SEK1` read-path decoding (`read_or_decode_hxc_seek_block`), and a zero-heap cross-volume quota frame dispatcher (`dispatch_cross_volume_quota_frame`, host-tested; no service caller yet).
- `v8` (`V8_LEGACY_FORMAT_VERSION = 8`), `v7` (`V7_LEGACY_FORMAT_VERSION = 7`, 96-byte Hxblob records), and `v6` (`LEGACY_FORMAT_VERSION = 6`, 92-byte Hxblob records) mount read-only with `LegacyReadOnly` on mutation and migrate explicitly via journaled `tools/hxfs-migrate --commit` (`migrate_legacy_to_v9` / `migrate_legacy_to_v8`; never implicit write-time upgrades).
- `tools/hxfs-migrate` supports `--check-v8-readiness` and
  `--compression-policy <id>:hxc:<min_bytes>`.
- CRC32C uses safe slicing-by-8 in `huesos-hxc` and `huesos-hxfs` (zero
  `unsafe`), plus runtime-detected `x86_64` SSE4.2 in `tools/hxc-ffi`.
