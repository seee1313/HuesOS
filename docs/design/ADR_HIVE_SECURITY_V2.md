# ADR: HIVE Security v2 — signed commit graph, DEK wrapping, sequenced nonces

**Status:** accepted — library primitives landed in `hive/` + `huesos-hive`;
live `hived`/`key-broker` wiring and asymmetric sealing are follow-ups.
**Date:** 2027-01-02
**Scope:** `.hcr` format (additive, flag-gated), `huesos-hive::security`,
`huesos-decoder-fuzz` hive harness, docs.

## Context

`docs/HIVE_SECURITY_FUTURE.md` lists the v1 gaps: no provenance for commits
(only unkeyed BLAKE2b hashes), no per-directory key hierarchy, deterministic
nonces that leak equality across writes, and no recipient sealing. This ADR
records the decisions behind the v2 primitives that close the first three.

## Decisions

### D1 — Signatures live in a trailing section, gated by a header flag

The 128-byte v1 commit entry is fully allocated, and a hive must travel as a
single file/VMO (no sidecar). Therefore: when header flag
`FLAG_SIGNED_COMMITS` (`1 << 2`) is set, the file carries a trailing section of
exactly `commit_count * 72` bytes after the last snapshot. One entry is
`key_id: u64 LE || signature: [u8; 64]`.

- Unsigned images stay **byte-identical** to the historical v1 layout; old
  writers never set the bit, and old readers tolerated trailing bytes, so
  signed images remain readable by v1 readers (they ignore the section).
- `hive-reader` locates and bounds-checks the section zero-alloc
  (`locate_signature_section`, `HiveImage::signature_section/commit_sig`);
  `hive-core` carries signatures as opaque bytes (`HiveFile::signatures`,
  `attach_signatures`, `clear_signatures`). The `hive/` subtree stays
  zero-dependency and subtree-split safe.
- The section must begin after the highest snapshot end in the commit table;
  truncation, count mismatch, or overlap fail closed (`CorruptGraph` /
  `OutOfBounds`).

### D2 — Signed message binds the key id and the commit hash

`hive-commit-sig-v1 || key_id_le || commit.hash` (58 bytes). The `key_id` is
a signer-chosen tag recorded beside each signature; the verifier maps it to a
public key, which gives key rotation without a format change. Because the tag
is inside the signed message, re-binding a signature to another key id
invalidates it. Every commit is signed (genesis included); verification is
strict (`verify_strict`) and stops at the first bad commit, reporting its
index (`ChainReport { total, verified, failed_at }`).

### D3 — Signature lifecycle invariant

Attached signatures describe **exactly** the commit list they were attached
to. `attach_signatures` rejects a length mismatch; `commit()` and
`restore_checkpoint()` clear the section (the list changed); `rollback()`
keeps it (only `HEAD` moved); `to_bytes` emits the section only when the
lengths match. Rule of thumb: **sign at persist time, verify at load time.**

### D4 — HKDF-SHA256 hierarchy, no new dependencies

All derivations use `hkdf 0.12` + `sha2 0.10`, already in `Cargo.lock` via
`huesos-tls`/`huesos-hxfs`; they are optional deps of the `crypto` feature.

- Per-directory key: `HKDF(salt="hive-dir-v1", ikm=master, info="hive-dir-key-v1" || dir_path)`.
- Per-generation key: `HKDF(salt=generation_le, ikm=master, info="hive-gen-key-v1" || purpose)`.
- Sequenced nonce: `HKDF-Expand(key, "hive-nonce-v1" || path || seq_le, 12)`.

### D5 — DEK wrapping without an RNG

`wrap_dek(master, dir_path, dek)` = AES-256-GCM under the per-directory key,
AAD `hive-dek-wrap-v1 || dir_path`, deterministic nonce from the existing
`crypto::encrypt` (BLAKE2b-derived, same tradeoff as v1: re-wrapping the same
DEK in the same directory is idempotent). Distinct directories derive distinct
keys, so there is no cross-directory nonce reuse. `unwrap_dek` fails on wrong
master, wrong path, or tamper.

### D6 — Sequenced-nonce discipline

The 96-bit nonce is a pure function of `(key, path, seq)` and the AAD binds
`path || generation || seq`. Uniqueness therefore reduces to one caller rule:
**`seq` must be strictly increasing per `(key, path)` for the key's lifetime.**
`decrypt_sequenced` additionally rejects a stored nonce prefix that differs
from the derived one, so a blob cannot be replayed under another path,
generation, or sequence slot. This keeps the scheme deterministic and
zero-RNG (testable on the host); persisting the per-path sequence counter in
`hived` is part of the live-wiring follow-up.

### D7 — Zero-heap DEK cache

`DirKeyRing<const N>` is a fixed-capacity array of `(fnv1a(dir_path), DEK)`
slots with insert/get/remove/clear — ring-3 consumers can cache unwrapped DEKs
without touching the allocator.

### D8 — Explicitly deferred

- **Asymmetric recipient sealing (X25519/AEAD):** needs new dependencies
  (`x25519-dalek`, a AEAD for sealed boxes) and a lock/audit rebaseline;
  tracked as a follow-up in `HIVE_SECURITY_FUTURE.md`.
- **Dynamic keyed node relocation:** the BFS layout is a performance contract;
  a keyed permutation would be a v2 flagged variant. Deferred (and never
  decoys).
- **Ring-3 `hived` / `key-broker` key handoff:** still open (see D9). The
  host-side wiring landed; the guest-side grant path (key-broker opcode,
  init handoff, `hived` signing at persist, sequence-counter sidecar on
  HxFS, QEMU gate) is the next slice.
- **TPM-backed signing keys:** signing seeds today come from the volume-key
  derivation or a host key file; a TPM-sealed signer key is follow-up work.

### D9 — Live wiring: sign at persist, verify at load, monotonic sequence

The primitives in D2–D7 are now wired into a running daemon, on the host
first, because that is where the plumbing is exercised by an end-to-end test
instead of a QEMU gate:

- **`hive-core::signer`** (dependency-free) owns the domain separator, the
  signed-message layout, [`sign_all`] / [`verify_all`] and the
  [`CommitSigner`] / [`CommitVerifier`] traits. `hive-core` therefore needs
  no crypto dependency at all: the `hive/` subtree stays zero-dep, and any
  MAC (the host tests use keyed BLAKE2b-512) or Ed25519 plugs in.
- **`huesos-hive::security`** now delegates to those helpers and keeps only the
  Ed25519 code (`sign_chain`, `verify_chain`, `verify_chain_with_key`).
- **`huesos-hive::live`** supplies the Ed25519 `CommitSigner` /
  `CommitVerifier` pair plus `SeqLedger`, the persistent monotonic sequence
  record (`magic || seq || head_hash`).
- **`hive-host`** signs the fresh chain before every atomic persist and
  verifies the loaded image before the listener starts. Fail-closed rules:
  a signed image that does not verify is refused (`InvalidData`), a signed
  image with no verifier configured is refused, and a signer that cannot sign
  rolls the mutation back (`ERR persist-failed`) instead of writing an
  unsigned hive next to a signed one. Unsigned images keep working exactly as
  before, so existing hives and the QEMU gates are untouched.
- **`SeqLedger` semantics:** the ledger is persisted *before* the image it
  guards, so a crash can leave it ahead of the image (one burned sequence
  number) but never behind it. Any change of guarded image head (restore,
  rollback, different hive reusing the same ledger) burns an extra slot, so a
  nonce derived for a previous image cannot come back.
- **`hive-live`** (host binary, `huesos-hive`'s `std` feature) wires the two
  together for a standalone daemon: `--key <64-hex|32-byte file> --key-id N`
  turns on signing and verification; without `--key` it is the historical
  unsigned daemon.

## Consequences

- **Compatibility:** additive and flag-gated. Unsigned hives are unchanged
  byte-for-byte (golden-covered by `unsigned_image_stays_plain_v1`);
  shipped `.hcr` files and `tools/hive/make_hives.py --check` are unaffected.
- **Safety budget:** zero new `unsafe`, `unwrap`, `expect`, `panic`, or
  prose `todo` markers; crypto sits behind the existing `crypto` feature;
  `hive-core`/`hive-reader` remain `#![forbid(unsafe_code)]` and dependency-free.
- **Verification (host/CI):** `hive-core` suite (signed roundtrip, truncation,
  tamper, empty hive, clear-on-mutate), `huesos-hive` suite (RFC 5869 HKDF
  vector, chain verify/tamper/re-bind, DEK path binding, nonce/AAD binding,
  ring capacity), `huesos-decoder-fuzz` hive harness under the AddressSanitizer
  job, plus `make audit-check` (safety budget, lock policy, doc links, fmt).
- **Not exercised by the D9 slice:** QEMU ring-3 path and bare metal — the
  ring-3 `hived`/`key-broker` grant path is still open (D8), so no guest
  service signs anything yet.