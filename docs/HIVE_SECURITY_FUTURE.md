# HIVE encryption: current state and roadmap

## Current (v1)

- `Value::Encrypted` = AES-256-GCM (`nonce(12) || ciphertext || tag(16)`),
  AAD = `path || generation_le64`. Implemented with the audited `aes-gcm`
  0.10.3 crate behind the `crypto` feature of the `huesos-hive` workspace
  facade (`crates/huesos-hive/src/crypto.rs`); the standalone `hive/` subtree
  and `default-features = false` consumers ship zero crypto dependencies.
- Nonces in `huesos_hive::crypto::encrypt` are derived deterministically from
  `Blake2b(domain || key || aad || len || plaintext)` (see the security note in
  `crates/huesos-hive/src/crypto.rs`): equal `(key, aad, plaintext)` triples
  reproduce the same ciphertext and therefore leak equality across writes. For
  live daemons, use `encrypt_with_nonce` with a fresh CSPRNG nonce, or include
  a monotonic generation/sequence number in the AAD via `build_aad`.
- Keys are 32 bytes. On HuesOS they should be minted by the key broker
  and never baked into images; `hived` derives its key from
  `gen_random` when used live.

## What v1 is NOT

No stealth/obfuscation features: no decoy data, no dynamic relocation,
no VM hiding, no polymorphic packers. HIVE is a config/IPC-contract
format, not a malware-grade protector. Secrets that must survive a
hostile reader need a real key boundary (key broker / TPM seal), not
format tricks.

## Security v2 primitives (landed, library-level)

Implemented in `huesos_hive::security` (behind the `crypto` feature) plus the
flag-gated `.hcr` signature section; decisions recorded in
[`docs/design/ADR_HIVE_SECURITY_V2.md`](design/ADR_HIVE_SECURITY_V2.md),
wire format in [`HIVE_FORMAT.md`](HIVE_FORMAT.md).

- **Ed25519-signed commit graph.** `sign_chain(file, seed, key_id)` signs
  every `commit.hash` under `hive-commit-sig-v1 || key_id_le || hash`;
  `verify_chain` / `verify_chain_with_key` verify the attached trailing
  section (`FLAG_SIGNED_COMMITS`) strictly, stopping at the first bad commit
  and reporting it (`ChainReport`). Provenance is verifiable without any
  shared secret; the `key_id` tag allows key rotation without a format
  change. `hive-core` carries the section as opaque bytes, so the `hive/`
  subtree stays zero-dependency.
- **Per-directory DEK wrapping.** `derive_dir_key(master, dir_path)` and
  `wrap_dek` / `unwrap_dek` derive an independent AES-256-GCM key per
  directory from a master key via HKDF-SHA256 and wrap a random 32-byte DEK
  bound to the directory path. On HuesOS the master key comes from the
  `key-broker`; the wrapping primitives themselves are host-tested and
  RNG-free.
- **Nonce discipline + per-generation HKDF.** `generation_key(master,
  generation, purpose)` derives a key per hive generation; `sequenced_nonce`
  derives the 96-bit nonce from `(key, path, seq)` and `encrypt_sequenced` /
  `decrypt_sequenced` bind `path || generation || seq` into the AAD and
  reject a mismatched nonce prefix. Uniqueness reduces to one caller rule:
  `seq` strictly increasing per `(key, path)` for the key's lifetime.
- **Zero-heap DEK cache.** `DirKeyRing<const N>` caches unwrapped
  `(fnv1a(dir_path), DEK)` pairs in a fixed array for ring-3 consumers.
- **Fuzz coverage.** `huesos-decoder-fuzz` gained a zero-heap hive harness
  that hammers `Header`/`CommitSig`/`HiveImage` (including the signature
  section) with randomized bytes under the AddressSanitizer CI job.

Live wiring, host side (ADR D9, landed): `hive-core::signer` owns the
generic `CommitSigner`/`CommitVerifier` traits plus `sign_all`/`verify_all`
(no crypto dependency in the zero-dep subtree), `huesos-hive::live` supplies
the Ed25519 pair and the persistent `SeqLedger` (magic `HIVESEQ1` || seq ||
head hash, written before the image it guards, jumps forward on any guarded
image change), `hive-host` signs the fresh chain before every atomic persist
and verifies the loaded image before serving (fail closed: tampered or
verifier-less signed images are refused, a signer failure rolls the mutation
back), and the `hive-live` host daemon exposes it via `--key/--key-id`.

Still open on the guest side (ring-3 service work, QEMU-gated): `hived`
signing at persist time with a key-broker/TPM-backed key, persisting the
per-path sequence counter as a sidecar on HxFS, and unwrapping DEKs into
`DirKeyRing` on demand. The shipped hives remain unsigned v1 images (flag
clear, bytes unchanged).

## Roadmap (deferred primitives)

1. **Asymmetric AEAD / sealed values**: XChaCha20-Poly1305 or
   age-style recipient encryption for cross-machine hives. **Deferred:** needs
   new dependencies (`x25519-dalek` + a sealed-box AEAD) and a
   safety-budget/lock rebaseline; tracked as a follow-up to the v2 ADR.
2. ~~**Ed25519-signed commit graph**~~ — **landed** (library-level, see above);
   TPM-backed signing keys on HuesOS remain part of the live-wiring follow-up.
3. ~~**Per-value key wrapping**~~ — **landed** as per-directory DEK wrapping
   (`derive_dir_key`/`wrap_dek`/`unwrap_dek`); the `encrypted: true` `.hrl`
   marker grouping and live `key-broker` handoff remain follow-up work.
4. ~~**Nonce discipline**~~ — **landed** (`sequenced_nonce` +
   `encrypt_sequenced`/`decrypt_sequenced` with sequence-in-AAD and
   per-generation HKDF); CSPRNG nonces for daemon writes stay available via
   `encrypt_with_nonce`.
5. **Dynamic keyed node relocation**: keyed permutation of node order
   (the BFS layout is a performance contract, so this would be a v2
   flagged variant with a reader-side key), never decoys. **Deferred.**

Each future item still needs its own format-version bump (`FLAG_*` bits are
already reserved) and a re-audit of the safety budget.