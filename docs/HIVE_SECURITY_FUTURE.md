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

## Roadmap (deferred primitives)

1. **Asymmetric AEAD / sealed values**: XChaCha20-Poly1305 or
   age-style recipient encryption for cross-machine hives.
2. **Ed25519-signed commit graph**: sign `commit.hash` so readers can
   verify provenance without a secret key; TPM-backed keys on HuesOS.
3. **Per-value key wrapping**: master key in key broker wraps
   per-directory DEKs; `encrypted: true` markers (JSON `.hrl`)
   already group values for this.
4. **Nonce discipline**: random 96-bit nonces + sequence in AAD for
   daemon writes; KDF (HKDF) from master key per generation.
5. **Dynamic keyed node relocation**: keyed permutation of node order
   (the BFS layout is a performance contract, so this would be a v2
   flagged variant with a reader-side key), never decoys.

Each item needs its own format-version bump (`FLAG_*` bits are already
reserved) and a re-audit of the safety budget.
