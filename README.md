# pqvault

> [!WARNING]
> **Experimental & Unaudited Software:** The underlying `ML-KEM-768` and `ML-DSA-65` implementations come from Cryspen's formally verified [`libcrux`](https://github.com/cryspen/libcrux) project, paired with `dalek-cryptography` and `RustCrypto` primitives. However, the `pqvault` CLI wrapper and custom container formats (`PQV3`, `PQK2`, `PQS1`) have **not been independently security-audited**. For irreplaceable production secrets, use an established, audited tool such as [`age`](https://github.com/FiloSottile/age).

A fast, experimental Rust CLI for **post-quantum + classical hybrid file encryption and digital signing** — replacing 2048-bit RSA with **IETF X-Wing** (`ML-KEM-768 + X25519`) and **RFC 10073 Composite Signatures** (`id-MLDSA65-Ed25519-SHA512`).

---

## Highlights

- **Hybrid X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`):** Compact **32-byte** private decapsulation seed expanded via `SHAKE256`, **1,216 B** public key, **1,120 B** ciphertext — verified **byte-for-byte** against all 3 official IETF X-Wing test vectors in [`tests/xwing_kat.rs`](tests/xwing_kat.rs).
- **Hybrid RFC 10073 Composite Signatures (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`):** Compact **64-byte** composite private seed (`32 B` ML-DSA-65 + `32 B` Ed25519), **1,984 B** public key, **3,373 B** signature — verified **byte-for-byte** against official RFC 10073 Appendix E test vectors (empty & custom context), requiring **both** `ml_dsa_65::verify` and strict `ed25519_dalek::VerifyingKey::verify_strict` to succeed.
- **High-Throughput Constant-RAM Streaming (`PQV3`):** 64 KiB STREAM-style AES-256-GCM chunking (`~1.56 GiB/s` seal, `~1.26 GiB/s` open on 4 MiB buffers), two-pass **verify-before-decrypt**, and atomic `TempFileGuard` writes so untrusted or tampered inputs never leave partial plaintext on disk.
- **Passphrase-Protected Keys (`PQK2`) & Pre-KDF DoS Guard:** Private seeds are encrypted at rest with **Argon2id** (`64 MiB`, `t=3`, `p=1`) + AES-256-GCM, bounded by strict pre-KDF parameter caps and file size limits (`64 KiB` keys, `16 KiB` `.pqsig`).
- **Standalone Detached File Signatures (`PQS1`):** `pqvault sign` / `pqvault verify` stream-hash files in 64 KiB chunks with authenticated UTF-8 comments (`<= 1,024 B`) and strict domain separation (`pqvault-v3-detached-file-sha3-256` vs. `pqvault-v3-composite-stream`).
- **Fuzz-Tested Parsers:** **4,200 `proptest` cases** (`600` cases across 7 property targets) plus cross-domain replay, CLI integration, and KAT suites in [`tests/`](tests/).

---

## Quick Start

```bash
# 1. Build release binary (or use `cargo run --release -- ...`)
cargo build --release

# 2. Generate X-Wing + Composite ML-DSA-65/Ed25519 keypairs (prompts for passphrase)
pqvault keygen --out ./alice-keys
pqvault keygen --out ./bob-keys

# 3. Stream-encrypt and composite-sign a file (non-interactive passphrase via env var)
ALICE_PASS="alice-strong-passphrase" pqvault encrypt \
  --recipient ./bob-keys/enc.pub \
  --in archive.tar \
  --out archive.tar.pqv \
  --sign ./alice-keys/sign.key \
  --passphrase-env ALICE_PASS

# 4. Strictly verify signature (Pass 1) and stream-decrypt atomically (Pass 2)
BOB_PASS="bob-strong-passphrase" pqvault decrypt \
  --key ./bob-keys/enc.key \
  --in archive.tar.pqv \
  --out archive-recovered.tar \
  --verify ./alice-keys/sign.pub \
  --passphrase-env BOB_PASS

# 5. Standalone detached file signing & verification (writes/reads <file>.pqsig)
ALICE_PASS="alice-strong-passphrase" pqvault sign \
  --key ./alice-keys/sign.key \
  --in README.md \
  --comment "release v0.3.0" \
  --passphrase-env ALICE_PASS

pqvault verify \
  --key ./alice-keys/sign.pub \
  --in README.md

# 6. Run local cryptographic + 4 MiB streaming benchmarks
pqvault bench
```

*(Pass `--no-passphrase` to `keygen` if you explicitly want unencrypted private key files; pass `--message "..."` to `encrypt` to seal inline text.)*

---

## Benchmarks & Size Comparison vs. 2048-bit RSA

Measured locally (`cargo run --release -- bench` on `x86_64-pc-windows-gnullvm`):

### Cryptographic Latencies (50 iterations) & Streaming Throughput (10 x 4 MiB)

| Operation | Median | Min | Max | Notes |
| --- | ---: | ---: | ---: | --- |
| X-Wing KeyGen (`32 B` seed) | `48.6 us` | `48.1 us` | `63.9 us` | Derives `1,216 B` PK from `32 B` seed |
| X-Wing ExpandSeed (`SHAKE256 -> 96 B`) | `48.9 us` | `48.5 us` | `69.7 us` | In-memory expansion on decrypt |
| X-Wing Encaps (`ML-KEM-768 + X25519`) | `114.1 us` | `105.2 us` | `290.9 us` | Produces `1,120 B` CT + `32 B` SS |
| X-Wing Decaps (`ML-KEM-768 + X25519`) | `138.3 us` | `136.9 us` | `174.7 us` | Recovers `32 B` SS |
| Composite Sign KeyGen (`64 B` seed) | `104.8 us` | `101.5 us` | `161.3 us` | `ML-DSA-65 + Ed25519` |
| Composite ExpandSignSeed (`64 B -> SK`) | `103.7 us` | `100.8 us` | `162.1 us` | Zeroized expanded temporaries |
| Composite Sign (`ML-DSA-65 + Ed25519`) | `388.6 us` | `223.0 us` | `869.4 us` | RFC 10073 `M'` + dual signatures |
| Composite Verify (strict dual) | `139.9 us` | `139.0 us` | `180.5 us` | `ml_dsa_65::verify` + `Ed25519::verify_strict` |
| `PQV3` Stream Seal (`4 MiB`, 64K GCM) | `2.564 ms` | `2.392 ms` | `3.663 ms` | **`1560.2 MiB/s`** (`~1.56 GiB/s`) |
| `PQV3` Stream Open (`4 MiB`, 64K GCM) | `3.170 ms` | `2.436 ms` | `3.705 ms` | **`1261.9 MiB/s`** (`~1.26 GiB/s`) |

### Wire & Key Sizes vs. Legacy 2048-bit RSA (`256 B`)

| Artifact | Legacy RSA-2048 | `pqvault` v3 | Ratio vs. RSA-2048 |
| --- | ---: | ---: | ---: |
| Encryption Public Key | `256 B` (modulus) | `1,216 B` | `4.75x` |
| Encryption Private Key (seed on disk) | `~1,192 B` (DER CRT) | `32 B` (X-Wing seed) | **`0.12x`** (vs. `256 B`) |
| KEM Ciphertext | `256 B` | `1,120 B` | `4.38x` |
| Signing Public Key | `256 B` (modulus) | `1,984 B` | `7.75x` |
| Signing Private Key (seed on disk) | `~1,192 B` (DER CRT) | `64 B` (Composite seed) | **`0.02x`** (vs. `4,032 B` raw ML-DSA-65) |
| Digital Signature | `256 B` | `3,373 B` | `13.18x` |
| `PQV3` Fixed Envelope Header | — | `1,146 B` | `4.48x` |
| Shared Secret | — | `32 B` | — |

---

## Security Design & Non-Goals

### Container Formats
- **`PQK2` (Keys at Rest):** Armored PEM keys storing raw seeds (`32 B` X-Wing, `64 B` Composite Sign) or public keys (`1,216 B`, `1,984 B`). Private keys default to Argon2id + AES-256-GCM with the full 46-byte `PQK2` header bound as AAD. Untrusted key files are capped at `64 KiB` and validate Argon2id parameters (`m_cost` `8..=262,144 KiB`, `t_cost` `1..=10`, `p_cost` `1..=16`) **before** prompting or running the KDF.
- **`PQV3` (Streaming Envelopes):** `PQV3 || 0x03 || flags || chunk_size (u32 BE) || xwing_ct (1120 B) || file_salt (16 B)` followed by length-prefixed `AES-256-GCM` chunks (`header_hash || chunk_index || final_flag` nonce & AAD binding) and an optional `b"PQVS" || CompositeSignature` trailer over `SHA3-256(transcript)` with context `pqvault-v3-composite-stream`. Legacy `PQV2` envelopes fail fast with an unsupported-version error.
- **`PQS1` (Detached Signatures):** Armored `.pqsig` payload binding `PQS1 || 0x01 || signer_fingerprint (16 B) || comment_len (u16 BE, <= 1024) || comment || file_sha3_256 (32 B)` signed with RFC 10073 context `pqvault-v3-detached-file-sha3-256`, capped at `16 KiB` before parsing.

### Engineering & Cryptographic Guarantees
- **Memory Hygiene (`zeroize`):** Private seeds, passphrases, Argon2id KEKs, `SHAKE256` expanded KEM keys, expanded `MLDSA65SigningKey` / `Ed25519SigningKey` temporaries, stream keys, and chunk buffers are zeroized on drop.
- **Zero `.unwrap()` in Library/Runtime Paths:** All runtime crypto, parser, and I/O errors propagate cleanly through typed `PqVaultError` variants and checked arithmetic (`checked_add`, `checked_sub`, `try_from`).
- **EUF-CMA vs. SUF-CMA Nuance (RFC 10073):** Per RFC 10073 Section 7, composite ML-DSA + Ed25519 signatures target **EUF-CMA** (existential unforgeability under chosen message attack) rather than strong unforgeability (**SUF-CMA**). While `pqvault` enforces `ed25519_dalek::VerifyingKey::verify_strict` to reject small-order/non-canonical classical signatures and uses strict domain separation so cross-context replay is rejected, callers must **not** treat composite signature bytes themselves as deterministic unique identifiers or unforgeable capability tokens.

### Explicit Non-Goals
- **Not a multi-recipient / PKI / key-server system:** Encrypts to a single X-Wing recipient key and verifies against an explicitly supplied signing public key (trusted via out-of-band fingerprint comparison).
- **No metadata hiding of file length or public parameters:** Envelope chunk lengths reveal approximate plaintext size (`chunk_size` padding is not applied), and `PQS1` trusted comments are stored in cleartext inside the authenticated payload.
- **No backward compatibility with pre-v3 (`PQV2`) envelopes.**

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
