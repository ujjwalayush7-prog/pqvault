# pqvault (`v0.4.2`)

> [!WARNING]
> **Experimental & Unaudited Software:** The underlying `ML-KEM-768` and `ML-DSA-65` implementations come from Cryspen's [`libcrux`](https://github.com/cryspen/libcrux) (`=0.0.13`, pinned pre-`1.0` dependencies with components formally verified via `hax` and `F*`), paired with `dalek-cryptography` (`x25519-dalek`, `ed25519-dalek`) and `RustCrypto` primitives. However, the `pqvault` CLI wrapper and wire formats (`PQK2`, `PQV4`, `PQS1`) have **not been independently audited**. For irreplaceable production secrets, use an established, audited tool such as [`age`](https://github.com/FiloSottile/age).

An experimental Rust CLI (`MSRV 1.89`, `edition 2024`) for **post-quantum + classical hybrid streaming file encryption and digital signing** — replacing 2048-bit RSA with **IETF X-Wing** (`ML-KEM-768 + X25519`) and **RFC 10073 Composite Signatures** (`id-MLDSA65-Ed25519-SHA512`).

See [`SPEC.md`](SPEC.md) for byte-level format layouts, [`SECURITY.md`](SECURITY.md) for the threat model and reporting policy, and [`CHANGELOG.md`](CHANGELOG.md) for release history.

---

## Highlights

- **Spec-Compliant Hybrid X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`):** Compact `32 B` private seed expanded via `SHAKE256`, `1,216 B` public key, `1,120 B` ciphertext — verified **byte-for-byte** against all 3 official IETF X-Wing KAT vectors in [`tests/xwing_kat.rs`](tests/xwing_kat.rs).
- **RFC 10073 Composite Signatures (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`):** Compact `64 B` private seed (`32 B` ML-DSA-65 + `32 B` Ed25519), `1,984 B` public key, `3,373 B` signature — verified **byte-for-byte** against official Appendix E vectors, requiring **both** `ml_dsa_65::verify` and strict `ed25519_dalek::VerifyingKey::verify_strict`.
- **Single-Pass Constant-RAM Streaming (`PQV4`) with Identity Binding:** Self-delimiting STREAM-style AES-256-GCM chunks (default `64 KiB`, configurable via `--chunk-size` from `4 KiB` to `1 MiB`) decrypt in one pass without `Seek` (`--in -` / `--out -` pipes supported). `pqvault inspect <FILE|->` displays header metadata without any private key. Signed envelopes cryptographically bind both `recipient_fingerprint (16 B)` and `sender_fingerprint (16 B)` into the signed `SHA3-256` transcript under `pqvault-v4-composite-stream`.
- **Fail-Closed Verification & Safe I/O:**
  - `pqvault decrypt` requires either `--verify <SIGN_PUB>` (optionally pinned with `--verify-fingerprint <FP>`) or explicit `--no-verify`. `pqvault verify` also supports `--verify-fingerprint <FP>`, printing the verified signer fingerprint to `stderr`.
  - `decrypt --out -` spools decrypted plaintext into an ephemeral `0600` temp file in `$TMPDIR` and **never emits stdout bytes** unless all AEAD chunks and any composite signature verify cleanly. (Trade-offs: `$TMPDIR` requires free space matching the plaintext size—watch small `tmpfs` mounts—and an uncatchable `SIGKILL` could leave an orphaned `0600` temp file until cleaned up.)
  - Library decryption surfaces `open_file_atomic`, `open_reader_to_file_atomic`, and `open_reader_to_writer_atomic` (raw unverified streaming is crate-private), guaranteeing atomic commit/spooling only after AEAD authentication (and optional composite signature verification when `expected_signer` is `Some`).
  - All persistent writers refuse silent overwrites (`--force` required; exit code `4`), create private keys/decrypted outputs/temp files with `0o600` from creation on Unix (`#[cfg(unix)] OpenOptionsExt::mode`), reject Unix `--passphrase-file` permissions broader than `0600`, disable Unix core dumps best-effort (`RLIMIT_CORE = 0`), call `sync_all()` on both file data and (on Unix, FUSE/network-safe) the parent directory entry on commit, and prepare all four `keygen` temp files before committing any final path.
- **Passphrase & Key Management Hygiene:** Enforces a `>= 12`-character minimum passphrase on creation/rotation, supports `--passphrase-file`, Unix `--passphrase-fd`, `--separate-passphrases` (and per-key files/env), `pqvault passwd` atomic key rotation/stripping, `pqvault fingerprint`, `--recipient-fingerprint`, and `--verify-fingerprint`.
- **Detached Signatures (`PQS1`) Hardened Against Bidi Spoofing:** Stream-hashes files via `Sha3_256` under distinct domain context `pqvault-v3-detached-file-sha3-256` and rejects `\0`, disallowed control chars (`Cc`), and all Unicode `Cf`/`Zl`/`Zp` bidi/format/separator characters in trusted comments (`<= 1,024 B`).
- **Differential Crypto, Property-Based Testing, Golden Vectors & `cargo-fuzz` CI:** Cross-validates `libcrux` against RustCrypto `ml-kem` (FIPS 203) and `ml-dsa` (FIPS 204) dev-dependencies in [`tests/differential_crypto.rs`](tests/differential_crypto.rs), runs **4,200 `proptest` property-based test cases** across 7 targets (`tests/fuzz_parsers.rs`), locks committed deterministic golden vectors (`tests/golden_formats.rs`), checks advisories/licenses/bans/sources via `cargo-deny`, and runs weekly scheduled `libFuzzer` CI (`.github/workflows/fuzz.yml`).

---

## Quick Start

> [!NOTE]
> Prefer interactive prompts, `--passphrase-file <PATH>` (`0600`), or Unix `--passphrase-fd <FD>` instead of `--passphrase-env`: environment variables may be inspectable by other processes or `/proc/<pid>/environ` on multi-user systems. Never pass secrets in CLI arguments (`encrypt` reads stdin via `--in -`).

```bash
# Build release binary (or invoke `cargo run --release -- ...`)
cargo build --release

# 1. Generate X-Wing + Composite ML-DSA-65/Ed25519 keypairs
#    Interactive prompt (minimum 12 chars), separate prompts, or passphrase files:
pqvault keygen --out ./alice-keys --separate-passphrases
pqvault keygen --out ./bob-keys --passphrase-file ./bob.pass

# 2. Inspect public/private key fingerprints (out-of-band verification)
pqvault fingerprint --key ./bob-keys/enc.pub
pqvault fingerprint --key ./alice-keys/sign.pub

# 3. Encrypt + composite-sign a file (pinning Bob's fingerprint, optional --chunk-size 4k..1m)
pqvault encrypt \
  --recipient ./bob-keys/enc.pub \
  --recipient-fingerprint XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX \
  --chunk-size 64KiB \
  --in archive.tar \
  --out archive.tar.pqv \
  --sign ./alice-keys/sign.key \
  --passphrase-file ./alice-sign.pass

# 3b. Inspect PQV4 header metadata without any private key
pqvault inspect archive.tar.pqv

# 4. Decrypt (fail-closed: --verify <sign.pub> or --no-verify is mandatory; optional --verify-fingerprint)
pqvault decrypt \
  --key ./bob-keys/enc.key \
  --in archive.tar.pqv \
  --out archive-recovered.tar \
  --verify ./alice-keys/sign.pub \
  --verify-fingerprint YYYY-YYYY-YYYY-YYYY-YYYY-YYYY-YYYY-YYYY \
  --passphrase-file ./bob.pass

# 5. Stream seamlessly over pipes (--in - / --out -)
#    (decrypt --out - buffers to a 0600 temp file until signature verifies!)
printf 'hello post-quantum pipes\n' | \
  pqvault encrypt --recipient ./bob-keys/enc.pub --in - --out - --sign ./alice-keys/sign.key --passphrase-file ./alice-sign.pass | \
  pqvault decrypt --key ./bob-keys/enc.key --in - --out - --verify ./alice-keys/sign.pub --passphrase-file ./bob.pass

# 6. Standalone detached file signatures (writes/reads <file>.pqsig)
pqvault sign --key ./alice-keys/sign.key --in release.tar.gz --comment "release v0.4.2" --passphrase-file ./alice-sign.pass
pqvault verify --key ./alice-keys/sign.pub --verify-fingerprint YYYY-YYYY-YYYY-YYYY-YYYY-YYYY-YYYY-YYYY --in release.tar.gz

# 7. Atomically rotate passphrase on enc.key or sign.key (fresh Argon2id salt & GCM nonce)
pqvault passwd --key ./bob-keys/enc.key --passphrase-file ./bob.pass --new-passphrase-file ./bob-new.pass

# 8. Run local cryptographic + 4 MiB streaming benchmarks
pqvault bench
```

---

## Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | Success |
| `1` | General error, I/O failure, container syntax error, or invalid CLI usage (e.g., `decrypt` without `--verify`/`--no-verify`) |
| `2` | Cryptographic verification failure (invalid signature, AEAD failure, tampered ciphertext/comment, fingerprint mismatch, missing signature under `--verify`) |
| `3` | Key unlock failure, wrong passphrase, passphrase `< 12` chars on creation/rotation, malformed `PQK2` key |
| `4` | Refused to overwrite an existing output path without `--force` |

---

## Benchmarks & Size Comparison vs. 2048-bit RSA

Measured in a **single local release run** (`cargo run --release -- bench`) on:
- **OS / Target:** Windows 11 (`x86_64-pc-windows-gnullvm`)
- **CPU:** `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz`
- **Compiler:** `rustc 1.100.1` (`--release` profile)

Timings vary by CPU architecture, AES-NI/AVX2 support, and background load; run `pqvault bench` locally to measure your own machine.

> [!NOTE]
> `pqvault bench` measures **in-memory** throughput only (unsigned `PQV4` chunking without filesystem I/O). Real-world disk I/O with signed `PQV4` envelopes is lower — roughly ~2× slower than unsigned AES-GCM due to full-transcript `SHA3-256` hashing alongside encryption. Eliminating that extra pass (e.g., BLAKE3/tree hashing or pipelined hashing) is planned for `PQV5` alongside multi-recipient envelopes.

### Cryptographic Latencies (50 iterations) & `PQV4` Streaming Throughput (10 x 4 MiB)

| Operation | Median | Min | Max | Notes |
| --- | ---: | ---: | ---: | --- |
| X-Wing KeyGen (`32 B` seed) | `58.2 us` | `53.1 us` | `73.0 us` | Derives `1,216 B` PK from `32 B` seed |
| X-Wing ExpandSeed (`SHAKE256 -> 96 B`) | `39.4 us` | `39.1 us` | `69.0 us` | On-demand seed expansion |
| X-Wing Encaps (`ML-KEM-768 + X25519`) | `85.8 us` | `85.3 us` | `86.4 us` | Produces `1,120 B` CT + `32 B` SS |
| X-Wing Decaps (`ML-KEM-768 + X25519`) | `107.2 us` | `106.9 us` | `144.7 us` | Recovers `32 B` SS |
| Composite Sign KeyGen (`64 B` seed) | `80.2 us` | `79.8 us` | `82.7 us` | `ML-DSA-65 + Ed25519` |
| Composite ExpandSignSeed (`64 B -> SK`) | `79.5 us` | `79.2 us` | `79.8 us` | Zeroized expanded temporaries |
| Composite Sign (`ML-DSA-65 + Ed25519`) | `247.7 us` | `171.2 us` | `678.1 us` | RFC 10073 `M'` + dual signatures |
| Composite Verify (strict dual) | `106.6 us` | `106.3 us` | `145.0 us` | `ml_dsa_65::verify` + `Ed25519::verify_strict` |
| `PQV4` Stream Seal (`4 MiB`, 64K GCM) | `1.758 ms` | `1.708 ms` | `2.481 ms` | **`2275.2 MiB/s`** (`~2.28 GiB/s`) |
| `PQV4` Stream Open (`4 MiB`, 64K GCM) | `1.753 ms` | `1.694 ms` | `1.845 ms` | **`2282.1 MiB/s`** single-pass |

### Wire & Key Sizes vs. Legacy 2048-bit RSA (`256 B`)

| Artifact | Legacy RSA-2048 | `pqvault` v4 | Ratio |
| --- | ---: | ---: | ---: |
| Encryption Public Key | `256 B` (modulus) | `1,216 B` | `4.75x` |
| Encryption Private Key (seed on disk) | `~1,192 B` (DER CRT) | `32 B` (X-Wing seed) | `0.12x` vs `256 B` |
| KEM Ciphertext | `256 B` | `1,120 B` | `4.38x` |
| Signing Public Key | `256 B` (modulus) | `1,984 B` | `7.75x` |
| Signing Private Key (seed on disk) | `~1,192 B` (DER CRT) | `64 B` (Composite seed) | `0.02x` vs `4,032 B` raw ML-DSA-65 |
| Digital Signature | `256 B` | `3,373 B` | `13.18x` |
| `PQV4` Fixed Envelope Header | — | `1,146 B` | `4.48x` |
| Shared Secret | — | `32 B` | `1.00x` |

---

## Testing & Fuzzing

```bash
# Formatting, strict Clippy lints, full test suite (KATs + golden vectors + CLI + proptest)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release
```

### Differential Testing & Coverage-Guided Fuzzing (`cargo-fuzz`, Nightly Linux/macOS)
The root suite cross-checks `libcrux` against RustCrypto's FIPS 203 (`ml-kem`) and FIPS 204 (`ml-dsa`) crates (strictly in `[dev-dependencies]`) in [`tests/differential_crypto.rs`](tests/differential_crypto.rs), and runs deterministic **property-based testing** via `proptest` (`600` cases per target = `4,200` cases total in [`tests/fuzz_parsers.rs`](tests/fuzz_parsers.rs)). Standalone `libFuzzer` harness targets (`fuzz_pqk2`, `fuzz_pqv4`, `fuzz_pqs1`) live under [`fuzz/`](fuzz/) (excluded from the root workspace) and run weekly on Sundays at 3:00 AM UTC via [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) (`30 s` per target on nightly `ubuntu-latest`), or manually:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_pqk2 -- -max_total_time=60
cargo +nightly fuzz run fuzz_pqv4 -- -max_total_time=60
cargo +nightly fuzz run fuzz_pqs1 -- -max_total_time=60
```

---

## Security Design & Non-Goals Summary

- **Memory & Panic Hygiene:** Zero `unsafe`, zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unreachable!()` across all non-test code in `src/`. Secret keys, passphrases, KEKs, PEM decode intermediates, and working chunk buffers live inside `Zeroizing` / `ZeroizeOnDrop` containers.
- **EUF-CMA vs. SUF-CMA Nuance:** RFC 10073 composite signatures target **EUF-CMA** security rather than **SUF-CMA** uniqueness; never use raw signature bytes as unique deduplication tokens.
- **Non-Goals:** Single-recipient envelopes only (no multi-recipient / PKI / keyserver), no chunk-length traffic-analysis padding, and no backward compatibility with pre-v4 (`PQV2`/`PQV3`) envelopes.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
