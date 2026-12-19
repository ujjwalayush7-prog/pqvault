# Changelog

All notable changes to `pqvault` are documented in this file.

## [0.4.2] - 2026-12-19

### Security & Hardening
- **FUSE / network-safe parent directory `fsync`:** `#[cfg(unix)] sync_parent_dir` treats `EINVAL`, `ENOTSUP`/`EOPNOTSUPP` (`ErrorKind::Unsupported`), `EROFS`, and `EBADF` as best-effort (`Ok(())`) while propagating genuine I/O errors (such as `EIO`), matching `git`'s durability behavior.
- **Truly transactional `keygen` & `keygen --force`:** `save_keypair_bundle` serializes, writes, and `sync_all()`s all four temp files (`0o600` on private keys) before committing any final path, so a prepare failure leaves existing files untouched even under `--force`.
- **Unix core-dump suppression (`RLIMIT_CORE = 0`):** Best-effort `rlimit::setrlimit(Resource::CORE, 0, 0)` at startup on Unix (`#[cfg(unix)]`, zero `unsafe`). Documented why `mlock` is intentionally omitted for container compatibility.
- **Crate-wide `#![forbid(unsafe_code)]`:** Enforced explicitly in both `src/lib.rs` and `src/main.rs`.
- **Accurate atomic decryption API naming:** Renamed `open_file_verified`, `open_reader_to_file_verified`, and `open_reader_to_writer_verified` to `open_file_atomic`, `open_reader_to_file_atomic`, and `open_reader_to_writer_atomic`, clarifying that atomic commit/spooling is always gated on AEAD authentication (and optional composite signature verification when `expected_signer` is `Some`).

### Added
- **`pqvault inspect <FILE|->`:** Header-only `PQV4` inspection without requiring any private key or buffering the payload into RAM.
- **`--verify-fingerprint <FP>` sender pinning:** Added on `decrypt` (requires `--verify`) and `verify` (case-insensitive, ignoring hyphens/spaces); fails immediately with exit code `2` on mismatch and prints the verified signer fingerprint to `stderr` on success.
- **`--chunk-size <SIZE>` on `pqvault encrypt`:** Exposes `[4 KiB, 1 MiB]` chunk sizing (default `64KiB`) with case-insensitive `k`/`KiB`, `m`/`MiB`, and raw-byte parsing.
- **Differential crypto tests (`tests/differential_crypto.rs`):** Cross-checks `libcrux` ML-KEM-768 and ML-DSA-65 against RustCrypto `ml-kem` (`0.3.8`) and `ml-dsa` (`0.1.3`) strictly in `[dev-dependencies]` in both directions across randomized trials, including 1-bit tamper rejection.
- **`cargo-deny` & scheduled `cargo-fuzz` CI:** Added `deny.toml`, a `cargo-deny` job in `.github/workflows/ci.yml`, and weekly scheduled `libFuzzer` runs (`.github/workflows/fuzz.yml`, 30 s per target on nightly `ubuntu-latest`).

### Changed & Docs
- Clarified in `README.md` that `pqvault bench` reports **in-memory** throughput while real-world disk I/O with signed `PQV4` is lower (~2× slower than unsigned AES-GCM due to full-transcript `SHA3-256` hashing, noted as planned `PQV5` work alongside multi-recipient envelopes).
- Zero wire-format changes (`PQK2`, `PQV4`, and `PQS1` byte layouts and `tests/golden_formats.rs` remain unchanged).

## [0.4.1] - 2026-12-18

### Security & Hardening
- **Passphrase file `0600` enforcement (Unix):** `--passphrase-file`, `--enc-passphrase-file`, `--sign-passphrase-file`, and `--new-passphrase-file` refuse files with group or world permissions (`mode & 0o077 != 0`).
- **Crash-durable Unix commits:** `commit_temp_file` calls `sync_all()` on the parent directory (`#[cfg(unix)]`) after atomic hard-link or rename so directory entries are durable alongside file data.
- **Safer library API surface:** Made `open_file_verified`, `open_reader_to_file_verified`, and `open_reader_to_writer_verified` the primary public decryption APIs and restricted raw `open_stream_unverified` to `pub(crate)`.
- **Transactional `keygen` cleanup:** Partial non-force keypair generation best-effort deletes earlier files written in the same call if a subsequent file write fails.

### Changed & Docs
- **Optimized `decrypt --out -` spooling:** Removed redundant `sync_all()` on the ephemeral `$TMPDIR` spool file and documented `$TMPDIR` space and `SIGKILL` cleanup trade-offs in `README.md` and `SECURITY.md`.
- **CI MSRV & RustSec permissions:** Added an `MSRV` job (`1.89.0`, `cargo test --locked --all-targets`) and explicit `contents: read` / `checks: write` permissions on the `audit` job in `.github/workflows/ci.yml`.
- **Clarified fuzzing & security posture:** Documented that standalone `cargo-fuzz` targets under `fuzz/` are provided for manual nightly `libFuzzer` runs (not continuously fuzzed in CI).

## [0.4.0] - 2026-12-18

### Security & Breaking Changes
- **Envelope format bumped to `PQV4` (`0x04`):** Replaced length-only chunk records with self-delimiting `chunk_flags (1 B: 0x00 intermediate | 0x01 final) || enc_len (u32 BE)` framing and switched `open_stream` from two-pass `Seek` to true single-pass streaming decryption + verification. Legacy `PQV2` and `PQV3` envelopes fail fast with an explicit unsupported-version error.
- **Cryptographic sender & recipient identity binding:** Signed `PQV4` envelopes bind both `recipient_fingerprint (16 B)` and `sender_fingerprint (16 B)` into the signed `SHA3-256` transcript under `pqvault-v4-composite-stream`, defeating sender/recipient substitution attacks.
- **Fail-closed authentication on `decrypt`:** `pqvault decrypt` now strictly requires either `--verify <SIGN_PUB>` or explicit `--no-verify` via `clap::ArgGroup`, failing before reading inputs or prompting if omitted.
- **Removed `--message` CLI argument:** Removed inline plaintext from `encrypt` argv to prevent secret leakage in process listings; stdin payloads now use `--in -`.
- **Minimum passphrase length (`12` characters):** Enforced on all private key creation (`keygen`) and passphrase rotation (`passwd`) paths.
- **Blocked Unicode bidi & format spoofing in `PQS1` comments:** Trusted comments reject all Unicode `Cf`, `Zl`, and `Zp` format/bidi/separator characters (including `U+202A..=U+202E` and `U+2066..=U+2069`) in addition to NUL and disallowed `Cc` control characters.
- **Zero TOCTOU `0600` creation & strict `Zeroizing` hygiene:** All private key files, decrypted outputs, and temp files are created with `0o600` mode at `OpenOptions` creation on Unix; wrapped PEM newline normalization inside `Zeroizing`; made raw seed fields private on key structs; eliminated the last `unreachable!()` lookahead branch in `src/envelope.rs`.

### Added
- **Overwrite safety (`--force`, exit code `4`):** `keygen`, `encrypt`, `decrypt`, `sign`, and `passwd --out` refuse to silently overwrite existing files without `--force`.
- **Pipe support (`--in -`, `--out -`):** Added streaming stdin/stdout support on `encrypt`, `decrypt`, `sign`, and `verify`; `decrypt --out -` spools into a `0600` temp file and only writes to stdout after full AEAD + composite signature verification succeeds.
- **Fingerprint workflow:** Added `pqvault fingerprint --key <PATH>` (for `.pub` and `.key` files) and `pqvault encrypt --recipient-fingerprint <FP>`, printing recipient fingerprints to `stderr`.
- **Key management & passphrase sources:** Added `--passphrase-file <PATH>`, Unix `#[cfg(unix)] --passphrase-fd <FD>`, `--separate-passphrases` / `--enc-passphrase-*` / `--sign-passphrase-*` on `keygen`, and `pqvault passwd` for atomic passphrase rotation/removal with `sync_all()`.
- **Durability (`sync_all`):** Called `file.sync_all()` before closing/renaming across all key, envelope, signature, and passphrase-rotation writers.
- **Distinct CLI exit codes (`0..=4`):** `0` success, `1` general/I/O/usage error, `2` cryptographic verification failure, `3` key unlock/passphrase/malformed key error, `4` overwrite refused.
- **Specifications, golden vectors & cargo-fuzz:** Added `SPEC.md`, `SECURITY.md`, `CHANGELOG.md`, `tests/golden_formats.rs`, standalone `fuzz/` `cargo-fuzz` targets (`fuzz_pqk2`, `fuzz_pqv4`, `fuzz_pqs1`), pinned `libcrux` (`=0.0.13`), set `rust-version = "1.89"`, and added `cargo-audit` in CI.

## [0.3.0] - 2026-12-18

### Added
- Initial public release candidate with IETF `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`) KEM verified against official IETF test vectors (`tests/xwing_kat.rs`).
- RFC 10073 Composite Signatures (`id-MLDSA65-Ed25519-SHA512`) with 64-byte private seeds verified against Appendix E test vectors.
- `PQK2` Argon2id + AES-256-GCM key protection, `PQV3` 64 KiB streaming encryption, `PQS1` detached file signing/verification, bounded reads, pre-KDF DoS caps, and `proptest` property tests.
