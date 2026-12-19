# Security Policy & Threat Model

## Experimental Status Notice

`pqvault` relies on Cryspen's [`libcrux`](https://github.com/cryspen/libcrux) (`ML-KEM-768` and `ML-DSA-65`, parts formally verified with `hax` and `F*`), [`dalek-cryptography`](https://github.com/dalek-cryptography) (`x25519-dalek`, `ed25519-dalek`), and [`RustCrypto`](https://github.com/RustCrypto) primitives (`aes-gcm`, `argon2`, `sha2`, `sha3`, `shake`).

**However, the `pqvault` CLI wrapper, streaming state machine, key storage (`PQK2`), envelope (`PQV4`), and detached signature (`PQS1`) formats have NOT undergone an independent third-party security audit.**

- Do **not** rely on `pqvault` alone for irreplaceable production secrets where an audited tool such as [`age`](https://github.com/FiloSottile/age) is appropriate.
- `libcrux-ml-kem` and `libcrux-ml-dsa` are pre-`1.0` (`=0.0.13`) dependencies pinned to exact versions in `Cargo.toml` and `Cargo.lock` while waiting for upstream `1.0` stabilization and audits.

---

## Threat Model & Guarantees

### In Scope
1. **Confidentiality against quantum ("harvest now, decrypt later") and classical adversaries:** Hybrid `X-Wing` encapsulation (`ML-KEM-768` + `X25519`) remains secure as long as at least one of the two KEM components remains unbroken.
2. **Authenticity against chosen-ciphertext and identity-substitution attacks:** Signed `PQV4` envelopes require `--verify <sign.pub>` or explicit opt-out (`--no-verify`) and cryptographically bind both the `128`-bit recipient fingerprint and `128`-bit sender fingerprint into the `SHA3-256` signed transcript. Both `ML-DSA-65` and `Ed25519` (`verify_strict`) must succeed.
3. **No unauthenticated plaintext output (`decrypt --out <FILE>` & `--out -`):** Persistent file decryption writes into a sibling `0600` temp file in single-pass streaming mode and verifies every chunk AEAD tag (plus composite signature when `--verify` is supplied) before syncing and atomically committing. Library decryption exposes [`open_file_atomic`](src/envelope.rs), [`open_reader_to_file_atomic`](src/envelope.rs), and [`open_reader_to_writer_atomic`](src/envelope.rs) as the primary APIs (the raw single-pass `open_stream_unverified` helper is crate-private).
4. **At-rest key protection & DoS bounds:** Private seeds are encrypted with `Argon2id` (`64 MiB`, `t=3`, `p=1`) + `AES-256-GCM` with `PQK2` headers authenticated via AAD. Untrusted files are size-bounded (`64 KiB` keys, `16 KiB` `.pqsig`), and Argon2id parameters are validated strictly pre-KDF.
5. **Local filesystem safety, transactional `keygen` & crash durability:** Private keys, passphrase files (`--passphrase-file` checked for `mode & 0o077 == 0` on Unix), decrypted files, and temporary files use strict `0o600` permissions on Unix (`OpenOptionsExt::mode(0o600)` at creation). Committed file writes sync both file contents (`sync_all()`) and, on Unix (`#[cfg(unix)]`), the parent directory entry (`File::open(parent)?.sync_all()`), treating `EINVAL`, `ENOTSUP`/`EOPNOTSUPP` (`ErrorKind::Unsupported`), `EROFS`, and `EBADF` as best-effort on FUSE/network filesystems while propagating genuine I/O errors (such as `EIO`). Silent overwrites are refused unless `--force` is passed (exit code `4`). Transactional `keygen` writes and `sync_all()`s all four temp files (`enc.key`, `enc.pub`, `sign.key`, `sign.pub`) before committing any final path, keeping existing files untouched on prepare failure even under `--force`, and rolling back newly created files on non-force commit failure.
6. **Memory hygiene, core-dump suppression & panic freedom:** Secret seeds, passphrases, KEKs, and working chunk buffers live in `Zeroizing` / `ZeroizeOnDrop` types; all non-test code enforces `#![forbid(unsafe_code)]` and avoids `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, and `unreachable!()`. On Unix (`#[cfg(unix)]`), the CLI sets `RLIMIT_CORE = 0` at startup on a best-effort basis via `rlimit` (without `unsafe`) to prevent decrypted keys or plaintext from landing in core dumps. `mlock` is intentionally omitted because default Linux container `RLIMIT_MEMLOCK` limits are frequently `64 KiB`, which is incompatible with `64 MiB` Argon2id buffers.

### Platform & Operational Caveats
- **Unix `0600` vs. Windows ACLs:** On Linux/macOS/Unix, private key files, decrypted outputs, and temp files are created with strict `0o600` permissions from creation, and `--passphrase-file` refuses files with `mode & 0o077 != 0`. On Windows, files inherit the parent directory's NTFS DACL; keep key and passphrase directories (`%USERPROFILE%` / private folders) restricted to your local Windows account.
- **Stdout spooling trade-offs (`decrypt --out -`):** To avoid emitting unverified bytes to `stdout`, `decrypt --out -` spools decrypted plaintext into an ephemeral `0600` temporary file in `$TMPDIR` (`%TEMP%` on Windows) without calling `sync_all()`, verifies the trailing signature at EOF, then streams the verified temp file to `stdout` and unlinks it. Note two operational trade-offs: (1) `$TMPDIR` must have enough free space for the decrypted payload (consider memory-backed `tmpfs` limits on Linux), and (2) an uncatchable `SIGKILL` (`kill -9`) or sudden power loss before completion can leave a `0600` `.pqvault.tmp.*` file behind in `$TMPDIR` until cleaned up manually or on reboot.
- **Process environment visibility (`--passphrase-env`):** Passing secrets via environment variables can expose them to same-user tools or `/proc/<pid>/environ` on multi-process hosts. Prefer interactive prompts, `--passphrase-file <PATH>` (protected with `0600`), or Unix `--passphrase-fd <FD>` (`/dev/fd/<FD>`).
- **EUF-CMA vs. SUF-CMA:** Per RFC 10073 Section 7, composite ML-DSA + Ed25519 signatures guarantee EUF-CMA unforgeability rather than SUF-CMA signature uniqueness. Do not use raw signature bytes as unique deduplication IDs or bearer tokens.

### Out of Scope / Non-Goals
- Multi-recipient envelopes, PKI, Web-of-Trust, or certificate revocation (out-of-band fingerprint verification is assumed; use `pqvault fingerprint`, `--recipient-fingerprint`, and `--verify-fingerprint`).
- Plaintext length hiding / traffic-analysis padding beyond chunk granularity (`4 KiB..=1 MiB`).
- Security against a compromised local OS kernel, physical cold-boot extraction, or swap files where `mlock` is unavailable / incompatible with container `RLIMIT_MEMLOCK` limits.

---

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, parser, or memory-safety vulnerabilities. Instead:

1. Use **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability`) if enabled on this repository.
2. Include a minimal reproduction, affected version/commit, and expected vs. actual behavior (plus a crash input or `.pqv`/`.pqsig`/`.key` sample if applicable).
3. Expect an initial acknowledgment and triage assessment before any coordinated disclosure.
