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
3. **No unverified plaintext output:** Both `decrypt --out <FILE>` and `decrypt --out -` spool decrypted bytes to a `0600` temporary file in single-pass streaming mode and refuse to commit or flush stdout unless every AEAD chunk and the composite signature pass at EOF.
4. **At-rest key protection & DoS bounds:** Private seeds are encrypted with `Argon2id` (`64 MiB`, `t=3`, `p=1`) + `AES-256-GCM` with `PQK2` headers authenticated via AAD. Untrusted files are size-bounded (`64 KiB` keys, `16 KiB` `.pqsig`), and Argon2id parameters are validated strictly pre-KDF.
5. **Local filesystem safety:** Private keys, decrypted files, and temporary files are created with `0o600` mode from creation on Unix (`#[cfg(unix)] OpenOptionsExt::mode`), synced (`sync_all()`), and committed atomically without silent overwrites (`--force` required; exit code `4`).
6. **Memory hygiene & panic freedom:** Secret seeds, passphrases, KEKs, and working chunk buffers live in `Zeroizing` / `ZeroizeOnDrop` types; all non-test code avoids `unsafe`, `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, and `unreachable!()`.

### Platform & Operational Caveats
- **Unix `0600` vs. Windows ACLs:** On Linux/macOS/Unix, private key files, decrypted outputs, and temp files are created with strict `0o600` permissions from creation. On Windows, files inherit the parent directory's NTFS DACL; keep key directories (`%USERPROFILE%` / private folders) restricted to your local Windows account.
- **Process environment visibility (`--passphrase-env`):** Passing secrets via environment variables can expose them to same-user tools or `/proc/<pid>/environ` on multi-process hosts. Prefer interactive prompts, `--passphrase-file <PATH>` (protected with `0600`), or Unix `--passphrase-fd <FD>` (`/dev/fd/<FD>`).
- **EUF-CMA vs. SUF-CMA:** Per RFC 10073 Section 7, composite ML-DSA + Ed25519 signatures guarantee EUF-CMA unforgeability rather than SUF-CMA signature uniqueness. Do not use raw signature bytes as unique deduplication IDs or bearer tokens.

### Out of Scope / Non-Goals
- Multi-recipient envelopes, PKI, Web-of-Trust, or certificate revocation (out-of-band fingerprint verification is assumed; use `pqvault fingerprint` and `--recipient-fingerprint`).
- Plaintext length hiding / traffic-analysis padding beyond chunk granularity (`4 KiB..=1 MiB`).
- Security against a compromised local OS kernel, physical cold-boot extraction, or swap files where OS memory locking is unavailable.

---

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, parser, or memory-safety vulnerabilities. Instead:

1. Use **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability`) if enabled on this repository.
2. Include a minimal reproduction, affected version/commit, and expected vs. actual behavior (plus a crash input or `.pqv`/`.pqsig`/`.key` sample if applicable).
3. Expect an initial acknowledgment and triage assessment before any coordinated disclosure.
