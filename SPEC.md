# pqvault Binary & Wire Format Specification (`v0.4.0`)

All multi-byte integer fields across every `pqvault` format use **big-endian** byte order.
All implementations enforcing this specification MUST reject malformed headers, unknown flags, out-of-range lengths, and unexpected trailing bytes before releasing decrypted data or reporting verification success.

---

## 1. Cryptographic Primitives & Key Derivation

| Component | Algorithm / Reference | Size / Parameters |
| --- | --- | --- |
| KEM | IETF X-Wing (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768` + `X25519`) | `32 B` private seed (`SHAKE256 -> 96 B`), `1,216 B` PK (`1,184 B || 32 B`), `1,120 B` CT (`1,088 B || 32 B`), `32 B` SS (`SHA3-256(..., 0x5c2e2f2f5e5c)`) |
| Signatures | RFC 10073 `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`) | `64 B` private seed (`32 B || 32 B`), `1,984 B` PK (`1,952 B || 32 B`), `3,373 B` signature (`3,309 B || 64 B`) |
| Symmetric AEAD | AES-256-GCM (NIST SP 800-38D) | `32 B` key, `12 B` nonce, `16 B` authentication tag |
| Password KDF | Argon2id (`v0x13`) | Default `m_cost = 65_536 KiB`, `t_cost = 3`, `p_cost = 1`; `16 B` salt, `32 B` KEK |
| Hashing | SHA3-256 (`PQV4`/`PQS1`/fingerprints) & SHA-512 (`M'` pre-hash) | Fixed `32 B` / `64 B` outputs |

### Public Key Fingerprints (128-bit)
Raw `16`-byte fingerprints take the first `16` bytes of a domain-separated `SHA3-256` digest:

- **Encryption Public Key:** `SHA3-256(b"PQVAULT-XWING-PK-V3" || pk_bytes)[..16]`
- **Signing Public Key:** `SHA3-256(b"PQVAULT-COMPOSITE-SIGN-PK-V3" || pk_bytes)[..16]`

Display encoding groups the `16` bytes into 8 uppercase 4-hex-digit blocks separated by hyphens (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, 39 ASCII characters). CLI parsers accept uppercase or lowercase hex while ignoring hyphens and ASCII whitespace.

### Composite Signing Message Representative (`RFC 10073`)
Given `message` (`32 B` SHA3-256 digest) and application context `ctx` (`len <= 255`):

```text
M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(message)
```

- `Prefix` (`32 B`): `"CompositeAlgorithmSignatures2025"` (`436f6d706f73697465416c676f726974686d5369676e61747572657332303235`)
- `Label` (`30 B`): `"COMPSIG-MLDSA65-Ed25519-SHA512"` (`434f4d505349472d4d4c44534136352d456432353531392d534841353132`)
- ML-DSA-65 signs/verifies `M'` with `ML-DSA` internal context `ctx = Label`.
- Pure Ed25519 signs/verifies `M'` using `VerifyingKey::verify_strict` (rejecting non-canonical / small-order `R` and `S >= L`).
- **Both** verifications MUST succeed.

---

## 2. `PQK2` Armored Key Container

### Safety Bounds & Pre-KDF Guards
- Maximum file size before read/parse: **`65,536` bytes (`64 KiB`)**.
- Minimum passphrase length when creating or rotating keys: **`12` Unicode scalar characters**.
- Pre-KDF Argon2id bounds validated **before** prompting for passphrase or allocating KDF memory:
  - `m_cost`: `8 <= m_cost <= 262_144` KiB (`8 KiB` to `256 MiB`)
  - `t_cost`: `1 <= t_cost <= 10`
  - `p_cost`: `1 <= p_cost <= 16`

### Role Identifiers & PEM Labels

| Role Byte | Key Material | Raw Length | Encrypted (`0x01`) PEM Label | Unencrypted (`0x00`) PEM Label |
| --- | --- | ---: | --- | --- |
| `0x01` | X-Wing public key | `1,216 B` | — | `PQVAULT PUBLIC KEY` |
| `0x02` | X-Wing private seed | `32 B` | `PQVAULT ENCRYPTED ENCRYPTION KEY` | `PQVAULT UNENCRYPTED ENCRYPTION KEY` |
| `0x03` | Composite signing PK | `1,984 B` | — | `PQVAULT COMPOSITE SIGNING PUBLIC KEY` |
| `0x04` | Composite signing seed | `64 B` | `PQVAULT ENCRYPTED COMPOSITE SIGNING KEY` | `PQVAULT UNENCRYPTED COMPOSITE SIGNING KEY` |

### Binary Layouts (Base64-encoded inside 64-column PEM armor)

**Unencrypted (`flags = 0x00`):**

| Offset | Length | Field | Description |
| ---: | ---: | --- | --- |
| `0` | `4 B` | `magic` | `b"PQK2"` |
| `4` | `1 B` | `role` | `0x01..=0x04` |
| `5` | `1 B` | `flags` | `0x00` |
| `6` | `N B` | `raw_key` | Raw public key or private seed |

**Argon2id + AES-256-GCM Encrypted (`flags = 0x01`):**

| Offset | Length | Field | Description |
| ---: | ---: | --- | --- |
| `0` | `4 B` | `magic` | `b"PQK2"` |
| `4` | `1 B` | `role` | `0x02` or `0x04` |
| `5` | `1 B` | `flags` | `0x01` |
| `6` | `4 B` | `m_cost` | Argon2id memory in KiB (`u32` BE) |
| `10` | `4 B` | `t_cost` | Argon2id iterations (`u32` BE) |
| `14` | `4 B` | `p_cost` | Argon2id parallelism (`u32` BE) |
| `18` | `16 B` | `salt` | Random Argon2id salt |
| `34` | `12 B` | `nonce` | Random AES-256-GCM nonce |
| `46` | `N + 16 B` | `ct_and_tag` | `AES-256-GCM(KEK, nonce, AAD = blob[0..46], raw_key)` |

On Unix platforms, encrypted and unencrypted private key files (`*.key`) and temporary buffers holding them are created with `OpenOptionsExt::mode(0o600)` at inode creation time.

---

## 3. `PQV4` Single-Pass Streaming Envelope

Legacy `PQV2` (`0x02`) and `PQV3` (`0x03`) envelopes are rejected immediately with an unsupported-version error.

### Fixed Header (`1,146` bytes)

| Offset | Length | Field | Description |
| ---: | ---: | --- | --- |
| `0` | `4 B` | `magic` | `b"PQV4"` |
| `4` | `1 B` | `version` | `0x04` |
| `5` | `1 B` | `flags` | `0x00` (unsigned) or `0x01` (`FLAG_SIGNED`); bits `1..7` MUST be `0` |
| `6` | `4 B` | `chunk_size` | `u32` BE plaintext chunk cap (`4_096 <= chunk_size <= 1_048_576`, default `65_536`) |
| `10` | `1,120 B` | `xwing_ct` | `mlkem768_ct (1,088 B) \|\| x25519_ephemeral_pk (32 B)` |
| `1130` | `16 B` | `file_salt` | CSPRNG salt per envelope |

### Payload Key & Header Binding
- `xwing_ss = XWing.Decapsulate(recipient_sk, xwing_ct)` (`32 B`)
- `payload_key = SHA3-256(b"PQVAULT-V4-STREAM-KEY" || xwing_ss || file_salt)` (`32 B`)
- `header_hash = SHA3-256(header[0..1146])` (`32 B`)

### Self-Delimiting Chunk Sequence
One or more chunk records follow `header`. Even a `0`-byte plaintext emits `1` chunk with `chunk_flags = 0x01` and `enc_len = 16` (empty plaintext encrypted under GCM).

| Offset (relative) | Length | Field | Constraints |
| ---: | ---: | --- | --- |
| `0` | `1 B` | `chunk_flags` | `0x00` (intermediate) or `0x01` (final) |
| `1` | `4 B` | `enc_len` | `u32` BE; `16 <= enc_len <= chunk_size + 16` |
| `5` | `enc_len B` | `ct_and_tag` | `AES-256-GCM(payload_key, nonce_i, AAD_i, pt_i)` |

For chunk index `i` starting at `0`:
- **`nonce_i` (`12 B`):** `[0x00, 0x00, 0x00] || u64_be(i) || chunk_flags`
- **`AAD_i` (`41 B`):** `header_hash (32 B) || u64_be(i) || chunk_flags`

Decryptors halt the chunk loop immediately upon authenticating `chunk_flags == 0x01`, eliminating any need to `Seek` or buffer the entire file. Plaintext output is spooled into a `0600` temporary file (even when `--out -` writes to stdout) and only committed/streamed once all chunks and any signature trailer succeed.

### Optional Signature Trailer (`3,377` bytes when `flags & 0x01 != 0`)
Immediately after the final chunk record:

| Offset (relative) | Length | Field | Description |
| ---: | ---: | --- | --- |
| `0` | `4 B` | `footer_magic` | `b"PQVS"` |
| `4` | `3,373 B` | `signature` | RFC 10073 `CompositeSignature` |

Let `envelope_transcript_bytes` be every byte from offset `0` (the start of `PQV4` header) up to the end of the final chunk record (`ct_and_tag` of the chunk with `chunk_flags == 0x01`).
The signed digest binds both recipient and sender identities:

```text
digest = SHA3-256(
    envelope_transcript_bytes
    || recipient_fingerprint (16 B)
    || sender_fingerprint (16 B)
)
```

`CompositeSign` / `CompositeVerify` is executed over `digest` (`32 B`) with RFC 10073 domain context:

```text
ctx = b"pqvault-v4-composite-stream"
```

Exact EOF MUST follow immediately after the final chunk (if unsigned) or after the `3,377`-byte trailer (if signed); any trailing bytes MUST fail decryption.

---

## 4. `PQS1` Detached Signature Payload

Armored between:
- `-----BEGIN PQVAULT DETACHED SIGNATURE-----`
- `-----END PQVAULT DETACHED SIGNATURE-----`

Maximum file cap before parsing: **`16,384` bytes (`16 KiB`)**.

### Binary Payload (inside Base64)

| Offset | Length | Field | Constraints / Authentication |
| ---: | ---: | --- | --- |
| `0` | `4 B` | `magic` | `b"PQS1"` |
| `4` | `1 B` | `version` | `0x01` |
| `5` | `16 B` | `signer_fingerprint` | `SigningPublicKey.fingerprint_bytes()` |
| `21` | `2 B` | `comment_len` | `u16` BE; `0 <= comment_len <= 1,024` |
| `23` | `comment_len B` | `comment` | Valid UTF-8; rejects `\0`, control chars `Cc` (except `'\t'`), and all Unicode `Cf`, `Zl`, `Zp` bidi/format/separator code points |
| `23 + comment_len` | `32 B` | `file_digest` | `SHA3-256(target_stream)` |
| `55 + comment_len` | `3,373 B` | `signature` | RFC 10073 `CompositeSignature` |

Signature covers:

```text
digest = SHA3-256(payload[0 .. 55 + comment_len])
ctx    = b"pqvault-v3-detached-file-sha3-256"
```

Because `PQS1` and `PQV4` use distinct RFC 10073 context strings (`pqvault-v3-detached-file-sha3-256` vs. `pqvault-v4-composite-stream`), signatures cannot be replayed across container types.

---

## 5. CLI Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | Success |
| `1` | General error, I/O failure, container syntax error, or CLI usage error (including missing `--verify` / `--no-verify` on `decrypt`) |
| `2` | Cryptographic verification failure (invalid signature, AEAD tag failure, missing signature under `--verify`, signer or recipient fingerprint mismatch, file digest mismatch, non-contributory X25519) |
| `3` | Key unlock failure, wrong passphrase, passphrase `< 12` characters on creation/rotation, non-interactive stdin prompt failure, or malformed `PQK2` key |
| `4` | Refused to overwrite an existing destination path without `--force` |
