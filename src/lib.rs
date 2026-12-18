//! `pqvault` v3: practical post-RSA encryption, decryption, and digital signing library.
//!
//! Combines:
//! - Spec-compliant IETF X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`: X25519 + ML-KEM-768)
//!   with 32-byte private seeds expanded via SHAKE256
//! - Composite digital signatures: RFC 10073 `id-MLDSA65-Ed25519-SHA512`
//!   (FIPS 204 ML-DSA-65 + Ed25519 over `M'`, 64-byte composite seed)
//! - Argon2id + AES-256-GCM encrypted private keys at rest (`PQK2`)
//! - Constant-RAM 64 KiB chunked STREAM-style AES-256-GCM encryption (`PQV3`)

use thiserror::Error;

pub mod bench;
pub mod detached;
pub mod envelope;
pub mod kem;
pub mod keys;
pub mod sign;

/// Unified error type for `pqvault` cryptographic, format, and I/O operations.
#[derive(Debug, Error)]
pub enum PqVaultError {
    #[error("OS random number generator failure: {0}")]
    Rng(String),

    #[error("invalid ML-KEM-768 public key")]
    InvalidMlKemPublicKey,

    #[error("non-contributory X25519 key exchange")]
    NonContributoryX25519,

    #[error("composite signature signing failed: {0}")]
    SigningFailed(String),

    #[error("composite signature verification failed")]
    SignatureVerificationFailed,

    #[error("signature verification requested (--verify), but envelope is unsigned")]
    MissingSignature,

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD decryption/authentication failed (tampered stream, header/AAD, or wrong key)")]
    AuthenticationFailed,

    #[error("invalid passphrase or corrupted encrypted private key")]
    InvalidPassphrase,

    #[error("Argon2id key derivation error: {0}")]
    Argon2(String),

    #[error("passphrase input error: {0}")]
    PassphraseInput(String),

    #[error("invalid armored key format: {0}")]
    InvalidKeyFormat(String),

    #[error("invalid PQV3 envelope format: {0}")]
    InvalidEnvelope(String),

    #[error("invalid PQS1 detached signature format: {0}")]
    InvalidDetachedSignature(String),

    #[error("detached signature signer fingerprint mismatch (wrong public key supplied)")]
    SignerFingerprintMismatch,

    #[error(
        "detached signature digest mismatch (target file modified or does not match signature)"
    )]
    DigestMismatch,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `pqvault`.
pub type Result<T> = std::result::Result<T, PqVaultError>;

/// Fill a mutable byte slice from the OS CSPRNG without panicking.
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| PqVaultError::Rng(e.to_string()))
}

/// Compute raw 16-byte domain-separated public key fingerprint:
/// `SHA3-256(role_tag || pk_bytes)[..16]`.
pub(crate) fn compute_public_key_fingerprint_bytes(role_tag: &[u8], pk_bytes: &[u8]) -> [u8; 16] {
    use sha3::{Digest, Sha3_256};

    let mut hasher = Sha3_256::new();
    hasher.update(role_tag);
    hasher.update(pk_bytes);
    let digest = hasher.finalize();

    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Format a 16-byte fingerprint into uppercase hyphenated hex groups.
pub(crate) fn format_fingerprint_hex(fp: &[u8; 16]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(39);
    let (chunks, _) = fp.as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        if idx > 0 {
            out.push('-');
        }
        let _ = write!(out, "{:02X}{:02X}", chunk[0], chunk[1]);
    }
    out
}

/// Read a UTF-8 file with a strict upper size bound enforced both on file metadata
/// and via `Read::take`, preventing unbounded memory allocation on hostile files.
pub(crate) fn read_bounded_utf8_file<F>(
    path: &std::path::Path,
    max_bytes: u64,
    too_large_err: F,
) -> Result<zeroize::Zeroizing<String>>
where
    F: FnOnce(String) -> PqVaultError,
{
    use std::fs::File;
    use std::io::Read;
    use zeroize::Zeroizing;

    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > max_bytes {
        return Err(too_large_err(format!(
            "file {} is {} bytes (exceeds strict {}-byte safety cap)",
            path.display(),
            meta_len,
            max_bytes
        )));
    }

    let cap = usize::try_from(max_bytes).unwrap_or(65_536);
    let mut raw = Zeroizing::new(Vec::with_capacity(cap.min(meta_len as usize)));
    let limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| PqVaultError::Io(std::io::Error::other("size limit overflow")))?;
    file.take(limit).read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_bytes {
        return Err(too_large_err(format!(
            "file {} exceeds strict {}-byte safety cap",
            path.display(),
            max_bytes
        )));
    }

    let s = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| too_large_err(format!("file {} is not valid UTF-8", path.display())))?;
    Ok(Zeroizing::new(s))
}

/// Constant-time byte-slice equality check for fixed-length hashes and fingerprints.
pub(crate) fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
