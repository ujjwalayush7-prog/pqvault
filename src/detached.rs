//! Standalone detached file signatures (`PQS1`) using RFC 10073 composite
//! `id-MLDSA65-Ed25519-SHA512` with authenticated trusted comments and strict domain separation.
//!
//! Binary payload inside Base64 PEM armor (`-----BEGIN PQVAULT DETACHED SIGNATURE-----`):
//! - `magic`: `b"PQS1"` (`4 B`)
//! - `version`: `0x01` (`1 B`)
//! - `signer_fingerprint`: raw `16 B` `SigningPublicKey::fingerprint_bytes()`
//! - `comment_len`: `u16` BE (`2 B`, `0..=1024`)
//! - `comment`: validated UTF-8 without NUL or disallowed control characters (`0..=1024 B`)
//! - `file_digest`: `SHA3-256(file_bytes)` (`32 B`)
//! - `signature`: RFC 10073 `CompositeSignature` (`3,373 B`) over
//!   `SHA3-256(metadata_before_sig)` using domain context `b"pqvault-v3-detached-file-sha3-256"`

use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::Path;

use sha3::{Digest, Sha3_256};

use crate::keys::{format_pem, parse_pem_block};
use crate::sign::{
    self, COMPOSITE_SIG_LEN, CompositeSignature, SigningPrivateKey, SigningPublicKey,
};
use crate::{PqVaultError, Result, ct_eq_slice, format_fingerprint_hex, read_bounded_utf8_file};

pub const DETACHED_MAGIC: [u8; 4] = *b"PQS1";
pub const DETACHED_VERSION: u8 = 0x01;
pub const DETACHED_PEM_LABEL: &str = "PQVAULT DETACHED SIGNATURE";
pub const DETACHED_SIGNING_CONTEXT: &[u8] = b"pqvault-v3-detached-file-sha3-256";

pub const FINGERPRINT_LEN: usize = 16;
pub const FILE_DIGEST_LEN: usize = 32;
pub const MAX_COMMENT_LEN: usize = 1024;
pub const MAX_DETACHED_SIG_FILE_BYTES: u64 = 16 * 1024; // 16 KiB cap
const STREAM_HASH_CHUNK_BYTES: usize = 64 * 1024;

// Fixed sizes before and after the variable-length trusted comment:
// magic (4) + version (1) + fingerprint (16) + comment_len (2) = 23 bytes
const HEADER_PREFIX_LEN: usize = 4 + 1 + FINGERPRINT_LEN + 2;

/// Parsed detached `PQS1` signature structure.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedDetachedSignature {
    pub signer_fingerprint: [u8; FINGERPRINT_LEN],
    pub comment: String,
    pub file_digest: [u8; FILE_DIGEST_LEN],
    pub metadata_bytes: Vec<u8>,
    pub signature: CompositeSignature,
}

/// Verified detached signature metadata returned on successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDetachedSignature {
    pub signer_fingerprint: String,
    pub file_digest: [u8; FILE_DIGEST_LEN],
    pub comment: Option<String>,
}

/// Validate a trusted comment: `<= 1024` UTF-8 bytes, no NUL bytes (`\0`),
/// and no control characters other than standard spaces (`' '`) and tabs (`'\t'`).
pub fn validate_trusted_comment(comment: &str) -> Result<()> {
    if comment.len() > MAX_COMMENT_LEN {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "trusted comment length {} exceeds maximum {MAX_COMMENT_LEN} bytes",
            comment.len()
        )));
    }
    for ch in comment.chars() {
        if ch == '\0' || (ch.is_control() && ch != '\t') {
            return Err(PqVaultError::InvalidDetachedSignature(format!(
                "trusted comment contains disallowed control character U+{:04X}",
                ch as u32
            )));
        }
    }
    Ok(())
}

/// Stream-hash any `Read` source in constant 64 KiB chunks into `Sha3_256`.
pub fn hash_stream<R: Read>(reader: &mut R) -> Result<[u8; FILE_DIGEST_LEN]> {
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; STREAM_HASH_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PqVaultError::Io(e)),
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; FILE_DIGEST_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn build_metadata_bytes(
    signer_fingerprint: &[u8; FINGERPRINT_LEN],
    comment: &str,
    file_digest: &[u8; FILE_DIGEST_LEN],
) -> Result<Vec<u8>> {
    validate_trusted_comment(comment)?;
    let comment_bytes = comment.as_bytes();
    let comment_len_u16 = u16::try_from(comment_bytes.len()).map_err(|_| {
        PqVaultError::InvalidDetachedSignature("trusted comment length overflows u16".into())
    })?;

    let total_meta_len = HEADER_PREFIX_LEN
        .checked_add(comment_bytes.len())
        .and_then(|v| v.checked_add(FILE_DIGEST_LEN))
        .ok_or_else(|| PqVaultError::InvalidDetachedSignature("metadata length overflow".into()))?;

    let mut meta = Vec::with_capacity(total_meta_len);
    meta.extend_from_slice(&DETACHED_MAGIC);
    meta.push(DETACHED_VERSION);
    meta.extend_from_slice(signer_fingerprint);
    meta.extend_from_slice(&comment_len_u16.to_be_bytes());
    meta.extend_from_slice(comment_bytes);
    meta.extend_from_slice(file_digest);
    Ok(meta)
}

/// Sign a stream in constant RAM (64 KiB chunks) into `(file_digest, armored_pem)`.
pub fn sign_stream_with_digest<R: Read>(
    sk: &SigningPrivateKey,
    reader: &mut R,
    comment: Option<&str>,
) -> Result<([u8; FILE_DIGEST_LEN], String)> {
    let comment_str = comment.unwrap_or("");
    validate_trusted_comment(comment_str)?;

    let file_digest = hash_stream(reader)?;
    let expanded = sign::expand_signing_key(sk);
    let signer_fp = expanded.pk.fingerprint_bytes();

    let meta = build_metadata_bytes(&signer_fp, comment_str, &file_digest)?;
    let meta_digest = Sha3_256::digest(&meta);
    let sig = sign::sign_with_context(sk, &meta_digest, DETACHED_SIGNING_CONTEXT)?;

    let payload_len = meta
        .len()
        .checked_add(COMPOSITE_SIG_LEN)
        .ok_or_else(|| PqVaultError::InvalidDetachedSignature("payload length overflow".into()))?;
    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&meta);
    payload.extend_from_slice(sig.as_bytes());

    let armored = format_pem(DETACHED_PEM_LABEL, &payload);
    Ok((file_digest, (*armored).clone()))
}

/// Sign a stream in constant RAM (64 KiB chunks) into an armored `PQS1` PEM signature string.
pub fn sign_stream<R: Read>(
    sk: &SigningPrivateKey,
    reader: &mut R,
    comment: Option<&str>,
) -> Result<String> {
    let (_, armored) = sign_stream_with_digest(sk, reader, comment)?;
    Ok(armored)
}

/// Sign `in_path` in constant RAM and write the armored `PQS1` detached signature to `out_sig_path`.
pub fn sign_file(
    sk: &SigningPrivateKey,
    in_path: &Path,
    out_sig_path: &Path,
    comment: Option<&str>,
) -> Result<[u8; FILE_DIGEST_LEN]> {
    let file = File::open(in_path)?;
    let mut reader = BufReader::with_capacity(STREAM_HASH_CHUNK_BYTES, file);
    let (file_digest, armored) = sign_stream_with_digest(sk, &mut reader, comment)?;

    if let Some(parent) = out_sig_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_sig_path, armored.as_bytes())?;
    Ok(file_digest)
}

/// Strictly parse and validate a `PQS1` armored PEM detached signature string.
pub fn parse_detached_signature_pem(armored: &str) -> Result<ParsedDetachedSignature> {
    if (armored.len() as u64) > MAX_DETACHED_SIG_FILE_BYTES {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "detached signature is {} bytes (exceeds strict {}-byte cap)",
            armored.len(),
            MAX_DETACHED_SIG_FILE_BYTES
        )));
    }

    let decoded = parse_pem_block(armored, DETACHED_PEM_LABEL)
        .map_err(|e| PqVaultError::InvalidDetachedSignature(format!("invalid PEM armor: {e}")))?;

    let min_payload_len = HEADER_PREFIX_LEN
        .checked_add(FILE_DIGEST_LEN)
        .and_then(|v| v.checked_add(COMPOSITE_SIG_LEN))
        .ok_or_else(|| PqVaultError::InvalidDetachedSignature("minimum size overflow".into()))?;
    if decoded.len() < min_payload_len {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "decoded PQS1 payload truncated ({} bytes, minimum {min_payload_len})",
            decoded.len()
        )));
    }

    if decoded[0..4] != DETACHED_MAGIC {
        return Err(PqVaultError::InvalidDetachedSignature(
            "missing PQS1 magic prefix".into(),
        ));
    }
    if decoded[4] != DETACHED_VERSION {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "unsupported PQS1 version 0x{:02x} (expected 0x01)",
            decoded[4]
        )));
    }

    let fp_end = 5 + FINGERPRINT_LEN;
    let signer_fingerprint: [u8; FINGERPRINT_LEN] = decoded[5..fp_end]
        .try_into()
        .map_err(|_| PqVaultError::InvalidDetachedSignature("bad fingerprint slice".into()))?;

    let comment_len_u16 = u16::from_be_bytes(
        decoded[fp_end..HEADER_PREFIX_LEN]
            .try_into()
            .map_err(|_| PqVaultError::InvalidDetachedSignature("bad comment_len slice".into()))?,
    );
    let comment_len = usize::from(comment_len_u16);
    if comment_len > MAX_COMMENT_LEN {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "trusted comment length {comment_len} exceeds maximum {MAX_COMMENT_LEN}"
        )));
    }

    let expected_total_len = HEADER_PREFIX_LEN
        .checked_add(comment_len)
        .and_then(|v| v.checked_add(FILE_DIGEST_LEN))
        .and_then(|v| v.checked_add(COMPOSITE_SIG_LEN))
        .ok_or_else(|| PqVaultError::InvalidDetachedSignature("payload length overflow".into()))?;
    if decoded.len() != expected_total_len {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "decoded PQS1 payload length {} does not match expected {expected_total_len}",
            decoded.len()
        )));
    }

    let comment_start = HEADER_PREFIX_LEN;
    let comment_end = comment_start + comment_len;
    let comment = std::str::from_utf8(&decoded[comment_start..comment_end])
        .map_err(|_| {
            PqVaultError::InvalidDetachedSignature("trusted comment is not valid UTF-8".into())
        })?
        .to_string();
    validate_trusted_comment(&comment)?;

    let digest_end = comment_end + FILE_DIGEST_LEN;
    let file_digest: [u8; FILE_DIGEST_LEN] = decoded[comment_end..digest_end]
        .try_into()
        .map_err(|_| PqVaultError::InvalidDetachedSignature("bad file_digest slice".into()))?;

    let metadata_bytes = decoded[..digest_end].to_vec();
    let signature = CompositeSignature::from_bytes(&decoded[digest_end..])
        .map_err(|e| PqVaultError::InvalidDetachedSignature(e.to_string()))?;

    Ok(ParsedDetachedSignature {
        signer_fingerprint,
        comment,
        file_digest,
        metadata_bytes,
        signature,
    })
}

/// Strictly verify an armored `PQS1` signature string against a target stream.
pub fn verify_stream<R: Read>(
    pk: &SigningPublicKey,
    reader: &mut R,
    armored_sig: &str,
) -> Result<VerifiedDetachedSignature> {
    let parsed = parse_detached_signature_pem(armored_sig)?;
    let expected_fp = pk.fingerprint_bytes();
    if !ct_eq_slice(&parsed.signer_fingerprint, &expected_fp) {
        return Err(PqVaultError::SignerFingerprintMismatch);
    }

    let actual_digest = hash_stream(reader)?;
    if !ct_eq_slice(&actual_digest, &parsed.file_digest) {
        return Err(PqVaultError::DigestMismatch);
    }

    let meta_digest = Sha3_256::digest(&parsed.metadata_bytes);
    sign::verify_with_context(
        pk,
        &meta_digest,
        DETACHED_SIGNING_CONTEXT,
        &parsed.signature,
    )?;

    Ok(VerifiedDetachedSignature {
        signer_fingerprint: format_fingerprint_hex(&parsed.signer_fingerprint),
        file_digest: parsed.file_digest,
        comment: if parsed.comment.is_empty() {
            None
        } else {
            Some(parsed.comment)
        },
    })
}

/// Strictly verify `sig_path` (<= 16 KiB) against `in_path` (streamed in 64 KiB chunks).
pub fn verify_file(
    pk: &SigningPublicKey,
    in_path: &Path,
    sig_path: &Path,
) -> Result<VerifiedDetachedSignature> {
    let armored = read_bounded_utf8_file(
        sig_path,
        MAX_DETACHED_SIG_FILE_BYTES,
        PqVaultError::InvalidDetachedSignature,
    )?;
    let file = File::open(in_path)?;
    let mut reader = BufReader::with_capacity(STREAM_HASH_CHUNK_BYTES, file);
    verify_stream(pk, &mut reader, &armored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn detached_pqs1_round_trip_and_tamper_checks() {
        let (pk, sk) = sign::generate_keypair().expect("keygen");
        let (other_pk, _other_sk) = sign::generate_keypair().expect("other keygen");
        let payload = b"release artifact payload v3";
        let comment = "release v1.0\tverified-build";

        let mut reader = Cursor::new(payload);
        let armored = sign_stream(&sk, &mut reader, Some(comment)).expect("sign stream");

        // Valid verification
        let mut verify_reader = Cursor::new(payload);
        let verified = verify_stream(&pk, &mut verify_reader, &armored).expect("verify");
        assert_eq!(verified.comment.as_deref(), Some(comment));
        assert_eq!(verified.signer_fingerprint, pk.fingerprint());

        // Wrong public key -> SignerFingerprintMismatch
        let mut wrong_pk_reader = Cursor::new(payload);
        assert!(matches!(
            verify_stream(&other_pk, &mut wrong_pk_reader, &armored),
            Err(PqVaultError::SignerFingerprintMismatch)
        ));

        // Modified target payload -> DigestMismatch
        let mut bad_payload_reader = Cursor::new(b"release artifact payload v4");
        assert!(matches!(
            verify_stream(&pk, &mut bad_payload_reader, &armored),
            Err(PqVaultError::DigestMismatch)
        ));

        // Disallowed control characters in trusted comment
        assert!(validate_trusted_comment("ok\nnewline").is_err());
        assert!(validate_trusted_comment("ok\0nul").is_err());
        assert!(validate_trusted_comment(&"a".repeat(1025)).is_err());
        assert!(validate_trusted_comment("spaces and\ttabs ok").is_ok());
    }
}
