//! Standalone detached file signatures (`PQS1`) using RFC 10073 composite
//! `id-MLDSA65-Ed25519-SHA512` with authenticated trusted comments and strict domain separation.
//!
//! Binary payload inside Base64 PEM armor (`-----BEGIN PQVAULT DETACHED SIGNATURE-----`):
//! - `magic`: `b"PQS1"` (`4 B`)
//! - `version`: `0x01` (`1 B`)
//! - `signer_fingerprint`: raw `16 B` `SigningPublicKey::fingerprint_bytes()`
//! - `comment_len`: `u16` BE (`2 B`, `0..=1024`)
//! - `comment`: validated UTF-8 without NUL, disallowed control chars (`Cc`), or Unicode
//!   bidi/format/separator chars (`Cf`, `Zl`, `Zp`) (`0..=1024 B`)
//! - `file_digest`: `SHA3-256(file_bytes)` (`32 B`)
//! - `signature`: RFC 10073 `CompositeSignature` (`3,373 B`) over
//!   `SHA3-256(metadata_before_sig)` using domain context `b"pqvault-v3-detached-file-sha3-256"`

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE;
use sha3::{Digest, Sha3_256};

use crate::fs_util::{FileAccess, ensure_can_write, write_atomic_bytes};
use crate::keys::{format_pem, parse_pem_block};
use crate::sign::{
    self, COMPOSITE_SIG_LEN, CompositeSignature, SigningPrivateKey, SigningPublicKey,
};
use crate::{
    PqVaultError, Result, ct_eq_slice, fill_os_random, format_fingerprint_hex,
    read_bounded_utf8_file,
};

pub const DETACHED_MAGIC: [u8; 4] = *b"PQS1";
pub const DETACHED_VERSION: u8 = 0x01;
pub const DETACHED_PEM_LABEL: &str = "PQVAULT DETACHED SIGNATURE";
pub const DETACHED_SIGNING_CONTEXT: &[u8] = b"pqvault-v3-detached-file-sha3-256";

pub const FINGERPRINT_LEN: usize = 16;
pub const FILE_DIGEST_LEN: usize = 32;
pub const MAX_COMMENT_LEN: usize = 1024;
pub const MAX_DETACHED_SIG_FILE_BYTES: u64 = 16 * 1024; // 16 KiB cap
const STREAM_HASH_CHUNK_BYTES: usize = 64 * 1024;

// Fixed sizes before the variable-length trusted comment:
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

/// Returns `true` if `ch` is a Unicode Format (`Cf`), Line Separator (`Zl`), or Paragraph
/// Separator (`Zp`) code point — covering all bidi embeddings/overrides/isolates
/// (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`), BOM/ZWSP (`U+FEFF`,
/// `U+200B..=U+200D`), and invisible/tag formatting code points.
#[inline]
fn is_unicode_format_or_separator(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Validate a trusted comment: `<= 1024` UTF-8 bytes, no NUL bytes (`\0`),
/// no disallowed control characters (`Cc` except `'\t'`), and no Unicode bidi /
/// format / separator characters (`Cf`, `Zl`, `Zp`).
pub fn validate_trusted_comment(comment: &str) -> Result<()> {
    if comment.len() > MAX_COMMENT_LEN {
        return Err(PqVaultError::InvalidDetachedSignature(format!(
            "trusted comment length {} exceeds maximum {MAX_COMMENT_LEN} bytes",
            comment.len()
        )));
    }
    for ch in comment.chars() {
        if ch == '\0' || (ch.is_control() && ch != '\t') || is_unicode_format_or_separator(ch) {
            return Err(PqVaultError::InvalidDetachedSignature(format!(
                "trusted comment contains disallowed control or format character U+{:04X}",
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

/// Deterministically sign a stream using explicit ML-DSA signing randomness,
/// returning `(file_digest, armored_pem)`. Useful for golden format tests.
pub fn sign_stream_deterministic<R: Read>(
    sk: &SigningPrivateKey,
    reader: &mut R,
    comment: Option<&str>,
    mldsa_rand: [u8; SIGNING_RANDOMNESS_SIZE],
) -> Result<([u8; FILE_DIGEST_LEN], String)> {
    let comment_str = comment.unwrap_or_default();
    validate_trusted_comment(comment_str)?;

    let file_digest = hash_stream(reader)?;
    let expanded = sign::expand_signing_key(sk);
    let signer_fp = expanded.pk.fingerprint_bytes();

    let meta = build_metadata_bytes(&signer_fp, comment_str, &file_digest)?;
    let meta_digest = Sha3_256::digest(&meta);
    let sig =
        sign::sign_with_context_and_rand(sk, &meta_digest, DETACHED_SIGNING_CONTEXT, mldsa_rand)?;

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

/// Sign a stream in constant RAM (64 KiB chunks) into `(file_digest, armored_pem)`.
pub fn sign_stream_with_digest<R: Read>(
    sk: &SigningPrivateKey,
    reader: &mut R,
    comment: Option<&str>,
) -> Result<([u8; FILE_DIGEST_LEN], String)> {
    let mut rand_buf = [0u8; SIGNING_RANDOMNESS_SIZE];
    fill_os_random(&mut rand_buf)?;
    sign_stream_deterministic(sk, reader, comment, rand_buf)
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

/// Sign an arbitrary `Read` stream and atomically write the `PQS1` signature to `out_sig_path`.
pub fn sign_reader_to_file<R: Read>(
    sk: &SigningPrivateKey,
    reader: &mut R,
    out_sig_path: &Path,
    comment: Option<&str>,
    force: bool,
) -> Result<[u8; FILE_DIGEST_LEN]> {
    ensure_can_write(out_sig_path, force)?;
    let (file_digest, armored) = sign_stream_with_digest(sk, reader, comment)?;
    write_atomic_bytes(
        out_sig_path,
        armored.as_bytes(),
        FileAccess::Standard,
        force,
    )?;
    Ok(file_digest)
}

/// Sign `in_path` in constant RAM and atomically write the armored `PQS1` detached signature
/// to `out_sig_path` (refusing to overwrite unless `force` is true).
pub fn sign_file(
    sk: &SigningPrivateKey,
    in_path: &Path,
    out_sig_path: &Path,
    comment: Option<&str>,
    force: bool,
) -> Result<[u8; FILE_DIGEST_LEN]> {
    ensure_can_write(out_sig_path, force)?;
    let file = File::open(in_path)?;
    let mut reader = BufReader::with_capacity(STREAM_HASH_CHUNK_BYTES, file);
    sign_reader_to_file(sk, &mut reader, out_sig_path, comment, force)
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

/// Strictly verify `sig_path` (<= 16 KiB) against an already-opened stream.
pub fn verify_reader_against_file<R: Read>(
    pk: &SigningPublicKey,
    reader: &mut R,
    sig_path: &Path,
) -> Result<VerifiedDetachedSignature> {
    let armored = read_bounded_utf8_file(
        sig_path,
        MAX_DETACHED_SIG_FILE_BYTES,
        PqVaultError::InvalidDetachedSignature,
    )?;
    verify_stream(pk, reader, &armored)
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
        let payload = b"release artifact payload v4";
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
        let mut bad_payload_reader = Cursor::new(b"release artifact payload v5");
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

    #[test]
    fn detached_pqs1_blocks_unicode_bidi_and_format_spoofing_on_sign_and_verify() {
        let (pk, sk) = sign::generate_keypair().expect("keygen");
        let payload = b"bidi check payload";

        let bidi_comments = [
            "safe-\u{202E}txt.exe",        // RLO
            "safe-\u{2066}hidden\u{2069}", // LRI / PDI
            "ltr\u{200E}mark",
            "rtl\u{200F}mark",
            "alm\u{061C}mark",
            "zwsp\u{200B}spoof",
            "bom\u{FEFF}spoof",
            "line\u{2028}sep",
            "para\u{2029}sep",
            "soft\u{00AD}hyphen",
        ];

        for bad_comment in bidi_comments {
            assert!(
                validate_trusted_comment(bad_comment).is_err(),
                "comment {bad_comment:?} should be rejected"
            );
            let mut r = Cursor::new(payload);
            assert!(
                sign_stream(&sk, &mut r, Some(bad_comment)).is_err(),
                "sign_stream must reject {bad_comment:?}"
            );

            // Also craft a structurally signed PQS1 payload containing the bad format char and prove verify rejects it
            let file_digest = hash_stream(&mut Cursor::new(payload)).expect("hash");
            let fp = pk.fingerprint_bytes();
            let cbytes = bad_comment.as_bytes();
            let mut raw = Vec::new();
            raw.extend_from_slice(&DETACHED_MAGIC);
            raw.push(DETACHED_VERSION);
            raw.extend_from_slice(&fp);
            raw.extend_from_slice(&(cbytes.len() as u16).to_be_bytes());
            raw.extend_from_slice(cbytes);
            raw.extend_from_slice(&file_digest);
            let meta_digest = Sha3_256::digest(&raw);
            let sig =
                sign::sign_with_context(&sk, &meta_digest, DETACHED_SIGNING_CONTEXT).expect("sign");
            raw.extend_from_slice(sig.as_bytes());
            let forged_pem = format_pem(DETACHED_PEM_LABEL, &raw);
            let mut vr = Cursor::new(payload);
            assert!(
                verify_stream(&pk, &mut vr, &forged_pem).is_err(),
                "verify_stream must reject forged bidi comment {bad_comment:?}"
            );
        }
    }
}
