//! Single-pass, constant-RAM 64 KiB chunked streaming binary envelope (`PQV4`) with
//! self-delimiting STREAM-style AES-256-GCM chunks and optional RFC 10073 composite
//! ML-DSA-65 + Ed25519 signature trailers bound to both sender and recipient identities.
//!
//! Format (`PQV4`):
//!   1. Header (`1,146` bytes):
//!      `[0..4]`       Magic: `b"PQV4"` (4 B)
//!      `[4]`          Version: `0x04` (1 B)
//!      `[5]`          Flags: bit 0 (`0x01`) = signed; bits 1..7 must be 0 (1 B)
//!      `[6..10]`      Chunk size (`u32` BE, default `65,536`, valid `4096..=1048576`) (4 B)
//!      `[10..1130]`   X-Wing ciphertext (`1,120 B`: `ct_M || ct_X`)
//!      `[1130..1146]` File salt (`16 B` OS random)
//!   2. Payload key & header hash:
//!      `payload_key = SHA3-256(b"PQVAULT-V4-STREAM-KEY" || xwing_ss || file_salt)`
//!      `header_hash = SHA3-256(header_bytes)`
//!   3. Self-delimiting chunks (1 or more; even a 0-byte file emits 1 final empty chunk):
//!      Record: `chunk_flags (1 B: 0x00 intermediate | 0x01 final) || enc_len (u32 BE) || AES-256-GCM(payload_key, nonce_i, AAD_i, pt_i)`
//!      Nonce:  `[0u8; 3] || chunk_index (u64 BE) || chunk_flags (0x00 or 0x01)`
//!      AAD:    `header_hash (32 B) || chunk_index (u64 BE) || chunk_flags (0x00 or 0x01)`
//!   4. Optional trailer (when `FLAG_SIGNED` is set, `3,377` bytes):
//!      `b"PQVS" (4 B) || CompositeSign(sk, ctx="pqvault-v4-composite-stream", SHA3-256(envelope_transcript_bytes || recipient_fp (16 B) || sender_fp (16 B)))`

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::fs_util::{
    FileAccess, commit_temp_file, create_temp_alongside, create_temp_in_dir, ensure_can_write,
};
use crate::kem::{self, HybridPrivateKey, HybridPublicKey, XWING_CT_LEN};
use crate::sign::{
    self, COMPOSITE_SIG_LEN, CompositeSignature, SigningPrivateKey, SigningPublicKey,
};
use crate::{PqVaultError, Result, fill_os_random};

pub const ENVELOPE_MAGIC: [u8; 4] = *b"PQV4";
pub const LEGACY_PQV2_MAGIC: [u8; 4] = *b"PQV2";
pub const LEGACY_PQV3_MAGIC: [u8; 4] = *b"PQV3";
pub const ENVELOPE_VERSION: u8 = 0x04;
pub const FLAG_NONE: u8 = 0x00;
pub const FLAG_SIGNED: u8 = 0x01;

pub const CHUNK_FLAG_INTERMEDIATE: u8 = 0x00;
pub const CHUNK_FLAG_FINAL: u8 = 0x01;
pub const CHUNK_RECORD_PREFIX_LEN: usize = 5; // 1 B chunk_flags + 4 B enc_len BE

pub const DEFAULT_CHUNK_SIZE: usize = 65_536;
pub const MIN_CHUNK_SIZE: usize = 4_096;
pub const MAX_CHUNK_SIZE: usize = 1_048_576;

pub const FILE_SALT_LEN: usize = 16;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const CHUNK_AAD_LEN: usize = 32 + 8 + 1; // header_hash || chunk_index || chunk_flags

pub const OFF_MAGIC: usize = 0;
pub const OFF_VERSION: usize = 4;
pub const OFF_FLAGS: usize = 5;
pub const OFF_CHUNK_SIZE: usize = 6;
pub const OFF_XWING_CT: usize = 10;
pub const OFF_FILE_SALT: usize = OFF_XWING_CT + XWING_CT_LEN;
pub const ENVELOPE_HEADER_LEN: usize = OFF_FILE_SALT + FILE_SALT_LEN; // 1,146 bytes

pub const FOOTER_MAGIC: [u8; 4] = *b"PQVS";
pub const ENVELOPE_FOOTER_LEN: usize = 4 + COMPOSITE_SIG_LEN; // 3,377 bytes

const STREAM_KEY_DOMAIN: &[u8] = b"PQVAULT-V4-STREAM-KEY";

/// Verification outcome reported after [`open_file_atomic`] / [`open_reader_to_writer_atomic`].
///
/// Atomic commit/spooling is always gated on full AEAD chunk authentication; composite signature
/// verification is enforced only when `expected_signer` is `Some`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Envelope was signed and strictly verified against the expected `--verify` key
    /// AND both recipient and sender identities matched the signed transcript.
    Verified,
    /// Envelope carries a signature, but `--no-verify` was explicitly passed.
    PresentUnverified,
    /// Envelope is unsigned.
    Unsigned,
}

/// Header metadata extracted by [`inspect_reader`] / [`inspect_file`] without decrypting payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeInfo {
    pub format: &'static str,
    pub version: u8,
    pub flags: u8,
    pub signed: bool,
    pub chunk_size: usize,
    pub kem_ct_bytes: usize,
    pub header_bytes: usize,
    pub trailer_bytes: usize,
    pub total_file_bytes: Option<u64>,
}

/// Parse a CLI chunk-size string into a validated byte count within `[4096, 1_048_576]`.
///
/// Accepts raw integers (optional `B` suffix) and case-insensitive `k`/`KiB` (`× 1,024`)
/// or `m`/`MiB` (`× 1,048,576`) suffixes.
pub fn parse_chunk_size(input: &str) -> std::result::Result<usize, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("chunk size cannot be empty".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (digits, multiplier): (&str, usize) = if let Some(s) = lower.strip_suffix("kib") {
        (s, 1024)
    } else if let Some(s) = lower.strip_suffix("mib") {
        (s, 1_048_576)
    } else if let Some(s) = lower.strip_suffix('k') {
        (s, 1024)
    } else if let Some(s) = lower.strip_suffix('m') {
        (s, 1_048_576)
    } else if let Some(s) = lower.strip_suffix('b') {
        (s, 1)
    } else {
        (lower.as_str(), 1)
    };
    let digits = digits.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid chunk size `{input}`; expected integer bytes or suffix k/KiB/m/MiB (e.g. 4k, 64KiB, 256k, 1m)"
        ));
    }
    let value = digits
        .parse::<usize>()
        .map_err(|_| format!("chunk size `{input}` overflows integer range"))?;
    let bytes = value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("chunk size `{input}` overflows integer range"))?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&bytes) {
        return Err(format!(
            "chunk size {bytes} bytes out of valid range [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}] (4 KiB..=1 MiB)"
        ));
    }
    Ok(bytes)
}

/// Inspect only the `1,146`-byte `PQV4` header from `reader` without decrypting or buffering payload data.
pub fn inspect_reader<R: Read>(
    reader: &mut R,
    total_file_bytes: Option<u64>,
) -> Result<EnvelopeInfo> {
    let mut header_raw = [0u8; ENVELOPE_HEADER_LEN];
    reader.read_exact(&mut header_raw).map_err(|_| {
        PqVaultError::InvalidEnvelope("envelope truncated before header end".into())
    })?;
    let header = Pqv4Header::parse(header_raw)?;
    let signed = header.is_signed();
    let trailer_bytes = if signed { ENVELOPE_FOOTER_LEN } else { 0 };

    if let Some(total) = total_file_bytes {
        let min_len = u64::try_from(ENVELOPE_HEADER_LEN)
            .ok()
            .and_then(|v| v.checked_add(u64::try_from(CHUNK_RECORD_PREFIX_LEN).ok()?))
            .and_then(|v| v.checked_add(u64::try_from(AEAD_TAG_LEN).ok()?))
            .and_then(|v| v.checked_add(u64::try_from(trailer_bytes).ok()?))
            .ok_or_else(|| {
                PqVaultError::InvalidEnvelope("minimum envelope size overflow".into())
            })?;
        if total < min_len {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "envelope truncated ({total} bytes < minimum {min_len} bytes for {} PQV4)",
                if signed { "signed" } else { "unsigned" }
            )));
        }
    }

    Ok(EnvelopeInfo {
        format: "PQV4",
        version: header.raw[OFF_VERSION],
        flags: header.flags,
        signed,
        chunk_size: header.chunk_size,
        kem_ct_bytes: XWING_CT_LEN,
        header_bytes: ENVELOPE_HEADER_LEN,
        trailer_bytes,
        total_file_bytes,
    })
}

/// Inspect a `PQV4` envelope file header on disk without needing any private key or reading the payload.
pub fn inspect_file(path: &Path) -> Result<EnvelopeInfo> {
    let mut file = File::open(path)?;
    let total_len = file.metadata()?.len();
    inspect_reader(&mut file, Some(total_len))
}

/// Decrypted in-memory payload along with its signature verification status.
pub struct DecryptedEnvelope {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub signature_status: SignatureStatus,
}

/// Parsed `PQV4` fixed header (`1,146` bytes).
pub struct Pqv4Header {
    pub raw: [u8; ENVELOPE_HEADER_LEN],
    pub flags: u8,
    pub chunk_size: usize,
    pub hybrid_ct: kem::HybridCiphertext,
    pub file_salt: [u8; FILE_SALT_LEN],
}

impl Pqv4Header {
    pub fn is_signed(&self) -> bool {
        (self.flags & FLAG_SIGNED) != 0
    }

    pub fn parse(raw: [u8; ENVELOPE_HEADER_LEN]) -> Result<Self> {
        let magic = &raw[OFF_MAGIC..OFF_VERSION];
        if magic == LEGACY_PQV2_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "unsupported legacy envelope version PQV2 (0x02); expected PQV4 (0x04)".into(),
            ));
        }
        if magic == LEGACY_PQV3_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "unsupported legacy envelope version PQV3 (0x03); expected PQV4 (0x04)".into(),
            ));
        }
        if magic != ENVELOPE_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "invalid magic bytes (expected PQV4)".into(),
            ));
        }
        if raw[OFF_VERSION] != ENVELOPE_VERSION {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "unsupported envelope version 0x{:02x} (expected 0x04)",
                raw[OFF_VERSION]
            )));
        }
        let flags = raw[OFF_FLAGS];
        if (flags & !FLAG_SIGNED) != 0 {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "unknown envelope flags 0x{flags:02x}"
            )));
        }

        let chunk_size_u32 = u32::from_be_bytes(
            raw[OFF_CHUNK_SIZE..OFF_XWING_CT]
                .try_into()
                .map_err(|_| PqVaultError::InvalidEnvelope("invalid chunk_size slice".into()))?,
        );
        let chunk_size = usize::try_from(chunk_size_u32)
            .map_err(|_| PqVaultError::InvalidEnvelope("chunk_size overflows usize".into()))?;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "chunk_size {chunk_size} out of safe bounds [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
            )));
        }

        let hybrid_ct = kem::HybridCiphertext::from_bytes(&raw[OFF_XWING_CT..OFF_FILE_SALT])?;
        let file_salt: [u8; FILE_SALT_LEN] = raw[OFF_FILE_SALT..ENVELOPE_HEADER_LEN]
            .try_into()
            .map_err(|_| PqVaultError::InvalidEnvelope("invalid file_salt slice".into()))?;

        Ok(Self {
            raw,
            flags,
            chunk_size,
            hybrid_ct,
            file_salt,
        })
    }
}

fn derive_stream_key(
    xwing_ss: &[u8; kem::HYBRID_SHARED_SECRET_LEN],
    file_salt: &[u8; FILE_SALT_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(STREAM_KEY_DOMAIN);
    hasher.update(xwing_ss);
    hasher.update(file_salt);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn compute_header_hash(header: &[u8; ENVELOPE_HEADER_LEN]) -> [u8; 32] {
    let digest = Sha3_256::digest(header);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[inline]
fn build_chunk_nonce(chunk_index: u64, final_flag: u8) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[3..11].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[11] = final_flag;
    nonce
}

#[inline]
fn build_chunk_aad(
    header_hash: &[u8; 32],
    chunk_index: u64,
    final_flag: u8,
) -> [u8; CHUNK_AAD_LEN] {
    let mut aad = [0u8; CHUNK_AAD_LEN];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&chunk_index.to_be_bytes());
    aad[40] = final_flag;
    aad
}

/// Fill up to `buf.len()` bytes unless clean EOF is reached first.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Write a single encrypted chunk record (`chunk_flags || enc_len_be || ct_and_tag`)
/// and update `transcript` + `bytes_written` via checked arithmetic.
#[allow(clippy::too_many_arguments)]
fn emit_chunk_record<W: Write>(
    cipher: &Aes256Gcm,
    header_hash: &[u8; 32],
    chunk_index: u64,
    chunk_flags: u8,
    plain_chunk: &mut Zeroizing<Vec<u8>>,
    writer: &mut W,
    transcript: &mut Option<Sha3_256>,
    bytes_written: &mut u64,
) -> Result<()> {
    let nonce_bytes = build_chunk_nonce(chunk_index, chunk_flags);
    let aad = build_chunk_aad(header_hash, chunk_index, chunk_flags);
    cipher
        .encrypt_in_place(&Nonce::from(nonce_bytes), &aad, &mut **plain_chunk)
        .map_err(|_| PqVaultError::EncryptionFailed)?;

    let enc_len_u32 =
        u32::try_from(plain_chunk.len()).map_err(|_| PqVaultError::EncryptionFailed)?;
    let enc_len_be = enc_len_u32.to_be_bytes();

    writer.write_all(&[chunk_flags])?;
    writer.write_all(&enc_len_be)?;
    writer.write_all(plain_chunk)?;

    let record_len = u64::try_from(CHUNK_RECORD_PREFIX_LEN)
        .ok()
        .and_then(|p| p.checked_add(u64::from(enc_len_u32)))
        .ok_or(PqVaultError::EncryptionFailed)?;
    *bytes_written = bytes_written
        .checked_add(record_len)
        .ok_or(PqVaultError::EncryptionFailed)?;

    if let Some(h) = transcript.as_mut() {
        h.update([chunk_flags]);
        h.update(enc_len_be);
        h.update(&**plain_chunk);
    }
    Ok(())
}

/// Deterministic `PQV4` streaming encryption for golden-vector testing and OS-RNG delegation.
#[allow(clippy::too_many_arguments)]
pub fn seal_stream_deterministic<R: Read, W: Write>(
    recipient_pk: &HybridPublicKey,
    reader: &mut R,
    writer: &mut W,
    signer_sk: Option<&SigningPrivateKey>,
    chunk_size: usize,
    enc_eseed: [u8; 64],
    file_salt: [u8; FILE_SALT_LEN],
    sign_rand: Option<[u8; SIGNING_RANDOMNESS_SIZE]>,
) -> Result<u64> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(PqVaultError::InvalidEnvelope(format!(
            "chunk_size {chunk_size} out of safe bounds [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )));
    }
    let chunk_size_u32 = u32::try_from(chunk_size)
        .map_err(|_| PqVaultError::InvalidEnvelope("chunk_size overflows u32".into()))?;

    let (hybrid_ct, xwing_ss) = kem::encapsulate_with_seed(recipient_pk, enc_eseed)?;
    let recipient_fp = recipient_pk.fingerprint_bytes();

    let sender_info = signer_sk.map(|sk| {
        let expanded = sign::expand_signing_key(sk);
        (sk, expanded.pk.fingerprint_bytes())
    });

    let payload_key = derive_stream_key(&xwing_ss, &file_salt);
    let flags = if sender_info.is_some() {
        FLAG_SIGNED
    } else {
        FLAG_NONE
    };

    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    header[OFF_MAGIC..OFF_VERSION].copy_from_slice(&ENVELOPE_MAGIC);
    header[OFF_VERSION] = ENVELOPE_VERSION;
    header[OFF_FLAGS] = flags;
    header[OFF_CHUNK_SIZE..OFF_XWING_CT].copy_from_slice(&chunk_size_u32.to_be_bytes());
    header[OFF_XWING_CT..OFF_FILE_SALT].copy_from_slice(&hybrid_ct.to_bytes());
    header[OFF_FILE_SALT..ENVELOPE_HEADER_LEN].copy_from_slice(&file_salt);

    writer.write_all(&header)?;
    let mut bytes_written = ENVELOPE_HEADER_LEN as u64;

    let mut transcript = sender_info.as_ref().map(|_| {
        let mut h = Sha3_256::new();
        h.update(header);
        h
    });

    let header_hash = compute_header_hash(&header);
    let cipher =
        Aes256Gcm::new_from_slice(&*payload_key).map_err(|_| PqVaultError::EncryptionFailed)?;

    let capacity = chunk_size
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk buffer capacity overflow".into()))?;
    let mut cur_buf = Zeroizing::new(Vec::with_capacity(capacity));
    let mut next_buf = Zeroizing::new(Vec::with_capacity(capacity));

    cur_buf.resize(chunk_size, 0);
    let mut cur_len = read_up_to(reader, &mut cur_buf[..chunk_size])?;
    let mut chunk_index: u64 = 0;

    if cur_len == 0 {
        // 0-byte empty stream emits 1 final empty chunk (index 0, flag 0x01).
        cur_buf.clear();
        emit_chunk_record(
            &cipher,
            &header_hash,
            0,
            CHUNK_FLAG_FINAL,
            &mut cur_buf,
            writer,
            &mut transcript,
            &mut bytes_written,
        )?;
    } else {
        loop {
            cur_buf.truncate(cur_len);
            let next_len = if cur_len == chunk_size {
                next_buf.resize(chunk_size, 0);
                read_up_to(reader, &mut next_buf[..chunk_size])?
            } else {
                0
            };

            let chunk_flags = if next_len > 0 {
                CHUNK_FLAG_INTERMEDIATE
            } else {
                CHUNK_FLAG_FINAL
            };

            emit_chunk_record(
                &cipher,
                &header_hash,
                chunk_index,
                chunk_flags,
                &mut cur_buf,
                writer,
                &mut transcript,
                &mut bytes_written,
            )?;

            if chunk_flags == CHUNK_FLAG_FINAL {
                break;
            }
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(PqVaultError::EncryptionFailed)?;
            std::mem::swap(&mut cur_buf, &mut next_buf);
            cur_len = next_len;
        }
    }

    if let (Some((sk, sender_fp)), Some(mut hasher)) = (sender_info, transcript) {
        hasher.update(recipient_fp);
        hasher.update(sender_fp);
        let digest = hasher.finalize();

        let signature = match sign_rand {
            Some(r) => {
                sign::sign_with_context_and_rand(sk, &digest, sign::STREAM_SIGNING_CONTEXT, r)?
            }
            None => sign::sign(sk, &digest)?,
        };

        writer.write_all(&FOOTER_MAGIC)?;
        writer.write_all(signature.as_bytes())?;
        let footer_u64 =
            u64::try_from(ENVELOPE_FOOTER_LEN).map_err(|_| PqVaultError::EncryptionFailed)?;
        bytes_written = bytes_written
            .checked_add(footer_u64)
            .ok_or(PqVaultError::EncryptionFailed)?;
    }

    Ok(bytes_written)
}

/// Stream-encrypt plaintext from `reader` into `writer` using `PQV4` (`64 KiB` chunks).
///
/// Uses constant ~192 KiB RAM regardless of input size and optionally appends a
/// streaming SHA3-256 + RFC 10073 composite signature trailer bound to both sender and recipient identities.
pub fn seal_stream<R: Read, W: Write>(
    recipient_pk: &HybridPublicKey,
    reader: &mut R,
    writer: &mut W,
    signer_sk: Option<&SigningPrivateKey>,
) -> Result<u64> {
    seal_stream_with_chunk_size(recipient_pk, reader, writer, signer_sk, DEFAULT_CHUNK_SIZE)
}

/// Same as [`seal_stream`], allowing custom validated chunk size (`4 KiB..=1 MiB`).
pub fn seal_stream_with_chunk_size<R: Read, W: Write>(
    recipient_pk: &HybridPublicKey,
    reader: &mut R,
    writer: &mut W,
    signer_sk: Option<&SigningPrivateKey>,
    chunk_size: usize,
) -> Result<u64> {
    let mut enc_eseed = Zeroizing::new([0u8; 64]);
    fill_os_random(&mut *enc_eseed)?;
    let mut file_salt = [0u8; FILE_SALT_LEN];
    fill_os_random(&mut file_salt)?;

    seal_stream_deterministic(
        recipient_pk,
        reader,
        writer,
        signer_sk,
        chunk_size,
        *enc_eseed,
        file_salt,
        None,
    )
}

/// Single-pass, constant-RAM streaming verify-and-decrypt for a `PQV4` stream (`R: Read` — no `Seek`).
///
/// # Security Warning
/// Because encryption is streamed single-pass before the trailing `PQVS` composite signature at EOF
/// can be verified, this internal helper writes decrypted plaintext into `writer` *before* EOF
/// signature authentication completes. External callers MUST use [`open_file_atomic`],
/// [`open_reader_to_file_atomic`], [`open_reader_to_writer_atomic`], or [`open_bytes`] so no
/// unauthenticated plaintext is ever committed or emitted.
pub(crate) fn open_stream_unverified<R: Read, W: Write>(
    recipient_sk: &HybridPrivateKey,
    reader: &mut R,
    writer: &mut W,
    expected_signer: Option<&SigningPublicKey>,
) -> Result<SignatureStatus> {
    let mut header_raw = [0u8; ENVELOPE_HEADER_LEN];
    reader.read_exact(&mut header_raw).map_err(|_| {
        PqVaultError::InvalidEnvelope("envelope truncated before header end".into())
    })?;
    let header = Pqv4Header::parse(header_raw)?;

    if expected_signer.is_some() && !header.is_signed() {
        return Err(PqVaultError::MissingSignature);
    }

    let expanded_recipient = kem::expand_decapsulation_key(recipient_sk);
    let recipient_fp = expanded_recipient.pk.fingerprint_bytes();
    let xwing_ss = kem::decapsulate_expanded(&expanded_recipient, &header.hybrid_ct)?;
    let payload_key = derive_stream_key(&xwing_ss, &header.file_salt);
    let header_hash = compute_header_hash(&header.raw);

    let max_enc_chunk = header
        .chunk_size
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| PqVaultError::InvalidEnvelope("max chunk size overflow".into()))?;

    let cipher =
        Aes256Gcm::new_from_slice(&*payload_key).map_err(|_| PqVaultError::AuthenticationFailed)?;

    let mut transcript = expected_signer.map(|_| {
        let mut h = Sha3_256::new();
        h.update(header.raw);
        h
    });

    let mut work_buf = Zeroizing::new(Vec::with_capacity(max_enc_chunk));
    let mut chunk_index: u64 = 0;

    loop {
        let mut flag_buf = [0u8; 1];
        let flag_read = read_up_to(reader, &mut flag_buf)?;
        if flag_read == 0 {
            return Err(if chunk_index == 0 {
                PqVaultError::InvalidEnvelope("envelope truncated before first chunk".into())
            } else {
                PqVaultError::AuthenticationFailed
            });
        }
        let chunk_flags = flag_buf[0];
        if chunk_flags != CHUNK_FLAG_INTERMEDIATE && chunk_flags != CHUNK_FLAG_FINAL {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "invalid chunk_flags byte 0x{chunk_flags:02x}"
            )));
        }

        let mut len_bytes = [0u8; 4];
        reader
            .read_exact(&mut len_bytes)
            .map_err(|_| PqVaultError::AuthenticationFailed)?;
        let enc_len_u32 = u32::from_be_bytes(len_bytes);
        let enc_len = usize::try_from(enc_len_u32)
            .map_err(|_| PqVaultError::InvalidEnvelope("chunk length overflows usize".into()))?;
        if enc_len < AEAD_TAG_LEN || enc_len > max_enc_chunk {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "chunk length {enc_len} out of bounds [{AEAD_TAG_LEN}, {max_enc_chunk}]"
            )));
        }

        work_buf.resize(enc_len, 0);
        reader
            .read_exact(&mut work_buf[..enc_len])
            .map_err(|_| PqVaultError::AuthenticationFailed)?;

        if let Some(ref mut h) = transcript {
            h.update([chunk_flags]);
            h.update(len_bytes);
            h.update(&work_buf[..enc_len]);
        }

        let nonce_bytes = build_chunk_nonce(chunk_index, chunk_flags);
        let aad = build_chunk_aad(&header_hash, chunk_index, chunk_flags);
        cipher
            .decrypt_in_place(&Nonce::from(nonce_bytes), &aad, &mut *work_buf)
            .map_err(|_| PqVaultError::AuthenticationFailed)?;

        writer.write_all(&work_buf)?;

        if chunk_flags == CHUNK_FLAG_FINAL {
            break;
        }
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk index overflow".into()))?;
    }

    if header.is_signed() {
        let mut footer_magic = [0u8; 4];
        reader.read_exact(&mut footer_magic).map_err(|_| {
            PqVaultError::InvalidEnvelope("truncated PQVS signature trailer".into())
        })?;
        if footer_magic != FOOTER_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "missing PQVS signature trailer magic".into(),
            ));
        }

        let mut sig_bytes = [0u8; COMPOSITE_SIG_LEN];
        reader
            .read_exact(&mut sig_bytes)
            .map_err(|_| PqVaultError::SignatureVerificationFailed)?;

        let mut trailing = [0u8; 1];
        if read_up_to(reader, &mut trailing)? != 0 {
            return Err(PqVaultError::InvalidEnvelope(
                "unexpected trailing bytes after PQVS signature trailer".into(),
            ));
        }

        match (expected_signer, transcript) {
            (Some(sign_pk), Some(mut hasher)) => {
                let sig = CompositeSignature::from_bytes(&sig_bytes)
                    .map_err(|_| PqVaultError::SignatureVerificationFailed)?;
                hasher.update(recipient_fp);
                hasher.update(sign_pk.fingerprint_bytes());
                let digest = hasher.finalize();
                sign::verify(sign_pk, &digest, &sig)?;
                Ok(SignatureStatus::Verified)
            }
            _ => Ok(SignatureStatus::PresentUnverified),
        }
    } else {
        let mut trailing = [0u8; 1];
        if read_up_to(reader, &mut trailing)? != 0 {
            return Err(PqVaultError::InvalidEnvelope(
                "unexpected trailing bytes after final PQV4 chunk".into(),
            ));
        }
        Ok(SignatureStatus::Unsigned)
    }
}

/// Stream-encrypt an arbitrary `Read` source into `out_path` atomically (synced before commit)
/// using the default `64 KiB` chunk size.
pub fn seal_reader_to_file<R: Read>(
    recipient_pk: &HybridPublicKey,
    reader: &mut R,
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
    force: bool,
) -> Result<u64> {
    seal_reader_to_file_with_chunk_size(
        recipient_pk,
        reader,
        out_path,
        signer_sk,
        DEFAULT_CHUNK_SIZE,
        force,
    )
}

/// Stream-encrypt an arbitrary `Read` source into `out_path` atomically with a validated custom
/// chunk size (`4 KiB..=1 MiB`).
pub fn seal_reader_to_file_with_chunk_size<R: Read>(
    recipient_pk: &HybridPublicKey,
    reader: &mut R,
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
    chunk_size: usize,
    force: bool,
) -> Result<u64> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(PqVaultError::InvalidEnvelope(format!(
            "chunk_size {chunk_size} out of safe bounds [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )));
    }
    ensure_can_write(out_path, force)?;
    let (temp_file, mut guard, temp_path) = create_temp_alongside(out_path, FileAccess::Standard)?;
    let written = {
        let mut writer = BufWriter::with_capacity(chunk_size, temp_file);
        let bytes =
            seal_stream_with_chunk_size(recipient_pk, reader, &mut writer, signer_sk, chunk_size)?;
        let file = writer
            .into_inner()
            .map_err(|e| PqVaultError::Io(e.into_error()))?;
        file.sync_all()?;
        bytes
    };

    commit_temp_file(&temp_path, out_path, &mut guard, force)?;
    Ok(written)
}

/// Stream-encrypt `in_path` into `out_path` atomically (`sync_all()` + overwrite refusal)
/// using the default `64 KiB` chunk size.
pub fn seal_file(
    recipient_pk: &HybridPublicKey,
    in_path: &Path,
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
    force: bool,
) -> Result<(u64, u64)> {
    seal_file_with_chunk_size(
        recipient_pk,
        in_path,
        out_path,
        signer_sk,
        DEFAULT_CHUNK_SIZE,
        force,
    )
}

/// Stream-encrypt `in_path` into `out_path` atomically with a validated custom chunk size (`4 KiB..=1 MiB`).
pub fn seal_file_with_chunk_size(
    recipient_pk: &HybridPublicKey,
    in_path: &Path,
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
    chunk_size: usize,
    force: bool,
) -> Result<(u64, u64)> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(PqVaultError::InvalidEnvelope(format!(
            "chunk_size {chunk_size} out of safe bounds [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )));
    }
    ensure_can_write(out_path, force)?;
    let in_file = File::open(in_path)?;
    let input_len = in_file.metadata()?.len();
    let mut reader = BufReader::with_capacity(chunk_size, in_file);
    let written = seal_reader_to_file_with_chunk_size(
        recipient_pk,
        &mut reader,
        out_path,
        signer_sk,
        chunk_size,
        force,
    )?;
    Ok((input_len, written))
}

/// Stream-decrypt `reader` single-pass into a `0600` temp file, syncing and atomically
/// committing to `out_path` ONLY after full AEAD chunk authentication (and optional composite
/// signature verification when `expected_signer` is `Some`) succeeds.
pub fn open_reader_to_file_atomic<R: Read>(
    recipient_sk: &HybridPrivateKey,
    reader: &mut R,
    out_path: &Path,
    expected_signer: Option<&SigningPublicKey>,
    force: bool,
) -> Result<(u64, SignatureStatus)> {
    ensure_can_write(out_path, force)?;
    let (temp_file, mut guard, temp_path) = create_temp_alongside(out_path, FileAccess::Secret)?;
    let (sig_status, out_len) = {
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, temp_file);
        let status = open_stream_unverified(recipient_sk, reader, &mut writer, expected_signer)?;
        let file = writer
            .into_inner()
            .map_err(|e| PqVaultError::Io(e.into_error()))?;
        file.sync_all()?;
        let len = file.metadata()?.len();
        (status, len)
    };

    commit_temp_file(&temp_path, out_path, &mut guard, force)?;
    Ok((out_len, sig_status))
}

/// Stream-decrypt `in_path` into a `0600` sibling temp file, atomically committing to `out_path`
/// only after full AEAD chunk authentication (and optional composite signature verification when
/// `expected_signer` is `Some`) succeeds.
pub fn open_file_atomic(
    recipient_sk: &HybridPrivateKey,
    in_path: &Path,
    out_path: &Path,
    expected_signer: Option<&SigningPublicKey>,
    force: bool,
) -> Result<(u64, SignatureStatus)> {
    ensure_can_write(out_path, force)?;
    let in_file = File::open(in_path)?;
    let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, in_file);
    open_reader_to_file_atomic(recipient_sk, &mut reader, out_path, expected_signer, force)
}

/// Stream-decrypt `reader` into an ephemeral `0600` temp file in `$TMPDIR` first, emitting
/// plaintext to `stdout_writer` ONLY after every AEAD chunk tag (and optional composite signature
/// when `expected_signer` is `Some`) authenticates cleanly.
pub fn open_reader_to_writer_atomic<R: Read, W: Write>(
    recipient_sk: &HybridPrivateKey,
    reader: &mut R,
    stdout_writer: &mut W,
    expected_signer: Option<&SigningPublicKey>,
) -> Result<(u64, SignatureStatus)> {
    let temp_root = std::env::temp_dir();
    let (temp_file, _guard, _temp_path) = create_temp_in_dir(&temp_root, FileAccess::Secret)?;

    let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, temp_file);
    let status = open_stream_unverified(recipient_sk, reader, &mut writer, expected_signer)?;
    let mut file = writer
        .into_inner()
        .map_err(|e| PqVaultError::Io(e.into_error()))?;
    let out_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;

    let mut buf = Zeroizing::new(vec![0u8; DEFAULT_CHUNK_SIZE]);
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => stdout_writer.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PqVaultError::Io(e)),
        }
    }
    stdout_writer.flush()?;
    Ok((out_len, status))
}

/// Convenience in-memory `PQV4` encryption.
pub fn seal_bytes(
    recipient_pk: &HybridPublicKey,
    plaintext: &[u8],
    signer_sk: Option<&SigningPrivateKey>,
) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(plaintext);
    let mut out = Vec::new();
    seal_stream(recipient_pk, &mut reader, &mut out, signer_sk)?;
    Ok(out)
}

/// Convenience in-memory `PQV4` verification and decryption.
pub fn open_bytes(
    recipient_sk: &HybridPrivateKey,
    raw_envelope: &[u8],
    expected_signer: Option<&SigningPublicKey>,
) -> Result<DecryptedEnvelope> {
    let mut reader = Cursor::new(raw_envelope);
    let mut plaintext = Zeroizing::new(Vec::new());
    let signature_status =
        open_stream_unverified(recipient_sk, &mut reader, &mut *plaintext, expected_signer)?;
    Ok(DecryptedEnvelope {
        plaintext,
        signature_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn deterministic_pattern(len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xFF) as u8;
        }
        data
    }

    #[test]
    fn streaming_round_trip_empty_exact_boundary_plus_one_and_3mb() {
        let (bob_pk, bob_sk) = kem::generate_keypair().expect("bob kem keygen");
        let (alice_sign_pk, alice_sign_sk) = sign::generate_keypair().expect("alice sign keygen");

        // 0-byte, 64 KiB exact boundary, 64 KiB + 1, and 3 MiB multi-chunk payloads
        for &size in &[0usize, 65_536, 65_537, 3 * 1024 * 1024] {
            let payload = deterministic_pattern(size);

            // Unsigned
            let env_unsigned = seal_bytes(&bob_pk, &payload, None).expect("seal unsigned");
            let dec_unsigned = open_bytes(&bob_sk, &env_unsigned, None).expect("open unsigned");
            assert_eq!(&*dec_unsigned.plaintext, &payload);
            assert_eq!(dec_unsigned.signature_status, SignatureStatus::Unsigned);

            // Signed + strictly verified
            let env_signed =
                seal_bytes(&bob_pk, &payload, Some(&alice_sign_sk)).expect("seal signed");
            let dec_signed =
                open_bytes(&bob_sk, &env_signed, Some(&alice_sign_pk)).expect("open signed");
            assert_eq!(&*dec_signed.plaintext, &payload);
            assert_eq!(dec_signed.signature_status, SignatureStatus::Verified);
        }
    }

    #[test]
    fn streaming_tamper_chunk_swap_truncation_header_and_signature_fail_atomically() {
        let (bob_pk, bob_sk) = kem::generate_keypair().expect("bob keygen");
        let (_eve_pk, eve_sk) = kem::generate_keypair().expect("eve keygen");
        let (alice_sign_pk, alice_sign_sk) = sign::generate_keypair().expect("alice sign keygen");

        // 3 chunks (65,536 + 65,536 + 18,928 = 150,000 bytes)
        let payload = deterministic_pattern(150_000);
        let env_unsigned = seal_bytes(&bob_pk, &payload, None).expect("seal unsigned");

        // Chunk record layout: chunk_flags (1) || enc_len (4) || ct_and_tag (enc_len)
        let c0_start = ENVELOPE_HEADER_LEN;
        let c0_len = u32::from_be_bytes(
            env_unsigned[c0_start + 1..c0_start + 5]
                .try_into()
                .expect("c0 len"),
        ) as usize;
        let c1_start = c0_start + CHUNK_RECORD_PREFIX_LEN + c0_len;
        let c1_len = u32::from_be_bytes(
            env_unsigned[c1_start + 1..c1_start + 5]
                .try_into()
                .expect("c1 len"),
        ) as usize;
        let c2_start = c1_start + CHUNK_RECORD_PREFIX_LEN + c1_len;
        let c2_len = u32::from_be_bytes(
            env_unsigned[c2_start + 1..c2_start + 5]
                .try_into()
                .expect("c2 len"),
        ) as usize;
        assert_eq!(
            c2_start + CHUNK_RECORD_PREFIX_LEN + c2_len,
            env_unsigned.len()
        );

        // 1) Flip 1 bit in chunk #2
        let mut bad_chunk = env_unsigned.clone();
        bad_chunk[c1_start + CHUNK_RECORD_PREFIX_LEN + 123] ^= 0x01;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_chunk, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 2) Swap two equal-sized chunks (chunk 0 and chunk 1)
        assert_eq!(c0_len, c1_len);
        let mut swapped = env_unsigned.clone();
        let (left, right) = swapped.split_at_mut(c1_start);
        left[c0_start..c1_start].swap_with_slice(&mut right[..CHUNK_RECORD_PREFIX_LEN + c1_len]);
        assert!(matches!(
            open_bytes(&bob_sk, &swapped, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 3) Truncate the final chunk (chunk 2) so chunk 1 ends at EOF without a final flag
        let truncated = env_unsigned[..c2_start].to_vec();
        assert!(matches!(
            open_bytes(&bob_sk, &truncated, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 4) Modify chunk_flags byte of chunk 1 from 0x00 to 0x01 -> AEAD rejects
        let mut bad_flag = env_unsigned.clone();
        bad_flag[c1_start] = CHUNK_FLAG_FINAL;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_flag, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 5) Modify header (salt byte, bound via header_hash in chunk AAD)
        let mut bad_header = env_unsigned.clone();
        bad_header[OFF_FILE_SALT] ^= 0x01;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_header, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 6) Flip 1 bit in X-Wing ciphertext inside header
        let mut bad_kem = env_unsigned.clone();
        bad_kem[OFF_XWING_CT + 10] ^= 0x80;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_kem, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 7) Wrong recipient key
        assert!(matches!(
            open_bytes(&eve_sk, &env_unsigned, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 8) Signed envelope: flip 1 bit in either ML-DSA-65 half OR Ed25519 half & verify no partial output
        let env_signed = seal_bytes(&bob_pk, &payload, Some(&alice_sign_sk)).expect("seal signed");
        let sig_start = env_signed.len() - COMPOSITE_SIG_LEN;

        let mut bad_mldsa_sig = env_signed.clone();
        bad_mldsa_sig[sig_start + 5] ^= 0x01;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_mldsa_sig, Some(&alice_sign_pk)),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        let mut bad_ed_sig = env_signed.clone();
        let last = bad_ed_sig.len() - 1;
        bad_ed_sig[last] ^= 0x01;

        let dir = std::env::temp_dir().join(format!(
            "pqvault_atomic_test_{}_{}",
            std::process::id(),
            getrandom::u64().expect("rng")
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let bad_in_path = dir.join("tampered.pqv");
        let out_path = dir.join("recovered.bin");
        fs::write(&bad_in_path, &bad_ed_sig).expect("write bad pqv");

        let res = open_file_atomic(
            &bob_sk,
            &bad_in_path,
            &out_path,
            Some(&alice_sign_pk),
            false,
        );
        assert!(matches!(
            res,
            Err(PqVaultError::SignatureVerificationFailed)
        ));
        // Neither destination nor any leftover temp file may exist
        assert!(!out_path.exists());
        let leftover_entries: Vec<_> = fs::read_dir(&dir)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".pqvault.tmp."))
            .collect();
        assert!(leftover_entries.is_empty());

        // 9) Spooled stdout helper emits ZERO bytes when trailing signature fails verification
        let mut fake_stdout = Vec::new();
        let stdout_res = open_reader_to_writer_atomic(
            &bob_sk,
            &mut Cursor::new(&bad_ed_sig),
            &mut fake_stdout,
            Some(&alice_sign_pk),
        );
        assert!(matches!(
            stdout_res,
            Err(PqVaultError::SignatureVerificationFailed)
        ));
        assert!(fake_stdout.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pqv4_signature_rejects_sender_and_recipient_identity_substitution() {
        let (bob_pk, bob_sk) = kem::generate_keypair().expect("bob keygen");
        let (carol_enc_pk, _carol_enc_sk) = kem::generate_keypair().expect("carol kem keygen");
        let (alice_sign_pk, alice_sign_sk) = sign::generate_keypair().expect("alice sign keygen");
        let (carol_sign_pk, _carol_sign_sk) = sign::generate_keypair().expect("carol sign keygen");

        let payload = b"identity-bound envelope payload";
        let env = seal_bytes(&bob_pk, payload, Some(&alice_sign_sk)).expect("seal signed");

        // 1) Sender identity substitution: decrypt as Bob while expecting Carol's signing key
        assert!(matches!(
            open_bytes(&bob_sk, &env, Some(&carol_sign_pk)),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        // 2) Recipient identity substitution: produce a valid signature over Bob's encrypted
        //    envelope bytes whose transcript binds Carol's recipient fingerprint instead of Bob's.
        let trailer_start = env.len() - ENVELOPE_FOOTER_LEN;
        let mut forged = env.clone();
        let mut h = Sha3_256::new();
        h.update(&forged[..trailer_start]);
        h.update(carol_enc_pk.fingerprint_bytes());
        h.update(alice_sign_pk.fingerprint_bytes());
        let digest = h.finalize();
        let bad_recipient_sig = sign::sign(&alice_sign_sk, &digest).expect("sign with carol fp");
        forged[trailer_start + 4..].copy_from_slice(bad_recipient_sig.as_bytes());

        // Even though every AES-GCM chunk decrypts cleanly for Bob, Bob rejects because
        // `recipient_fingerprint` in the signed transcript mismatches `bob_pk`.
        assert!(matches!(
            open_bytes(&bob_sk, &forged, Some(&alice_sign_pk)),
            Err(PqVaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn legacy_pqv2_and_pqv3_envelopes_fail_fast_with_unsupported_version_error() {
        let (_bob_pk, bob_sk) = kem::generate_keypair().expect("bob keygen");
        for (magic, version, expected_tag) in
            [(*b"PQV2", 0x02u8, "PQV2"), (*b"PQV3", 0x03u8, "PQV3")]
        {
            let mut fake = vec![0u8; ENVELOPE_HEADER_LEN + 64];
            fake[0..4].copy_from_slice(&magic);
            fake[4] = version;
            let err = open_bytes(&bob_sk, &fake, None)
                .err()
                .expect("legacy version must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains(expected_tag) && msg.contains("unsupported"),
                "unexpected error for {expected_tag}: {msg}"
            );
        }
    }

    #[test]
    fn parse_chunk_size_accepts_suffixes_and_enforces_bounds() {
        assert_eq!(parse_chunk_size("4096").expect("raw min"), 4_096);
        assert_eq!(parse_chunk_size("4k").expect("4k"), 4_096);
        assert_eq!(parse_chunk_size("4KiB").expect("4KiB"), 4_096);
        assert_eq!(parse_chunk_size("64K").expect("64K"), 65_536);
        assert_eq!(parse_chunk_size("256kib").expect("256kib"), 262_144);
        assert_eq!(parse_chunk_size("1m").expect("1m"), 1_048_576);
        assert_eq!(parse_chunk_size("1MiB").expect("1MiB"), 1_048_576);
        assert_eq!(parse_chunk_size("1048576B").expect("raw max"), 1_048_576);
        assert_eq!(parse_chunk_size("  64 KiB ").expect("whitespace"), 65_536);

        for bad in ["", "0", "4095", "1048577", "2k", "2m", "64g", "abc", "-64k"] {
            assert!(
                parse_chunk_size(bad).is_err(),
                "expected error for chunk size `{bad}`"
            );
        }
    }

    #[test]
    fn inspect_reader_reports_exact_header_fields_and_rejects_truncation() {
        let (bob_pk, _) = kem::generate_keypair().expect("bob kem");
        let (_, alice_sk) = sign::generate_keypair().expect("alice sign");

        let payload = b"inspect header check";
        let mut unsigned = Vec::new();
        seal_stream_with_chunk_size(
            &bob_pk,
            &mut Cursor::new(payload),
            &mut unsigned,
            None,
            4_096,
        )
        .expect("seal unsigned 4k");
        let info_u = inspect_reader(&mut Cursor::new(&unsigned), Some(unsigned.len() as u64))
            .expect("inspect unsigned");
        assert_eq!(info_u.format, "PQV4");
        assert_eq!(info_u.version, 0x04);
        assert_eq!(info_u.flags, 0x00);
        assert!(!info_u.signed);
        assert_eq!(info_u.chunk_size, 4_096);
        assert_eq!(info_u.kem_ct_bytes, XWING_CT_LEN);
        assert_eq!(info_u.header_bytes, ENVELOPE_HEADER_LEN);
        assert_eq!(info_u.trailer_bytes, 0);
        assert_eq!(info_u.total_file_bytes, Some(unsigned.len() as u64));

        let mut signed = Vec::new();
        seal_stream_with_chunk_size(
            &bob_pk,
            &mut Cursor::new(payload),
            &mut signed,
            Some(&alice_sk),
            262_144,
        )
        .expect("seal signed 256k");
        let info_s = inspect_reader(&mut Cursor::new(&signed), Some(signed.len() as u64))
            .expect("inspect signed");
        assert!(info_s.signed);
        assert_eq!(info_s.flags, FLAG_SIGNED);
        assert_eq!(info_s.chunk_size, 262_144);
        assert_eq!(info_s.trailer_bytes, ENVELOPE_FOOTER_LEN);

        // Header-only truncated file fails when total_file_bytes is known
        assert!(
            inspect_reader(
                &mut Cursor::new(&signed[..ENVELOPE_HEADER_LEN]),
                Some(ENVELOPE_HEADER_LEN as u64)
            )
            .is_err()
        );
        // Truncated inside header fails even when total_file_bytes is unknown (stdin)
        assert!(inspect_reader(&mut Cursor::new(&signed[..100]), None).is_err());
    }
}
