//! Constant-RAM 64 KiB chunked streaming binary envelope (`PQV3`) with
//! STREAM-style AES-256-GCM chunks and optional RFC 10073 composite
//! ML-DSA-65 + Ed25519 signature trailers.
//!
//! Format (`PQV3`):
//!   1. Header (`1,146` bytes):
//!      `[0..4]`       Magic: `b"PQV3"` (4 B)
//!      `[4]`          Version: `0x03` (1 B)
//!      `[5]`          Flags: bit 0 (`0x01`) = signed; bits 1..7 must be 0 (1 B)
//!      `[6..10]`      Chunk size (`u32` BE, default `65,536`, valid `4096..=1048576`) (4 B)
//!      `[10..1130]`   X-Wing ciphertext (`1,120 B`: `ct_M || ct_X`)
//!      `[1130..1146]` File salt (`16 B` OS random)
//!   2. Payload key & header hash:
//!      `payload_key = SHA3-256(b"PQVAULT-V3-STREAM-KEY" || xwing_ss || file_salt)`
//!      `header_hash = SHA3-256(header_bytes)`
//!   3. Chunks (1 or more; even a 0-byte file emits 1 final empty chunk):
//!      Record: `enc_len (u32 BE) || AES-256-GCM(payload_key, nonce_i, AAD_i, pt_i)`
//!      Nonce:  `[0u8; 3] || chunk_index (u64 BE) || final_flag (0x00 or 0x01)`
//!      AAD:    `header_hash (32 B) || chunk_index (u64 BE) || final_flag (0x00 or 0x01)`
//!   4. Optional trailer (when `FLAG_SIGNED` is set, `3,377` bytes):
//!      `b"PQVS" (4 B) || CompositeSign(sk, ctx="pqvault-v3-composite-stream", SHA3-256(transcript))`

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::kem::{self, HybridPrivateKey, HybridPublicKey, XWING_CT_LEN};
use crate::sign::{
    self, COMPOSITE_SIG_LEN, CompositeSignature, SigningPrivateKey, SigningPublicKey,
};
use crate::{PqVaultError, Result, fill_os_random};

pub const ENVELOPE_MAGIC: [u8; 4] = *b"PQV3";
pub const LEGACY_PQV2_MAGIC: [u8; 4] = *b"PQV2";
pub const ENVELOPE_VERSION: u8 = 0x03;
pub const FLAG_NONE: u8 = 0x00;
pub const FLAG_SIGNED: u8 = 0x01;

pub const DEFAULT_CHUNK_SIZE: usize = 65_536;
pub const MIN_CHUNK_SIZE: usize = 4_096;
pub const MAX_CHUNK_SIZE: usize = 1_048_576;

pub const FILE_SALT_LEN: usize = 16;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const CHUNK_AAD_LEN: usize = 32 + 8 + 1; // header_hash || chunk_index || final_flag

pub const OFF_MAGIC: usize = 0;
pub const OFF_VERSION: usize = 4;
pub const OFF_FLAGS: usize = 5;
pub const OFF_CHUNK_SIZE: usize = 6;
pub const OFF_XWING_CT: usize = 10;
pub const OFF_FILE_SALT: usize = OFF_XWING_CT + XWING_CT_LEN;
pub const ENVELOPE_HEADER_LEN: usize = OFF_FILE_SALT + FILE_SALT_LEN; // 1,146 bytes

pub const FOOTER_MAGIC: [u8; 4] = *b"PQVS";
pub const ENVELOPE_FOOTER_LEN: usize = 4 + COMPOSITE_SIG_LEN; // 3,377 bytes

const STREAM_KEY_DOMAIN: &[u8] = b"PQVAULT-V3-STREAM-KEY";

/// Verification outcome reported after `open_stream` / `open_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Envelope was signed and verified against the supplied `--verify` key.
    Verified,
    /// Envelope carries a signature, but no `--verify` key was supplied.
    PresentUnverified,
    /// Envelope is unsigned.
    Unsigned,
}

/// Decrypted in-memory payload along with its signature verification status.
pub struct DecryptedEnvelope {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub signature_status: SignatureStatus,
}

/// Parsed `PQV3` fixed header (`1,146` bytes).
pub struct Pqv3Header {
    pub raw: [u8; ENVELOPE_HEADER_LEN],
    pub flags: u8,
    pub chunk_size: usize,
    pub hybrid_ct: kem::HybridCiphertext,
    pub file_salt: [u8; FILE_SALT_LEN],
}

impl Pqv3Header {
    pub fn is_signed(&self) -> bool {
        (self.flags & FLAG_SIGNED) != 0
    }

    pub fn parse(raw: [u8; ENVELOPE_HEADER_LEN]) -> Result<Self> {
        if raw[OFF_MAGIC..OFF_VERSION] == LEGACY_PQV2_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "unsupported legacy envelope version PQV2 (0x02); expected PQV3 (0x03)".into(),
            ));
        }
        if raw[OFF_MAGIC..OFF_VERSION] != ENVELOPE_MAGIC {
            return Err(PqVaultError::InvalidEnvelope(
                "invalid magic bytes (expected PQV3)".into(),
            ));
        }
        if raw[OFF_VERSION] != ENVELOPE_VERSION {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "unsupported envelope version 0x{:02x} (expected 0x03)",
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

/// Fill up to `buf.len()` bytes unless EOF is reached first.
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

/// Peek a single lookahead byte (handling `EINTR`). Returns `None` on clean EOF.
fn read_one_lookahead<R: Read>(reader: &mut R) -> io::Result<Option<u8>> {
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(1) => return Ok(Some(byte[0])),
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// RAII guard that removes a temporary file unless explicitly disarmed after atomic rename.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

fn create_temp_alongside(target: &Path) -> Result<(File, PathBuf)> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    for _ in 0..32 {
        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd)?;
        let suffix = u64::from_le_bytes(rnd);
        let candidate = parent.join(format!(".pqvault.tmp.{pid}.{suffix:016x}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(PqVaultError::Io(e)),
        }
    }

    Err(PqVaultError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary file",
    )))
}

/// Stream-encrypt plaintext from `reader` into `writer` using `PQV3` (`64 KiB` chunks).
///
/// Uses constant ~128 KiB RAM regardless of input size and optionally appends a
/// streaming SHA3-256 + RFC 10073 composite signature trailer (`b"PQVS" || signature`).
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
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(PqVaultError::InvalidEnvelope(format!(
            "chunk_size {chunk_size} out of safe bounds [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )));
    }
    let chunk_size_u32 = u32::try_from(chunk_size)
        .map_err(|_| PqVaultError::InvalidEnvelope("chunk_size overflows u32".into()))?;

    let (hybrid_ct, xwing_ss) = kem::encapsulate(recipient_pk)?;
    let mut file_salt = [0u8; FILE_SALT_LEN];
    fill_os_random(&mut file_salt)?;

    let payload_key = derive_stream_key(&xwing_ss, &file_salt);
    let flags = if signer_sk.is_some() {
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

    let mut transcript = signer_sk.map(|_| {
        let mut h = Sha3_256::new();
        h.update(header);
        h
    });

    let header_hash = compute_header_hash(&header);
    let key = Key::<Aes256Gcm>::from(*payload_key);
    let cipher = Aes256Gcm::new(&key);

    let capacity = chunk_size
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk buffer capacity overflow".into()))?;
    let mut work_buf = Zeroizing::new(Vec::with_capacity(capacity));
    work_buf.resize(chunk_size, 0);

    let mut cur_len = read_up_to(reader, &mut work_buf[..chunk_size])?;
    let mut chunk_index: u64 = 0;

    if cur_len == 0 {
        // 0-byte empty input: emit exactly one valid final chunk (index 0, final = 1).
        work_buf.clear();
        let nonce_bytes = build_chunk_nonce(0, 1);
        let aad = build_chunk_aad(&header_hash, 0, 1);
        cipher
            .encrypt_in_place(&Nonce::from(nonce_bytes), &aad, &mut *work_buf)
            .map_err(|_| PqVaultError::EncryptionFailed)?;

        let enc_len_u32 =
            u32::try_from(work_buf.len()).map_err(|_| PqVaultError::EncryptionFailed)?;
        let enc_len_be = enc_len_u32.to_be_bytes();
        writer.write_all(&enc_len_be)?;
        writer.write_all(&work_buf)?;
        let record_len = 4u64
            .checked_add(u64::from(enc_len_u32))
            .ok_or(PqVaultError::EncryptionFailed)?;
        bytes_written = bytes_written
            .checked_add(record_len)
            .ok_or(PqVaultError::EncryptionFailed)?;

        if let Some(ref mut h) = transcript {
            h.update(enc_len_be);
            h.update(&*work_buf);
        }
    } else {
        loop {
            let lookahead = if cur_len == chunk_size {
                read_one_lookahead(reader)?
            } else {
                None
            };
            let final_flag: u8 = if lookahead.is_some() { 0 } else { 1 };

            work_buf.truncate(cur_len);
            let nonce_bytes = build_chunk_nonce(chunk_index, final_flag);
            let aad = build_chunk_aad(&header_hash, chunk_index, final_flag);
            cipher
                .encrypt_in_place(&Nonce::from(nonce_bytes), &aad, &mut *work_buf)
                .map_err(|_| PqVaultError::EncryptionFailed)?;

            let enc_len_u32 =
                u32::try_from(work_buf.len()).map_err(|_| PqVaultError::EncryptionFailed)?;
            let enc_len_be = enc_len_u32.to_be_bytes();
            writer.write_all(&enc_len_be)?;
            writer.write_all(&work_buf)?;
            let record_len = 4u64
                .checked_add(u64::from(enc_len_u32))
                .ok_or(PqVaultError::EncryptionFailed)?;
            bytes_written = bytes_written
                .checked_add(record_len)
                .ok_or(PqVaultError::EncryptionFailed)?;

            if let Some(ref mut h) = transcript {
                h.update(enc_len_be);
                h.update(&*work_buf);
            }

            match lookahead {
                None => break,
                Some(first_byte) => {
                    chunk_index = chunk_index
                        .checked_add(1)
                        .ok_or(PqVaultError::EncryptionFailed)?;
                    work_buf.resize(chunk_size, 0);
                    work_buf[0] = first_byte;
                    let rest = read_up_to(reader, &mut work_buf[1..chunk_size])?;
                    cur_len = 1 + rest;
                }
            }
        }
    }

    if let (Some(sk), Some(hasher)) = (signer_sk, transcript) {
        let digest = hasher.finalize();
        let signature = sign::sign(sk, &digest)?;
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

/// Constant-RAM streaming verify-before-decrypt for a `PQV3` stream.
///
/// When `expected_signer` is `Some`, Pass 1 streams all chunks through `Sha3_256`
/// and verifies the trailing RFC 10073 composite signature *before* Pass 2 touches
/// `recipient_sk` or writes a single plaintext byte to `writer`.
pub fn open_stream<R: Read + Seek, W: Write>(
    recipient_sk: &HybridPrivateKey,
    reader: &mut R,
    writer: &mut W,
    expected_signer: Option<&SigningPublicKey>,
) -> Result<SignatureStatus> {
    reader.seek(SeekFrom::Start(0))?;
    let mut header_raw = [0u8; ENVELOPE_HEADER_LEN];
    reader.read_exact(&mut header_raw).map_err(|_| {
        PqVaultError::InvalidEnvelope("envelope truncated before header end".into())
    })?;
    let header = Pqv3Header::parse(header_raw)?;

    let total_len = reader.seek(SeekFrom::End(0))?;
    let header_len_u64 = u64::try_from(ENVELOPE_HEADER_LEN)
        .map_err(|_| PqVaultError::InvalidEnvelope("header length overflow".into()))?;
    let tag_len_u64 = u64::try_from(AEAD_TAG_LEN)
        .map_err(|_| PqVaultError::InvalidEnvelope("tag length overflow".into()))?;
    let footer_len: u64 = if header.is_signed() {
        u64::try_from(ENVELOPE_FOOTER_LEN)
            .map_err(|_| PqVaultError::InvalidEnvelope("footer length overflow".into()))?
    } else {
        0
    };
    let min_len = header_len_u64
        .checked_add(4)
        .and_then(|v| v.checked_add(tag_len_u64))
        .and_then(|v| v.checked_add(footer_len))
        .ok_or_else(|| PqVaultError::InvalidEnvelope("minimum envelope length overflow".into()))?;
    if total_len < min_len {
        return Err(PqVaultError::InvalidEnvelope(format!(
            "envelope truncated: {total_len} bytes (minimum {min_len})"
        )));
    }
    let chunk_stream_end = total_len
        .checked_sub(footer_len)
        .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk stream end underflow".into()))?;
    let max_enc_chunk = header
        .chunk_size
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| PqVaultError::InvalidEnvelope("max chunk size overflow".into()))?;

    // ------------------------------------------------------------------
    // Pass 1: Strict composite verification over streaming transcript
    // ------------------------------------------------------------------
    let signature_status = match expected_signer {
        Some(sign_pk) => {
            if !header.is_signed() {
                return Err(PqVaultError::MissingSignature);
            }
            reader.seek(SeekFrom::Start(header_len_u64))?;
            let mut transcript = Sha3_256::new();
            transcript.update(header.raw);

            let mut chunk_buf = vec![0u8; max_enc_chunk];
            let mut pos = header_len_u64;
            while pos < chunk_stream_end {
                let remaining = chunk_stream_end.checked_sub(pos).ok_or_else(|| {
                    PqVaultError::InvalidEnvelope("chunk stream underflow".into())
                })?;
                if remaining < 4 {
                    return Err(PqVaultError::InvalidEnvelope(
                        "truncated chunk length prefix".into(),
                    ));
                }
                let mut len_bytes = [0u8; 4];
                reader.read_exact(&mut len_bytes)?;
                let enc_len_u32 = u32::from_be_bytes(len_bytes);
                let enc_len = usize::try_from(enc_len_u32).map_err(|_| {
                    PqVaultError::InvalidEnvelope("chunk length overflows usize".into())
                })?;
                if enc_len < AEAD_TAG_LEN || enc_len > max_enc_chunk {
                    return Err(PqVaultError::InvalidEnvelope(format!(
                        "chunk length {enc_len} out of bounds [{AEAD_TAG_LEN}, {max_enc_chunk}]"
                    )));
                }
                let next_pos = pos
                    .checked_add(4)
                    .and_then(|v| v.checked_add(u64::from(enc_len_u32)))
                    .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk offset overflow".into()))?;
                if next_pos > chunk_stream_end {
                    return Err(PqVaultError::InvalidEnvelope(
                        "chunk extends past signed region".into(),
                    ));
                }
                reader.read_exact(&mut chunk_buf[..enc_len])?;
                transcript.update(len_bytes);
                transcript.update(&chunk_buf[..enc_len]);
                pos = next_pos;
            }
            if pos != chunk_stream_end {
                return Err(PqVaultError::InvalidEnvelope(
                    "chunk stream misaligned with footer".into(),
                ));
            }

            let mut footer_magic = [0u8; 4];
            reader.read_exact(&mut footer_magic)?;
            if footer_magic != FOOTER_MAGIC {
                return Err(PqVaultError::InvalidEnvelope(
                    "missing PQVS signature trailer magic".into(),
                ));
            }
            let mut sig_bytes = [0u8; COMPOSITE_SIG_LEN];
            reader.read_exact(&mut sig_bytes)?;
            let sig = CompositeSignature::from_bytes(&sig_bytes)?;

            let digest = transcript.finalize();
            sign::verify(sign_pk, &digest, &sig)?;
            SignatureStatus::Verified
        }
        None => {
            if header.is_signed() {
                reader.seek(SeekFrom::Start(chunk_stream_end))?;
                let mut footer_magic = [0u8; 4];
                reader.read_exact(&mut footer_magic)?;
                if footer_magic != FOOTER_MAGIC {
                    return Err(PqVaultError::InvalidEnvelope(
                        "missing PQVS signature trailer magic".into(),
                    ));
                }
                SignatureStatus::PresentUnverified
            } else {
                SignatureStatus::Unsigned
            }
        }
    };

    // ------------------------------------------------------------------
    // Pass 2: X-Wing decapsulation and chunk-by-chunk AEAD decryption
    // ------------------------------------------------------------------
    reader.seek(SeekFrom::Start(header_len_u64))?;
    let xwing_ss = kem::decapsulate(recipient_sk, &header.hybrid_ct)?;
    let payload_key = derive_stream_key(&xwing_ss, &header.file_salt);
    let header_hash = compute_header_hash(&header.raw);

    let key = Key::<Aes256Gcm>::from(*payload_key);
    let cipher = Aes256Gcm::new(&key);

    let mut work_buf = Zeroizing::new(Vec::with_capacity(max_enc_chunk));
    let mut pos = header_len_u64;
    let mut chunk_index: u64 = 0;
    let mut saw_final = false;

    while pos < chunk_stream_end {
        let remaining = chunk_stream_end
            .checked_sub(pos)
            .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk stream underflow".into()))?;
        if remaining < 4 {
            return Err(PqVaultError::InvalidEnvelope(
                "truncated chunk length prefix".into(),
            ));
        }
        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes)?;
        let enc_len_u32 = u32::from_be_bytes(len_bytes);
        let enc_len = usize::try_from(enc_len_u32)
            .map_err(|_| PqVaultError::InvalidEnvelope("chunk length overflows usize".into()))?;
        if enc_len < AEAD_TAG_LEN || enc_len > max_enc_chunk {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "chunk length {enc_len} out of bounds [{AEAD_TAG_LEN}, {max_enc_chunk}]"
            )));
        }
        let next_pos = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(u64::from(enc_len_u32)))
            .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk offset overflow".into()))?;
        if next_pos > chunk_stream_end {
            return Err(PqVaultError::InvalidEnvelope(
                "chunk extends past payload end".into(),
            ));
        }

        work_buf.resize(enc_len, 0);
        reader.read_exact(&mut work_buf[..enc_len])?;
        pos = next_pos;

        let is_last = pos == chunk_stream_end;
        let final_flag: u8 = if is_last { 1 } else { 0 };
        let nonce_bytes = build_chunk_nonce(chunk_index, final_flag);
        let aad = build_chunk_aad(&header_hash, chunk_index, final_flag);

        cipher
            .decrypt_in_place(&Nonce::from(nonce_bytes), &aad, &mut *work_buf)
            .map_err(|_| PqVaultError::AuthenticationFailed)?;

        writer.write_all(&work_buf)?;

        if is_last {
            saw_final = true;
            break;
        }
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| PqVaultError::InvalidEnvelope("chunk index overflow".into()))?;
    }

    if !saw_final || pos != chunk_stream_end {
        return Err(PqVaultError::AuthenticationFailed);
    }

    Ok(signature_status)
}

/// Stream-encrypt `in_path` into `out_path` atomically using a temporary sibling file.
pub fn seal_file(
    recipient_pk: &HybridPublicKey,
    in_path: &Path,
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
) -> Result<(u64, u64)> {
    let in_file = File::open(in_path)?;
    let input_len = in_file.metadata()?.len();
    let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, in_file);

    let (temp_file, temp_path) = create_temp_alongside(out_path)?;
    let mut guard = TempFileGuard::new(temp_path.clone());
    let written = {
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, temp_file);
        let bytes = seal_stream(recipient_pk, &mut reader, &mut writer, signer_sk)?;
        writer.flush()?;
        bytes
    };

    fs::rename(&temp_path, out_path)?;
    guard.disarm();
    Ok((input_len, written))
}

/// Stream-encrypt an in-memory byte slice into `out_path` atomically via `PQV3`.
pub fn seal_bytes_to_file(
    recipient_pk: &HybridPublicKey,
    plaintext: &[u8],
    out_path: &Path,
    signer_sk: Option<&SigningPrivateKey>,
) -> Result<u64> {
    let mut reader = Cursor::new(plaintext);
    let (temp_file, temp_path) = create_temp_alongside(out_path)?;
    let mut guard = TempFileGuard::new(temp_path.clone());
    let written = {
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, temp_file);
        let bytes = seal_stream(recipient_pk, &mut reader, &mut writer, signer_sk)?;
        writer.flush()?;
        bytes
    };

    fs::rename(&temp_path, out_path)?;
    guard.disarm();
    Ok(written)
}

/// Verify and stream-decrypt `in_path` into a sibling temporary file, atomically
/// renaming to `out_path` only on 100% success (deleting the temp file on any error).
pub fn open_file(
    recipient_sk: &HybridPrivateKey,
    in_path: &Path,
    out_path: &Path,
    expected_signer: Option<&SigningPublicKey>,
) -> Result<(u64, SignatureStatus)> {
    let in_file = File::open(in_path)?;
    let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, in_file);

    let (temp_file, temp_path) = create_temp_alongside(out_path)?;
    let mut guard = TempFileGuard::new(temp_path.clone());
    let sig_status = {
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, temp_file);
        let status = open_stream(recipient_sk, &mut reader, &mut writer, expected_signer)?;
        writer.flush()?;
        status
    };

    let out_len = fs::metadata(&temp_path)?.len();
    fs::rename(&temp_path, out_path)?;
    guard.disarm();
    Ok((out_len, sig_status))
}

/// Convenience in-memory `PQV3` encryption for `--message` / tests.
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

/// Convenience in-memory `PQV3` verification and decryption for tests.
pub fn open_bytes(
    recipient_sk: &HybridPrivateKey,
    raw_envelope: &[u8],
    expected_signer: Option<&SigningPublicKey>,
) -> Result<DecryptedEnvelope> {
    let mut reader = Cursor::new(raw_envelope);
    let mut plaintext = Zeroizing::new(Vec::new());
    let signature_status =
        open_stream(recipient_sk, &mut reader, &mut *plaintext, expected_signer)?;
    Ok(DecryptedEnvelope {
        plaintext,
        signature_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Compute chunk offsets for chunk 0, chunk 1, chunk 2
        let c0_start = ENVELOPE_HEADER_LEN;
        let c0_len =
            u32::from_be_bytes(env_unsigned[c0_start..c0_start + 4].try_into().unwrap()) as usize;
        let c1_start = c0_start + 4 + c0_len;
        let c1_len =
            u32::from_be_bytes(env_unsigned[c1_start..c1_start + 4].try_into().unwrap()) as usize;
        let c2_start = c1_start + 4 + c1_len;
        let c2_len =
            u32::from_be_bytes(env_unsigned[c2_start..c2_start + 4].try_into().unwrap()) as usize;
        assert_eq!(c2_start + 4 + c2_len, env_unsigned.len());

        // 1) Flip 1 bit in chunk #2 (chunk index 1)
        let mut bad_chunk = env_unsigned.clone();
        bad_chunk[c1_start + 4 + 123] ^= 0x01;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_chunk, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 2) Swap two equal-sized chunks (chunk 0 and chunk 1)
        assert_eq!(c0_len, c1_len);
        let mut swapped = env_unsigned.clone();
        let (left, right) = swapped.split_at_mut(c1_start);
        left[c0_start..c1_start].swap_with_slice(&mut right[..4 + c1_len]);
        assert!(matches!(
            open_bytes(&bob_sk, &swapped, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 3) Truncate the final chunk (chunk 2) so chunk 1 becomes the apparent end
        let truncated = env_unsigned[..c2_start].to_vec();
        assert!(matches!(
            open_bytes(&bob_sk, &truncated, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 4) Modify header (salt byte, bound via header_hash in chunk AAD)
        let mut bad_header = env_unsigned.clone();
        bad_header[OFF_FILE_SALT] ^= 0x01;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_header, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 5) Flip 1 bit in X-Wing ciphertext inside header
        let mut bad_kem = env_unsigned.clone();
        bad_kem[OFF_XWING_CT + 10] ^= 0x80;
        assert!(matches!(
            open_bytes(&bob_sk, &bad_kem, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 6) Wrong recipient key
        assert!(matches!(
            open_bytes(&eve_sk, &env_unsigned, None),
            Err(PqVaultError::AuthenticationFailed)
        ));

        // 7) Signed envelope: flip 1 bit in either ML-DSA-65 half OR Ed25519 half & verify no partial output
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

        let res = open_file(&bob_sk, &bad_in_path, &out_path, Some(&alice_sign_pk));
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

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_pqv2_envelope_fails_fast_with_unsupported_version_error() {
        let (_bob_pk, bob_sk) = kem::generate_keypair().expect("bob keygen");
        let mut fake_pqv2 = vec![0u8; ENVELOPE_HEADER_LEN + 64];
        fake_pqv2[0..4].copy_from_slice(b"PQV2");
        fake_pqv2[4] = 0x02;
        let err = open_bytes(&bob_sk, &fake_pqv2, None)
            .err()
            .expect("PQV2 must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("PQV2") && msg.contains("unsupported"),
            "unexpected error: {msg}"
        );
    }
}
