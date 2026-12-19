//! PEM-like armored Base64 serialization and Argon2id + AES-256-GCM key protection (`PQK2`).
//!
//! Binary payload inside Base64 armor:
//!   - Unencrypted (`flags = 0x00`, public keys or explicit `--no-passphrase`):
//!     `b"PQK2" (4 B) || role (1 B) || 0x00 (1 B) || raw_key_bytes`
//!   - Encrypted (`flags = 0x01`, default for private keys):
//!     `b"PQK2" (4 B) || role (1 B) || 0x01 (1 B) || m_cost (u32 BE) || t_cost (u32 BE)`
//!     `|| p_cost (u32 BE) || salt (16 B) || nonce (12 B) || AES-256-GCM(key, nonce, AAD=header, raw_key)`

use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::fs_util::{FileAccess, commit_temp_file, prepare_temp_file, write_atomic_bytes};
use crate::kem::{self, HybridPrivateKey, HybridPublicKey};
use crate::sign::{self, SigningPrivateKey, SigningPublicKey};
use crate::{PqVaultError, Result, fill_os_random};

const KEY_BLOB_MAGIC: &[u8; 4] = b"PQK2";
const ROLE_ENC_PUBLIC: u8 = 0x01;
const ROLE_ENC_PRIVATE: u8 = 0x02;
const ROLE_SIGN_PUBLIC: u8 = 0x03;
const ROLE_SIGN_PRIVATE: u8 = 0x04;

const FLAG_UNENCRYPTED: u8 = 0x00;
const FLAG_ARGON2ID_AES256GCM: u8 = 0x01;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const UNENC_HEADER_LEN: usize = 6;
const ENC_HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN; // 46 bytes

pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024; // 64 KiB strict cap for PQK2 PEM files

const MIN_M_COST_KIB: u32 = 8;
const MAX_M_COST_KIB: u32 = 262_144; // 256 MiB cap to prevent DoS/OOM on untrusted headers
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 10;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

const LABEL_ENC_PUBLIC: &str = "PQVAULT PUBLIC KEY";
const LABEL_SIGN_PUBLIC: &str = "PQVAULT COMPOSITE SIGNING PUBLIC KEY";
const LABEL_ENC_PRIVATE_ENCRYPTED: &str = "PQVAULT ENCRYPTED ENCRYPTION KEY";
const LABEL_ENC_PRIVATE_UNENCRYPTED: &str = "PQVAULT UNENCRYPTED ENCRYPTION KEY";
const LABEL_SIGN_PRIVATE_ENCRYPTED: &str = "PQVAULT ENCRYPTED COMPOSITE SIGNING KEY";
const LABEL_SIGN_PRIVATE_UNENCRYPTED: &str = "PQVAULT UNENCRYPTED COMPOSITE SIGNING KEY";

/// Argon2id key derivation parameters (`m_cost` in KiB, `t_cost` iterations, `p_cost` lanes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    /// Default parameters: 64 MiB memory, 3 iterations, 1 lane (Argon2id v0x13).
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    fn validate(&self) -> Result<()> {
        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost) {
            return Err(PqVaultError::InvalidKeyFormat(format!(
                "Argon2id m_cost {} out of allowed range [{MIN_M_COST_KIB}, {MAX_M_COST_KIB}]",
                self.m_cost
            )));
        }
        if !(MIN_T_COST..=MAX_T_COST).contains(&self.t_cost) {
            return Err(PqVaultError::InvalidKeyFormat(format!(
                "Argon2id t_cost {} out of allowed range [{MIN_T_COST}, {MAX_T_COST}]",
                self.t_cost
            )));
        }
        if !(MIN_P_COST..=MAX_P_COST).contains(&self.p_cost) {
            return Err(PqVaultError::InvalidKeyFormat(format!(
                "Argon2id p_cost {} out of allowed range [{MIN_P_COST}, {MAX_P_COST}]",
                self.p_cost
            )));
        }
        Ok(())
    }
}

/// Loaded private key material for role-agnostic workflows such as `pqvault passwd` and `fingerprint`.
pub enum PrivateKeyMaterial {
    Encryption(HybridPrivateKey),
    Signing(SigningPrivateKey),
}

/// Key metadata returned by [`inspect_key_file_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInspection {
    pub role: &'static str,
    pub fingerprint: String,
    pub encrypted_at_rest: Option<bool>,
}

/// Derive a 256-bit key-encryption key (KEK) from `passphrase` and `salt` via Argon2id v0x13.
fn derive_kek(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>> {
    kdf.validate()?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| PqVaultError::Argon2(e.to_string()))?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    ctx.hash_password_into(passphrase, salt, &mut *kek)
        .map_err(|e| PqVaultError::Argon2(e.to_string()))?;
    Ok(kek)
}

pub(crate) fn format_pem(label: &str, binary_payload: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(BASE64.encode(binary_payload));
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + label.len() * 2 + 64));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Parse an armored PEM block keeping all intermediate and decoded buffers inside `Zeroizing`.
pub(crate) fn parse_pem_block(armored: &str, expected_label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");

    let normalized = Zeroizing::new(armored.replace("\r\n", "\n"));
    let start_pos = normalized.find(&begin_marker).ok_or_else(|| {
        PqVaultError::InvalidKeyFormat(format!("missing header `{begin_marker}`"))
    })?;
    let body_start = start_pos + begin_marker.len();
    let end_rel = normalized[body_start..]
        .find(&end_marker)
        .ok_or_else(|| PqVaultError::InvalidKeyFormat(format!("missing footer `{end_marker}`")))?;

    let mut clean_b64 = Zeroizing::new(String::with_capacity(end_rel));
    for ch in normalized[body_start..body_start + end_rel].chars() {
        if !ch.is_ascii_whitespace() {
            clean_b64.push(ch);
        }
    }

    let decoded = Zeroizing::new(
        BASE64
            .decode(clean_b64.as_bytes())
            .map_err(|e| PqVaultError::InvalidKeyFormat(format!("invalid Base64 body: {e}")))?,
    );
    Ok(decoded)
}

fn encode_unencrypted_blob(role: u8, raw_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut payload = Zeroizing::new(Vec::with_capacity(UNENC_HEADER_LEN + raw_key.len()));
    payload.extend_from_slice(KEY_BLOB_MAGIC);
    payload.push(role);
    payload.push(FLAG_UNENCRYPTED);
    payload.extend_from_slice(raw_key);
    payload
}

fn encode_encrypted_blob_deterministic(
    role: u8,
    raw_key: &[u8],
    passphrase: &[u8],
    kdf: Argon2Params,
    salt: [u8; SALT_LEN],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<Zeroizing<Vec<u8>>> {
    kdf.validate()?;
    let kek = derive_kek(passphrase, &salt, kdf)?;

    let mut header = [0u8; ENC_HEADER_LEN];
    header[0..4].copy_from_slice(KEY_BLOB_MAGIC);
    header[4] = role;
    header[5] = FLAG_ARGON2ID_AES256GCM;
    header[6..10].copy_from_slice(&kdf.m_cost.to_be_bytes());
    header[10..14].copy_from_slice(&kdf.t_cost.to_be_bytes());
    header[14..18].copy_from_slice(&kdf.p_cost.to_be_bytes());
    header[18..34].copy_from_slice(&salt);
    header[34..46].copy_from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|_| PqVaultError::EncryptionFailed)?;
    let nonce = Nonce::from(nonce_bytes);
    let ct = Zeroizing::new(
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: raw_key,
                    aad: &header,
                },
            )
            .map_err(|_| PqVaultError::EncryptionFailed)?,
    );

    let mut out = Zeroizing::new(Vec::with_capacity(ENC_HEADER_LEN + ct.len()));
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn encode_encrypted_blob(
    role: u8,
    raw_key: &[u8],
    passphrase: &[u8],
    kdf: Argon2Params,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut salt = [0u8; SALT_LEN];
    fill_os_random(&mut salt)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_os_random(&mut nonce_bytes)?;
    encode_encrypted_blob_deterministic(role, raw_key, passphrase, kdf, salt, nonce_bytes)
}

fn decode_unencrypted_blob(decoded: &[u8], expected_role: u8) -> Result<Zeroizing<Vec<u8>>> {
    if decoded.len() < UNENC_HEADER_LEN || &decoded[..4] != KEY_BLOB_MAGIC {
        return Err(PqVaultError::InvalidKeyFormat(
            "decoded key missing PQK2 magic prefix".into(),
        ));
    }
    if decoded[4] != expected_role {
        return Err(PqVaultError::InvalidKeyFormat(format!(
            "unexpected key role 0x{:02x} (expected 0x{:02x})",
            decoded[4], expected_role
        )));
    }
    if decoded[5] != FLAG_UNENCRYPTED {
        return Err(PqVaultError::InvalidKeyFormat(format!(
            "expected unencrypted key flag 0x00, got 0x{:02x}",
            decoded[5]
        )));
    }
    Ok(Zeroizing::new(decoded[UNENC_HEADER_LEN..].to_vec()))
}

fn parse_encrypted_header(decoded: &[u8], expected_role: u8) -> Result<Argon2Params> {
    if decoded.len() < ENC_HEADER_LEN + TAG_LEN || &decoded[..4] != KEY_BLOB_MAGIC {
        return Err(PqVaultError::InvalidKeyFormat(
            "encrypted key blob truncated or missing PQK2 magic".into(),
        ));
    }
    if decoded[4] != expected_role {
        return Err(PqVaultError::InvalidKeyFormat(format!(
            "unexpected key role 0x{:02x} (expected 0x{:02x})",
            decoded[4], expected_role
        )));
    }
    if decoded[5] != FLAG_ARGON2ID_AES256GCM {
        return Err(PqVaultError::InvalidKeyFormat(format!(
            "unsupported encrypted key flag 0x{:02x}",
            decoded[5]
        )));
    }
    let kdf = Argon2Params {
        m_cost: u32::from_be_bytes(
            decoded[6..10]
                .try_into()
                .map_err(|_| PqVaultError::InvalidKeyFormat("bad m_cost".into()))?,
        ),
        t_cost: u32::from_be_bytes(
            decoded[10..14]
                .try_into()
                .map_err(|_| PqVaultError::InvalidKeyFormat("bad t_cost".into()))?,
        ),
        p_cost: u32::from_be_bytes(
            decoded[14..18]
                .try_into()
                .map_err(|_| PqVaultError::InvalidKeyFormat("bad p_cost".into()))?,
        ),
    };
    kdf.validate()?;
    Ok(kdf)
}

fn decode_encrypted_blob(
    decoded: &[u8],
    expected_role: u8,
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let kdf = parse_encrypted_header(decoded, expected_role)?;

    let salt: [u8; SALT_LEN] = decoded[18..34]
        .try_into()
        .map_err(|_| PqVaultError::InvalidKeyFormat("bad salt".into()))?;
    let nonce_bytes: [u8; NONCE_LEN] = decoded[34..46]
        .try_into()
        .map_err(|_| PqVaultError::InvalidKeyFormat("bad nonce".into()))?;

    let header = &decoded[..ENC_HEADER_LEN];
    let ciphertext = &decoded[ENC_HEADER_LEN..];

    let kek = derive_kek(passphrase, &salt, kdf)?;
    let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|_| PqVaultError::InvalidPassphrase)?;
    let nonce = Nonce::from(nonce_bytes);

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| PqVaultError::InvalidPassphrase)?;
    Ok(Zeroizing::new(plaintext))
}

fn check_key_text_len(armored: &str) -> Result<()> {
    if (armored.len() as u64) > MAX_KEY_FILE_BYTES {
        return Err(PqVaultError::InvalidKeyFormat(format!(
            "armored key text is {} bytes (exceeds strict {}-byte safety cap)",
            armored.len(),
            MAX_KEY_FILE_BYTES
        )));
    }
    Ok(())
}

/// Serialize `enc.pub` into its armored `PQK2` PEM string.
pub fn serialize_encryption_public_key_pem(pk: &HybridPublicKey) -> String {
    let raw = pk.to_bytes();
    let blob = encode_unencrypted_blob(ROLE_ENC_PUBLIC, &raw);
    (*format_pem(LABEL_ENC_PUBLIC, &blob)).clone()
}

/// Parse an armored `enc.pub` (`X-Wing` public key: `pk_M || pk_X`, `1,216 B`).
pub fn parse_encryption_public_key_pem(armored: &str) -> Result<HybridPublicKey> {
    check_key_text_len(armored)?;
    let decoded = parse_pem_block(armored, LABEL_ENC_PUBLIC)?;
    let raw = decode_unencrypted_blob(&decoded, ROLE_ENC_PUBLIC)?;
    HybridPublicKey::from_bytes(&raw)
}

/// Atomically write `enc.pub` (`sync_all()` + overwrite refusal unless `force`).
pub fn save_encryption_public_key(path: &Path, pk: &HybridPublicKey, force: bool) -> Result<()> {
    let armored = serialize_encryption_public_key_pem(pk);
    write_atomic_bytes(path, armored.as_bytes(), FileAccess::Standard, force)
}

/// Read `enc.pub` (`X-Wing` public key).
pub fn load_encryption_public_key(path: &Path) -> Result<HybridPublicKey> {
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    parse_encryption_public_key_pem(&text)
}

/// Serialize `sign.pub` into its armored `PQK2` PEM string.
pub fn serialize_signing_public_key_pem(pk: &SigningPublicKey) -> String {
    let raw = pk.to_bytes();
    let blob = encode_unencrypted_blob(ROLE_SIGN_PUBLIC, &raw);
    (*format_pem(LABEL_SIGN_PUBLIC, &blob)).clone()
}

/// Parse an armored `sign.pub` (RFC 10073 `id-MLDSA65-Ed25519-SHA512` public key, `1,984 B`).
pub fn parse_signing_public_key_pem(armored: &str) -> Result<SigningPublicKey> {
    check_key_text_len(armored)?;
    let decoded = parse_pem_block(armored, LABEL_SIGN_PUBLIC)?;
    let raw = decode_unencrypted_blob(&decoded, ROLE_SIGN_PUBLIC)?;
    SigningPublicKey::from_bytes(&raw)
}

/// Atomically write `sign.pub` (`sync_all()` + overwrite refusal unless `force`).
pub fn save_signing_public_key(path: &Path, pk: &SigningPublicKey, force: bool) -> Result<()> {
    let armored = serialize_signing_public_key_pem(pk);
    write_atomic_bytes(path, armored.as_bytes(), FileAccess::Standard, force)
}

/// Read `sign.pub` (RFC 10073 composite signing public verification key).
pub fn load_signing_public_key(path: &Path) -> Result<SigningPublicKey> {
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    parse_signing_public_key_pem(&text)
}

/// Deterministically serialize `enc.key` (`PQK2`) using explicit `(salt, nonce)` for golden tests.
pub fn serialize_encryption_private_key_pem_deterministic(
    sk: &HybridPrivateKey,
    passphrase: Option<&str>,
    kdf: Argon2Params,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Zeroizing<String>> {
    let raw = sk.to_zeroizing_bytes();
    let (label, blob) = match passphrase {
        Some(pass) => (
            LABEL_ENC_PRIVATE_ENCRYPTED,
            encode_encrypted_blob_deterministic(
                ROLE_ENC_PRIVATE,
                &raw,
                pass.as_bytes(),
                kdf,
                salt,
                nonce,
            )?,
        ),
        None => (
            LABEL_ENC_PRIVATE_UNENCRYPTED,
            encode_unencrypted_blob(ROLE_ENC_PRIVATE, &raw),
        ),
    };
    Ok(format_pem(label, &blob))
}

/// Write `enc.key` atomically with strict `0600` creation permissions on Unix, `sync_all()`,
/// and overwrite refusal unless `force` is true.
pub fn save_encryption_private_key(
    path: &Path,
    sk: &HybridPrivateKey,
    passphrase: Option<&str>,
    kdf: Argon2Params,
    force: bool,
) -> Result<()> {
    let raw = sk.to_zeroizing_bytes();
    let (label, blob) = match passphrase {
        Some(pass) => (
            LABEL_ENC_PRIVATE_ENCRYPTED,
            encode_encrypted_blob(ROLE_ENC_PRIVATE, &raw, pass.as_bytes(), kdf)?,
        ),
        None => (
            LABEL_ENC_PRIVATE_UNENCRYPTED,
            encode_unencrypted_blob(ROLE_ENC_PRIVATE, &raw),
        ),
    };
    let armored = format_pem(label, &blob);
    write_atomic_bytes(path, armored.as_bytes(), FileAccess::Secret, force)
}

/// Deterministically serialize `sign.key` (`PQK2`) using explicit `(salt, nonce)` for golden tests.
pub fn serialize_signing_private_key_pem_deterministic(
    sk: &SigningPrivateKey,
    passphrase: Option<&str>,
    kdf: Argon2Params,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Zeroizing<String>> {
    let raw = sk.to_zeroizing_bytes();
    let (label, blob) = match passphrase {
        Some(pass) => (
            LABEL_SIGN_PRIVATE_ENCRYPTED,
            encode_encrypted_blob_deterministic(
                ROLE_SIGN_PRIVATE,
                &raw,
                pass.as_bytes(),
                kdf,
                salt,
                nonce,
            )?,
        ),
        None => (
            LABEL_SIGN_PRIVATE_UNENCRYPTED,
            encode_unencrypted_blob(ROLE_SIGN_PRIVATE, &raw),
        ),
    };
    Ok(format_pem(label, &blob))
}

/// Write `sign.key` atomically with strict `0600` creation permissions on Unix, `sync_all()`,
/// and overwrite refusal unless `force` is true.
pub fn save_signing_private_key(
    path: &Path,
    sk: &SigningPrivateKey,
    passphrase: Option<&str>,
    kdf: Argon2Params,
    force: bool,
) -> Result<()> {
    let raw = sk.to_zeroizing_bytes();
    let (label, blob) = match passphrase {
        Some(pass) => (
            LABEL_SIGN_PRIVATE_ENCRYPTED,
            encode_encrypted_blob(ROLE_SIGN_PRIVATE, &raw, pass.as_bytes(), kdf)?,
        ),
        None => (
            LABEL_SIGN_PRIVATE_UNENCRYPTED,
            encode_unencrypted_blob(ROLE_SIGN_PRIVATE, &raw),
        ),
    };
    let armored = format_pem(label, &blob);
    write_atomic_bytes(path, armored.as_bytes(), FileAccess::Secret, force)
}

fn parse_private_blob_with<F>(
    armored: &str,
    encrypted_label: &str,
    unencrypted_label: &str,
    expected_role: u8,
    get_passphrase: F,
) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    check_key_text_len(armored)?;
    let normalized = Zeroizing::new(armored.replace("\r\n", "\n"));

    let enc_marker = format!("-----BEGIN {encrypted_label}-----");
    let unenc_marker = format!("-----BEGIN {unencrypted_label}-----");

    if normalized.contains(&enc_marker) {
        let decoded = parse_pem_block(&normalized, encrypted_label)?;
        // Validate header, role, flag, and Argon2id caps strictly BEFORE asking for passphrase or running KDF
        parse_encrypted_header(&decoded, expected_role)?;
        let pass = get_passphrase()?;
        decode_encrypted_blob(&decoded, expected_role, pass.as_bytes())
    } else if normalized.contains(&unenc_marker) {
        let decoded = parse_pem_block(&normalized, unencrypted_label)?;
        decode_unencrypted_blob(&decoded, expected_role)
    } else {
        Err(PqVaultError::InvalidKeyFormat(format!(
            "missing `{enc_marker}` or `{unenc_marker}`"
        )))
    }
}

/// Parse an armored `enc.key` PEM string without touching the filesystem.
pub fn parse_encryption_private_key_pem_with<F>(
    armored: &str,
    get_passphrase: F,
) -> Result<HybridPrivateKey>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let raw = parse_private_blob_with(
        armored,
        LABEL_ENC_PRIVATE_ENCRYPTED,
        LABEL_ENC_PRIVATE_UNENCRYPTED,
        ROLE_ENC_PRIVATE,
        get_passphrase,
    )?;
    HybridPrivateKey::from_bytes(&raw)
}

/// Load `enc.key`, invoking `get_passphrase` only if the key is encrypted at rest.
pub fn load_encryption_private_key_with<F>(
    path: &Path,
    get_passphrase: F,
) -> Result<HybridPrivateKey>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    parse_encryption_private_key_pem_with(&text, get_passphrase)
}

/// Load `enc.key` using an optional known passphrase.
pub fn load_encryption_private_key(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<HybridPrivateKey> {
    load_encryption_private_key_with(path, || {
        passphrase
            .map(|p| Zeroizing::new(p.to_string()))
            .ok_or_else(|| {
                PqVaultError::PassphraseInput("passphrase required to decrypt private key".into())
            })
    })
}

/// Parse an armored `sign.key` PEM string without touching the filesystem.
pub fn parse_signing_private_key_pem_with<F>(
    armored: &str,
    get_passphrase: F,
) -> Result<SigningPrivateKey>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let raw = parse_private_blob_with(
        armored,
        LABEL_SIGN_PRIVATE_ENCRYPTED,
        LABEL_SIGN_PRIVATE_UNENCRYPTED,
        ROLE_SIGN_PRIVATE,
        get_passphrase,
    )?;
    SigningPrivateKey::from_bytes(&raw)
}

/// Load `sign.key`, invoking `get_passphrase` only if the key is encrypted at rest.
pub fn load_signing_private_key_with<F>(path: &Path, get_passphrase: F) -> Result<SigningPrivateKey>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    parse_signing_private_key_pem_with(&text, get_passphrase)
}

/// Load `sign.key` using an optional known passphrase.
pub fn load_signing_private_key(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<SigningPrivateKey> {
    load_signing_private_key_with(path, || {
        passphrase
            .map(|p| Zeroizing::new(p.to_string()))
            .ok_or_else(|| {
                PqVaultError::PassphraseInput(
                    "passphrase required to decrypt signing private key".into(),
                )
            })
    })
}

/// Load either an encryption or signing private `PQK2` key file, unlocking if encrypted.
pub fn load_any_private_key_with<F>(
    path: &Path,
    get_passphrase: F,
) -> Result<(PrivateKeyMaterial, bool)>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    let normalized = Zeroizing::new(text.replace("\r\n", "\n"));

    if normalized.contains(&format!("-----BEGIN {LABEL_ENC_PRIVATE_ENCRYPTED}-----")) {
        let sk = parse_encryption_private_key_pem_with(&normalized, get_passphrase)?;
        Ok((PrivateKeyMaterial::Encryption(sk), true))
    } else if normalized.contains(&format!("-----BEGIN {LABEL_ENC_PRIVATE_UNENCRYPTED}-----")) {
        let sk = parse_encryption_private_key_pem_with(&normalized, || {
            Err(PqVaultError::PassphraseInput(
                "unexpected passphrase request on unencrypted key".into(),
            ))
        })?;
        Ok((PrivateKeyMaterial::Encryption(sk), false))
    } else if normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PRIVATE_ENCRYPTED}-----")) {
        let sk = parse_signing_private_key_pem_with(&normalized, get_passphrase)?;
        Ok((PrivateKeyMaterial::Signing(sk), true))
    } else if normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PRIVATE_UNENCRYPTED}-----")) {
        let sk = parse_signing_private_key_pem_with(&normalized, || {
            Err(PqVaultError::PassphraseInput(
                "unexpected passphrase request on unencrypted key".into(),
            ))
        })?;
        Ok((PrivateKeyMaterial::Signing(sk), false))
    } else {
        Err(PqVaultError::InvalidKeyFormat(
            "file does not contain a recognized PQK2 private key PEM header".into(),
        ))
    }
}

/// Inspect any `PQK2` key file (`enc.pub`, `sign.pub`, `enc.key`, `sign.key`), deriving
/// its role description and domain-separated 128-bit fingerprint.
pub fn inspect_key_file_with<F>(path: &Path, get_passphrase: F) -> Result<KeyInspection>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    let text =
        crate::read_bounded_utf8_file(path, MAX_KEY_FILE_BYTES, PqVaultError::InvalidKeyFormat)?;
    let normalized = Zeroizing::new(text.replace("\r\n", "\n"));

    if normalized.contains(&format!("-----BEGIN {LABEL_ENC_PUBLIC}-----")) {
        let pk = parse_encryption_public_key_pem(&normalized)?;
        return Ok(KeyInspection {
            role: "Encryption public key (IETF X-Wing: ML-KEM-768 + X25519)",
            fingerprint: pk.fingerprint(),
            encrypted_at_rest: None,
        });
    }
    if normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PUBLIC}-----")) {
        let pk = parse_signing_public_key_pem(&normalized)?;
        return Ok(KeyInspection {
            role: "Signing public key (RFC 10073 Composite ML-DSA-65 + Ed25519)",
            fingerprint: pk.fingerprint(),
            encrypted_at_rest: None,
        });
    }
    if normalized.contains(&format!("-----BEGIN {LABEL_ENC_PRIVATE_ENCRYPTED}-----"))
        || normalized.contains(&format!("-----BEGIN {LABEL_ENC_PRIVATE_UNENCRYPTED}-----"))
    {
        let encrypted =
            normalized.contains(&format!("-----BEGIN {LABEL_ENC_PRIVATE_ENCRYPTED}-----"));
        let sk = parse_encryption_private_key_pem_with(&normalized, get_passphrase)?;
        let expanded = kem::expand_decapsulation_key(&sk);
        return Ok(KeyInspection {
            role: "Encryption private key (X-Wing 32 B seed)",
            fingerprint: expanded.pk.fingerprint(),
            encrypted_at_rest: Some(encrypted),
        });
    }
    if normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PRIVATE_ENCRYPTED}-----"))
        || normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PRIVATE_UNENCRYPTED}-----"))
    {
        let encrypted =
            normalized.contains(&format!("-----BEGIN {LABEL_SIGN_PRIVATE_ENCRYPTED}-----"));
        let sk = parse_signing_private_key_pem_with(&normalized, get_passphrase)?;
        let expanded = sign::expand_signing_key(&sk);
        return Ok(KeyInspection {
            role: "Signing private key (Composite ML-DSA-65 + Ed25519 64 B seed)",
            fingerprint: expanded.pk.fingerprint(),
            encrypted_at_rest: Some(encrypted),
        });
    }

    Err(PqVaultError::InvalidKeyFormat(
        "file does not contain a recognized PQK2 public or private key PEM header".into(),
    ))
}

struct CreatedFilesRollbackGuard {
    paths: Vec<std::path::PathBuf>,
    active: bool,
}

impl CreatedFilesRollbackGuard {
    fn new(enabled: bool) -> Self {
        Self {
            paths: Vec::new(),
            active: enabled,
        }
    }

    fn record(&mut self, path: &Path) {
        if self.active {
            self.paths.push(path.to_path_buf());
        }
    }

    fn disarm(&mut self) {
        self.active = false;
        self.paths.clear();
    }
}

impl Drop for CreatedFilesRollbackGuard {
    fn drop(&mut self) {
        if self.active {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

fn serialize_private_key_pem(
    role: u8,
    encrypted_label: &str,
    unencrypted_label: &str,
    raw_key: &[u8],
    passphrase: Option<&str>,
    kdf: Argon2Params,
) -> Result<Zeroizing<String>> {
    let (label, blob) = match passphrase {
        Some(pass) => (
            encrypted_label,
            encode_encrypted_blob(role, raw_key, pass.as_bytes(), kdf)?,
        ),
        None => (unencrypted_label, encode_unencrypted_blob(role, raw_key)),
    };
    Ok(format_pem(label, &blob))
}

#[allow(clippy::too_many_arguments)]
fn write_keypair_bundle_inner(
    out_dir: &Path,
    enc: (&HybridPublicKey, &HybridPrivateKey),
    sign: (&SigningPublicKey, &SigningPrivateKey),
    passphrases: (Option<&str>, Option<&str>),
    kdf: Argon2Params,
    force: bool,
    run_precheck: bool,
    fail_prepare_at: Option<usize>,
) -> Result<()> {
    let (enc_pk, enc_sk) = enc;
    let (sign_pk, sign_sk) = sign;
    let (enc_passphrase, sign_passphrase) = passphrases;
    let enc_pub_path = out_dir.join("enc.pub");
    let enc_key_path = out_dir.join("enc.key");
    let sign_pub_path = out_dir.join("sign.pub");
    let sign_key_path = out_dir.join("sign.key");

    if run_precheck {
        for path in [&enc_pub_path, &enc_key_path, &sign_pub_path, &sign_key_path] {
            crate::fs_util::ensure_can_write(path, force)?;
        }
    }

    // Serialize all 4 armored PEM payloads in memory before creating or touching files.
    let enc_pub_pem = Zeroizing::new(serialize_encryption_public_key_pem(enc_pk));
    let enc_key_raw = enc_sk.to_zeroizing_bytes();
    let enc_key_pem = serialize_private_key_pem(
        ROLE_ENC_PRIVATE,
        LABEL_ENC_PRIVATE_ENCRYPTED,
        LABEL_ENC_PRIVATE_UNENCRYPTED,
        &enc_key_raw,
        enc_passphrase,
        kdf,
    )?;
    let sign_pub_pem = Zeroizing::new(serialize_signing_public_key_pem(sign_pk));
    let sign_key_raw = sign_sk.to_zeroizing_bytes();
    let sign_key_pem = serialize_private_key_pem(
        ROLE_SIGN_PRIVATE,
        LABEL_SIGN_PRIVATE_ENCRYPTED,
        LABEL_SIGN_PRIVATE_UNENCRYPTED,
        &sign_key_raw,
        sign_passphrase,
        kdf,
    )?;

    std::fs::create_dir_all(out_dir)?;

    // Phase 1: write and sync_all() all 4 temp files BEFORE committing any final path.
    let mut prepared = Vec::with_capacity(4);
    let specs: [(&Path, &[u8], FileAccess); 4] = [
        (&enc_pub_path, enc_pub_pem.as_bytes(), FileAccess::Standard),
        (&enc_key_path, enc_key_pem.as_bytes(), FileAccess::Secret),
        (
            &sign_pub_path,
            sign_pub_pem.as_bytes(),
            FileAccess::Standard,
        ),
        (&sign_key_path, sign_key_pem.as_bytes(), FileAccess::Secret),
    ];
    for (idx, (target, bytes, access)) in specs.into_iter().enumerate() {
        if fail_prepare_at == Some(idx) {
            return Err(PqVaultError::Io(std::io::Error::other(
                "injected prepare failure",
            )));
        }
        let (guard, temp_path) = prepare_temp_file(target, bytes, access)?;
        prepared.push((target, guard, temp_path));
    }

    // Phase 2: commit all 4 prepared temp files in sequence, rolling back on non-force failure.
    let mut rollback = CreatedFilesRollbackGuard::new(!force);
    let mut iter = prepared.into_iter();
    for step in 0..4 {
        if let Some((target, mut guard, temp_path)) = iter.next() {
            commit_temp_file(&temp_path, target, &mut guard, force)?;
            if step < 3 {
                rollback.record(target);
            }
        }
    }
    rollback.disarm();
    Ok(())
}

/// Write a full `keygen` bundle (`enc.pub`, `enc.key`, `sign.pub`, `sign.key`) transactionally.
///
/// Serializes, writes, and `sync_all()`s all 4 temp files (with `0o600` on private keys on Unix)
/// before committing any final path. When `force == false`, checks all 4 target paths upfront
/// and best-effort deletes any newly created files from this call if a later commit fails.
pub fn save_keypair_bundle(
    out_dir: &Path,
    enc: (&HybridPublicKey, &HybridPrivateKey),
    sign: (&SigningPublicKey, &SigningPrivateKey),
    passphrases: (Option<&str>, Option<&str>),
    kdf: Argon2Params,
    force: bool,
) -> Result<()> {
    write_keypair_bundle_inner(out_dir, enc, sign, passphrases, kdf, force, true, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn armored_unencrypted_and_encrypted_keys_round_trip_and_reject_bad_passphrase() {
        let (enc_pk, enc_sk) = kem::generate_keypair().expect("kem keygen");
        let (sign_pk, sign_sk) = sign::generate_keypair().expect("sign keygen");

        let dir = std::env::temp_dir().join(format!(
            "pqvault_key2_test_{}_{}",
            std::process::id(),
            getrandom::u64().expect("rng")
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        // 1) Public keys + encrypted private keys with full default Argon2id (64 MiB, t=3, p=1)
        let enc_pub_path = dir.join("enc.pub");
        let enc_key_path = dir.join("enc.key");
        let sign_pub_path = dir.join("sign.pub");
        let sign_key_path = dir.join("sign.key");

        let pass = "correct-horse-battery-staple-pqv4";
        save_encryption_public_key(&enc_pub_path, &enc_pk, false).expect("save enc.pub");
        save_encryption_private_key(
            &enc_key_path,
            &enc_sk,
            Some(pass),
            Argon2Params::default(),
            false,
        )
        .expect("save enc.key");
        save_signing_public_key(&sign_pub_path, &sign_pk, false).expect("save sign.pub");
        save_signing_private_key(
            &sign_key_path,
            &sign_sk,
            Some(pass),
            Argon2Params::default(),
            false,
        )
        .expect("save sign.key");

        // Overwrite without force must refuse with OverwriteRefused
        assert!(matches!(
            save_encryption_public_key(&enc_pub_path, &enc_pk, false),
            Err(PqVaultError::OverwriteRefused(_))
        ));
        assert!(matches!(
            save_encryption_private_key(
                &enc_key_path,
                &enc_sk,
                Some(pass),
                Argon2Params::default(),
                false,
            ),
            Err(PqVaultError::OverwriteRefused(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let enc_mode = fs::metadata(&enc_key_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            let sign_mode = fs::metadata(&sign_key_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(enc_mode, 0o600);
            assert_eq!(sign_mode, 0o600);
        }

        // Overwrite with force = true succeeds atomically
        save_encryption_private_key(
            &enc_key_path,
            &enc_sk,
            Some(pass),
            Argon2Params::default(),
            true,
        )
        .expect("overwrite with force");

        // Check PEM labels
        let enc_key_pem = fs::read_to_string(&enc_key_path).expect("read enc.key pem");
        let sign_pub_pem = fs::read_to_string(&sign_pub_path).expect("read sign.pub pem");
        let sign_key_pem = fs::read_to_string(&sign_key_path).expect("read sign.key pem");
        assert!(enc_key_pem.contains("-----BEGIN PQVAULT ENCRYPTED ENCRYPTION KEY-----"));
        assert!(sign_pub_pem.contains("-----BEGIN PQVAULT COMPOSITE SIGNING PUBLIC KEY-----"));
        assert!(sign_key_pem.contains("-----BEGIN PQVAULT ENCRYPTED COMPOSITE SIGNING KEY-----"));

        // Public key fingerprints match private key inspection
        let enc_fp = enc_pk.fingerprint();
        let sign_fp = sign_pk.fingerprint();
        assert_eq!(enc_fp.len(), 39);
        assert_eq!(sign_fp.len(), 39);
        assert_ne!(enc_fp, sign_fp);

        let inspected_enc =
            inspect_key_file_with(&enc_key_path, || Ok(Zeroizing::new(pass.to_string())))
                .expect("inspect enc.key");
        assert_eq!(inspected_enc.fingerprint, enc_fp);
        assert_eq!(inspected_enc.encrypted_at_rest, Some(true));

        let inspected_pub = inspect_key_file_with(&sign_pub_path, || {
            Err(PqVaultError::PassphraseInput("should not prompt".into()))
        })
        .expect("inspect sign.pub");
        assert_eq!(inspected_pub.fingerprint, sign_fp);
        assert_eq!(inspected_pub.encrypted_at_rest, None);

        // Correct passphrase works
        let loaded_enc_pk = load_encryption_public_key(&enc_pub_path).expect("load enc.pub");
        let loaded_enc_sk =
            load_encryption_private_key(&enc_key_path, Some(pass)).expect("load enc.key");
        let loaded_sign_pk = load_signing_public_key(&sign_pub_path).expect("load sign.pub");
        let loaded_sign_sk =
            load_signing_private_key(&sign_key_path, Some(pass)).expect("load sign.key");

        assert_eq!(loaded_enc_pk.to_bytes(), enc_pk.to_bytes());
        assert_eq!(loaded_enc_sk.seed(), enc_sk.seed());
        assert_eq!(loaded_sign_pk.bytes, sign_pk.bytes);
        assert_eq!(loaded_sign_sk.seed(), sign_sk.seed());

        // Wrong passphrase must fail with InvalidPassphrase
        assert!(matches!(
            load_encryption_private_key(&enc_key_path, Some("wrong-passphrase")),
            Err(PqVaultError::InvalidPassphrase)
        ));
        assert!(matches!(
            load_signing_private_key(&sign_key_path, Some("wrong-passphrase")),
            Err(PqVaultError::InvalidPassphrase)
        ));

        // Cross-role confusion must fail
        assert!(load_encryption_public_key(&sign_pub_path).is_err());
        assert!(load_signing_public_key(&enc_pub_path).is_err());
        assert!(load_encryption_private_key(&sign_key_path, Some(pass)).is_err());
        assert!(load_signing_private_key(&enc_key_path, Some(pass)).is_err());

        // 2) Unencrypted private keys (--no-passphrase)
        let unenc_enc_path = dir.join("unenc_enc.key");
        let unenc_sign_path = dir.join("unenc_sign.key");
        save_encryption_private_key(
            &unenc_enc_path,
            &enc_sk,
            None,
            Argon2Params::default(),
            false,
        )
        .expect("save unenc enc.key");
        save_signing_private_key(
            &unenc_sign_path,
            &sign_sk,
            None,
            Argon2Params::default(),
            false,
        )
        .expect("save unenc sign.key");

        let u_enc = load_encryption_private_key(&unenc_enc_path, None).expect("load unenc enc");
        let u_sign = load_signing_private_key(&unenc_sign_path, None).expect("load unenc sign");
        assert_eq!(u_enc.seed(), enc_sk.seed());
        assert_eq!(u_sign.seed(), sign_sk.seed());

        // Mismatched raw key length inside valid PQK2 wrapper must fail cleanly
        let bad_blob = encode_unencrypted_blob(ROLE_SIGN_PRIVATE, &[0x11u8; 32]);
        let bad_pem = format_pem(LABEL_SIGN_PRIVATE_UNENCRYPTED, &bad_blob);
        let bad_len_path = dir.join("bad_len_sign.key");
        fs::write(&bad_len_path, bad_pem.as_bytes()).expect("write bad len");
        assert!(matches!(
            load_signing_private_key(&bad_len_path, None),
            Err(PqVaultError::InvalidKeyFormat(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_bundle_rolls_back_earlier_files_when_later_write_fails() {
        let (enc_pk, enc_sk) = kem::generate_keypair().expect("kem keygen");
        let (sign_pk, sign_sk) = sign::generate_keypair().expect("sign keygen");

        let dir = std::env::temp_dir().join(format!(
            "pqvault_keygen_rollback_{}_{}",
            std::process::id(),
            getrandom::u64().expect("rng")
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        // Pre-populate sign.pub so step 3 fails mid-bundle (bypassing precheck to simulate I/O error)
        let sign_pub_path = dir.join("sign.pub");
        fs::write(&sign_pub_path, b"preexisting blocker").expect("write blocker");

        let res = write_keypair_bundle_inner(
            &dir,
            (&enc_pk, &enc_sk),
            (&sign_pk, &sign_sk),
            (None, None),
            Argon2Params::default(),
            false,
            false,
            None,
        );
        assert!(res.is_err());

        // Earlier files newly created by the failed keygen call must be cleaned up automatically
        assert!(
            !dir.join("enc.pub").exists(),
            "enc.pub should be rolled back"
        );
        assert!(
            !dir.join("enc.key").exists(),
            "enc.key should be rolled back"
        );
        assert!(
            sign_pub_path.exists(),
            "pre-existing sign.pub must not be deleted"
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".pqvault.tmp."))
            .collect();
        assert!(leftovers.is_empty(), "all temp files must be cleaned up");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_force_prepare_failure_leaves_existing_files_untouched_and_cleans_temps() {
        let (enc_pk, enc_sk) = kem::generate_keypair().expect("kem keygen");
        let (sign_pk, sign_sk) = sign::generate_keypair().expect("sign keygen");

        let dir = std::env::temp_dir().join(format!(
            "pqvault_keygen_force_prepare_{}_{}",
            std::process::id(),
            getrandom::u64().expect("rng")
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        let sentinels = [
            ("enc.pub", b"old-enc-pub".as_slice()),
            ("enc.key", b"old-enc-key".as_slice()),
            ("sign.pub", b"old-sign-pub".as_slice()),
            ("sign.key", b"old-sign-key".as_slice()),
        ];
        for (name, bytes) in sentinels {
            fs::write(dir.join(name), bytes).expect("write sentinel");
        }

        // Fail while preparing temp #3 (after temps #0, #1, #2 are already synced on disk)
        let res = write_keypair_bundle_inner(
            &dir,
            (&enc_pk, &enc_sk),
            (&sign_pk, &sign_sk),
            (None, None),
            Argon2Params::default(),
            true,
            true,
            Some(3),
        );
        assert!(res.is_err());

        for (name, expected) in sentinels {
            assert_eq!(
                fs::read(dir.join(name)).expect("read existing"),
                expected,
                "{name} must remain untouched after --force prepare failure"
            );
        }
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".pqvault.tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "all uncommitted temp files must be cleaned up"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
