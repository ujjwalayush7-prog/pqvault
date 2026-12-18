//! Composite post-quantum + classical digital signatures per RFC 10073
//! (`draft-ietf-lamps-pq-composite-sigs`, `id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`).
//!
//! Construction summary (RFC 10073 Sections 2.2, 3, 4, 6):
//! - Domain `Prefix`: `b"CompositeAlgorithmSignatures2025"` (32 B,
//!   hex `436f6d706f73697465416c676f726974686d5369676e61747572657332303235`)
//! - Algorithm `Label`: `b"COMPSIG-MLDSA65-Ed25519-SHA512"` (30 B,
//!   hex `434f4d505349472d4d4c44534136352d456432353531392d534841353132`)
//! - Pre-hash (`PH`): `SHA-512` (64 B)
//! - Message representative: `M' = Prefix || Label || len(ctx) (u8) || ctx || SHA-512(message)`
//! - Component signing/verification over `M'`:
//!     - `ML-DSA-65.Sign(mldsa_sk, M', ctx=Label)` / `ML-DSA-65.Verify(mldsa_pk, M', mldsa_sig, ctx=Label)`
//!     - `Ed25519.Sign(ed25519_sk, M')` / `Ed25519.VerifyStrict(ed25519_pk, M', ed25519_sig)`
//! - Wire sizes:
//!     - Private seed: `64 B` = `mldsa65_seed (32 B) || ed25519_seed (32 B)`
//!     - Public key:   `1,984 B` = `mldsa65_pk (1,952 B) || ed25519_pk (32 B)`
//!     - Signature:    `3,373 B` = `mldsa65_sig (3,309 B) || ed25519_sig (64 B)`

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use libcrux_ml_dsa::{KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{PqVaultError, Result, fill_os_random};

/// Exact byte length of an ML-DSA-65 verification (public) key (`1,952 B`).
pub const ML_DSA_65_PK_LEN: usize = MLDSA65VerificationKey::len();
/// Exact byte length of an expanded ML-DSA-65 signing key (`4,032 B`, legacy v2 `sign.key` size).
pub const ML_DSA_65_SK_LEN: usize = MLDSA65SigningKey::len();
/// Exact byte length of an ML-DSA-65 private generation seed (`32 B`).
pub const ML_DSA_65_SEED_LEN: usize = KEY_GENERATION_RANDOMNESS_SIZE;
/// Exact byte length of an ML-DSA-65 signature (`3,309 B`).
pub const ML_DSA_65_SIG_LEN: usize = MLDSA65Signature::len();

/// Exact byte length of an Ed25519 public key (`32 B`).
pub const ED25519_PK_LEN: usize = 32;
/// Exact byte length of an Ed25519 private seed (`32 B`).
pub const ED25519_SEED_LEN: usize = 32;
/// Exact byte length of an Ed25519 signature (`64 B`).
pub const ED25519_SIG_LEN: usize = 64;

/// Exact byte length of a composite `id-MLDSA65-Ed25519-SHA512` private seed (`64 B`).
pub const COMPOSITE_SIGN_SEED_LEN: usize = ML_DSA_65_SEED_LEN + ED25519_SEED_LEN;
/// Exact byte length of a composite `id-MLDSA65-Ed25519-SHA512` public key (`1,984 B`).
pub const COMPOSITE_SIGN_PK_LEN: usize = ML_DSA_65_PK_LEN + ED25519_PK_LEN;
/// Exact byte length of a composite `id-MLDSA65-Ed25519-SHA512` signature (`3,373 B`).
pub const COMPOSITE_SIG_LEN: usize = ML_DSA_65_SIG_LEN + ED25519_SIG_LEN;

/// RFC 10073 Section 2.2 fixed domain-separator `Prefix` (32 bytes):
/// `"CompositeAlgorithmSignatures2025"`.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 Section 6 algorithm `Label` for `id-MLDSA65-Ed25519-SHA512` (30 bytes):
/// `"COMPSIG-MLDSA65-Ed25519-SHA512"` (OID `1.3.6.1.5.5.7.6.48`).
pub const COMPOSITE_LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Application context (`ctx`) for `PQV4` streaming SHA3-256 transcripts (`len <= 255`).
pub const STREAM_SIGNING_CONTEXT: &[u8] = b"pqvault-v4-composite-stream";

/// Composite `id-MLDSA65-Ed25519-SHA512` public key (`1,984 B`: `mldsa65_pk || ed25519_pk`).
#[derive(Clone, PartialEq, Eq)]
pub struct SigningPublicKey {
    pub bytes: [u8; COMPOSITE_SIGN_PK_LEN],
}

/// Composite `id-MLDSA65-Ed25519-SHA512` private seed (`64 B`: `mldsa65_seed || ed25519_seed`),
/// stored in a `Zeroizing<[u8; 64]>` buffer cleared on drop.
#[derive(Clone)]
pub struct SigningPrivateKey {
    seed: Zeroizing<[u8; COMPOSITE_SIGN_SEED_LEN]>,
}

impl Zeroize for SigningPrivateKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for SigningPrivateKey {}

/// Expanded component signing keys derived deterministically on demand from [`SigningPrivateKey`].
/// Both ML-DSA-65 (`4,032 B`) and Ed25519 (`32 B`) secrets are zeroized on drop.
pub struct ExpandedSigningKey {
    pub(crate) mldsa_sk: MLDSA65SigningKey,
    pub(crate) ed25519_sk: Ed25519SigningKey,
    pub pk: SigningPublicKey,
}

impl Drop for ExpandedSigningKey {
    fn drop(&mut self) {
        self.mldsa_sk.as_mut_slice().zeroize();
    }
}

/// Composite `id-MLDSA65-Ed25519-SHA512` signature (`3,373 B`: `mldsa65_sig || ed25519_sig`).
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeSignature {
    pub bytes: [u8; COMPOSITE_SIG_LEN],
}

impl SigningPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; COMPOSITE_SIGN_PK_LEN] = bytes.try_into().map_err(|_| {
            PqVaultError::InvalidKeyFormat(format!(
                "expected {COMPOSITE_SIGN_PK_LEN} bytes for composite signing public key, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self { bytes: arr })
    }

    pub fn mldsa_bytes(&self) -> &[u8] {
        &self.bytes[..ML_DSA_65_PK_LEN]
    }

    pub fn ed25519_bytes(&self) -> &[u8] {
        &self.bytes[ML_DSA_65_PK_LEN..]
    }

    /// Compute raw 16-byte domain-separated SHA3-256 public key fingerprint.
    pub fn fingerprint_bytes(&self) -> [u8; 16] {
        crate::compute_public_key_fingerprint_bytes(b"PQVAULT-COMPOSITE-SIGN-PK-V3", &self.bytes)
    }

    /// Compute domain-separated SHA3-256 public key fingerprint (16 bytes, uppercase hyphenated hex).
    pub fn fingerprint(&self) -> String {
        crate::format_fingerprint_hex(&self.fingerprint_bytes())
    }
}

impl SigningPrivateKey {
    pub fn from_seed(seed: [u8; COMPOSITE_SIGN_SEED_LEN]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn seed(&self) -> &[u8; COMPOSITE_SIGN_SEED_LEN] {
        &self.seed
    }

    pub fn to_zeroizing_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut arr = Zeroizing::new([0u8; COMPOSITE_SIGN_SEED_LEN]);
        if bytes.len() != COMPOSITE_SIGN_SEED_LEN {
            return Err(PqVaultError::InvalidKeyFormat(format!(
                "expected {COMPOSITE_SIGN_SEED_LEN} bytes for composite signing private seed, got {}",
                bytes.len()
            )));
        }
        arr.copy_from_slice(bytes);
        Ok(Self { seed: arr })
    }
}

impl CompositeSignature {
    pub fn as_bytes(&self) -> &[u8; COMPOSITE_SIG_LEN] {
        &self.bytes
    }

    pub fn to_bytes(&self) -> [u8; COMPOSITE_SIG_LEN] {
        self.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; COMPOSITE_SIG_LEN] = bytes.try_into().map_err(|_| {
            PqVaultError::InvalidEnvelope(format!(
                "expected {COMPOSITE_SIG_LEN} bytes for composite signature, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self { bytes: arr })
    }

    pub fn mldsa_bytes(&self) -> &[u8] {
        &self.bytes[..ML_DSA_65_SIG_LEN]
    }

    pub fn ed25519_bytes(&self) -> &[u8] {
        &self.bytes[ML_DSA_65_SIG_LEN..]
    }
}

/// Build the RFC 10073 Section 2.2 message representative:
/// `M' := Prefix || Label || len(ctx) || ctx || SHA-512(message)`.
fn build_message_representative(message: &[u8], context: &[u8]) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(context.len()).ok()?;
    let prehash = Sha512::digest(message);

    let mut m_prime = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + context.len() + prehash.len(),
    );
    m_prime.extend_from_slice(COMPOSITE_PREFIX);
    m_prime.extend_from_slice(COMPOSITE_LABEL);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(context);
    m_prime.extend_from_slice(&prehash);
    Some(m_prime)
}

/// Deterministically expand a 64-byte composite private seed (`mldsa65_seed || ed25519_seed`)
/// into component signing keys inside zeroized temporary buffers.
pub fn expand_signing_key(sk: &SigningPrivateKey) -> ExpandedSigningKey {
    let mut mldsa_seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
    mldsa_seed.copy_from_slice(&sk.seed[..ML_DSA_65_SEED_LEN]);
    let mut kp = ml_dsa_65::generate_key_pair(*mldsa_seed);

    let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    ed_seed.copy_from_slice(&sk.seed[ML_DSA_65_SEED_LEN..]);
    let ed25519_sk = Ed25519SigningKey::from_bytes(&ed_seed);
    let ed25519_pk = ed25519_sk.verifying_key();

    let mut pk_bytes = [0u8; COMPOSITE_SIGN_PK_LEN];
    pk_bytes[..ML_DSA_65_PK_LEN].copy_from_slice(kp.verification_key.as_ref());
    pk_bytes[ML_DSA_65_PK_LEN..].copy_from_slice(ed25519_pk.as_bytes());

    let mldsa_sk = MLDSA65SigningKey::new(*kp.signing_key.as_ref());
    kp.signing_key.as_mut_slice().zeroize();

    ExpandedSigningKey {
        mldsa_sk,
        ed25519_sk,
        pk: SigningPublicKey { bytes: pk_bytes },
    }
}

/// Deterministically derive a composite `id-MLDSA65-Ed25519-SHA512` keypair from a 64-byte seed.
pub fn keygen_from_seed(
    seed: [u8; COMPOSITE_SIGN_SEED_LEN],
) -> (SigningPublicKey, SigningPrivateKey) {
    let seed = Zeroizing::new(seed);
    let sk = SigningPrivateKey::from_seed(*seed);
    let expanded = expand_signing_key(&sk);
    (expanded.pk.clone(), sk)
}

/// Generate a fresh composite `id-MLDSA65-Ed25519-SHA512` signing keypair from OS randomness.
pub fn generate_keypair() -> Result<(SigningPublicKey, SigningPrivateKey)> {
    let mut seed = Zeroizing::new([0u8; COMPOSITE_SIGN_SEED_LEN]);
    fill_os_random(&mut *seed)?;
    Ok(keygen_from_seed(*seed))
}

/// Deterministically sign `message` with composite `id-MLDSA65-Ed25519-SHA512`
/// under `context` (`len <= 255`) using caller-supplied ML-DSA signing randomness.
pub fn sign_with_context_and_rand(
    sk: &SigningPrivateKey,
    message: &[u8],
    context: &[u8],
    mldsa_rand: [u8; SIGNING_RANDOMNESS_SIZE],
) -> Result<CompositeSignature> {
    let rand_buf = Zeroizing::new(mldsa_rand);
    let m_prime = build_message_representative(message, context).ok_or_else(|| {
        PqVaultError::SigningFailed(format!(
            "signing context length {} exceeds 255 bytes",
            context.len()
        ))
    })?;

    let expanded = expand_signing_key(sk);

    let mldsa_sig = ml_dsa_65::sign(&expanded.mldsa_sk, &m_prime, COMPOSITE_LABEL, *rand_buf)
        .map_err(|e| PqVaultError::SigningFailed(format!("{e:?}")))?;
    let ed_sig = expanded.ed25519_sk.sign(&m_prime);

    let mut sig_bytes = [0u8; COMPOSITE_SIG_LEN];
    sig_bytes[..ML_DSA_65_SIG_LEN].copy_from_slice(mldsa_sig.as_ref());
    sig_bytes[ML_DSA_65_SIG_LEN..].copy_from_slice(&ed_sig.to_bytes());
    Ok(CompositeSignature { bytes: sig_bytes })
}

/// Sign `message` with composite `id-MLDSA65-Ed25519-SHA512` under domain `context` (`len <= 255`).
pub fn sign_with_context(
    sk: &SigningPrivateKey,
    message: &[u8],
    context: &[u8],
) -> Result<CompositeSignature> {
    let mut rand_buf = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
    fill_os_random(&mut *rand_buf)?;
    sign_with_context_and_rand(sk, message, context, *rand_buf)
}

/// Verify an RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite signature strictly.
///
/// Verification succeeds **only if both** ML-DSA-65 (with `mldsa_ctx = Label`) and
/// `Ed25519::verify_strict` pass over `M'`.
pub fn verify_with_context(
    pk: &SigningPublicKey,
    message: &[u8],
    context: &[u8],
    signature: &CompositeSignature,
) -> Result<()> {
    let m_prime = build_message_representative(message, context)
        .ok_or(PqVaultError::SignatureVerificationFailed)?;

    let mldsa_pk_arr: [u8; ML_DSA_65_PK_LEN] = pk
        .mldsa_bytes()
        .try_into()
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;
    let ed_pk_arr: [u8; ED25519_PK_LEN] = pk
        .ed25519_bytes()
        .try_into()
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;

    let mldsa_sig_arr: [u8; ML_DSA_65_SIG_LEN] = signature
        .mldsa_bytes()
        .try_into()
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;
    let ed_sig_arr: [u8; ED25519_SIG_LEN] = signature
        .ed25519_bytes()
        .try_into()
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;

    let libcrux_pk = MLDSA65VerificationKey::new(mldsa_pk_arr);
    let libcrux_sig = MLDSA65Signature::new(mldsa_sig_arr);
    ml_dsa_65::verify(&libcrux_pk, &m_prime, COMPOSITE_LABEL, &libcrux_sig)
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;

    let ed_vk = Ed25519VerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;
    let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);
    ed_vk
        .verify_strict(&m_prime, &ed_sig)
        .map_err(|_| PqVaultError::SignatureVerificationFailed)?;

    Ok(())
}

/// Sign `message` (e.g., 32-byte `PQV3` transcript hash) under [`STREAM_SIGNING_CONTEXT`].
pub fn sign(sk: &SigningPrivateKey, message: &[u8]) -> Result<CompositeSignature> {
    sign_with_context(sk, message, STREAM_SIGNING_CONTEXT)
}

/// Verify a composite signature over `message` under [`STREAM_SIGNING_CONTEXT`].
pub fn verify(pk: &SigningPublicKey, message: &[u8], signature: &CompositeSignature) -> Result<()> {
    verify_with_context(pk, message, STREAM_SIGNING_CONTEXT, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    #[test]
    fn rfc10073_constants_and_wire_sizes_match_spec() {
        assert_eq!(COMPOSITE_PREFIX.len(), 32);
        assert_eq!(COMPOSITE_LABEL, b"COMPSIG-MLDSA65-Ed25519-SHA512");
        assert_eq!(COMPOSITE_SIGN_SEED_LEN, 64);
        assert_eq!(COMPOSITE_SIGN_PK_LEN, 1984);
        assert_eq!(COMPOSITE_SIG_LEN, 3373);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);
        assert_eq!(ED25519_SIG_LEN, 64);
    }

    #[test]
    fn composite_sign_verify_and_single_bit_tamper_on_both_halves() {
        let seed = [0x5Au8; COMPOSITE_SIGN_SEED_LEN];
        let (pk_a, sk_a) = keygen_from_seed(seed);
        let (pk_b, sk_b) = keygen_from_seed(seed);
        assert_eq!(pk_a.bytes, pk_b.bytes);
        assert_eq!(sk_a.seed(), sk_b.seed());

        let msg = [0xABu8; 32];
        let sig = sign(&sk_a, &msg).expect("composite sign");
        verify(&pk_a, &msg, &sig).expect("composite verify should succeed");

        // Flip 1 bit in ML-DSA-65 half (bytes 0..3309)
        let mut bad_mldsa = sig.clone();
        bad_mldsa.bytes[0] ^= 0x01;
        assert!(matches!(
            verify(&pk_a, &msg, &bad_mldsa),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        let mut bad_mldsa_end = sig.clone();
        bad_mldsa_end.bytes[ML_DSA_65_SIG_LEN - 1] ^= 0x80;
        assert!(matches!(
            verify(&pk_a, &msg, &bad_mldsa_end),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        // Flip 1 bit in Ed25519 half (bytes 3309..3373)
        let mut bad_ed = sig.clone();
        bad_ed.bytes[ML_DSA_65_SIG_LEN] ^= 0x01;
        assert!(matches!(
            verify(&pk_a, &msg, &bad_ed),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        let mut bad_ed_end = sig.clone();
        bad_ed_end.bytes[COMPOSITE_SIG_LEN - 1] ^= 0x01;
        assert!(matches!(
            verify(&pk_a, &msg, &bad_ed_end),
            Err(PqVaultError::SignatureVerificationFailed)
        ));

        // Wrong context or wrong message must also return SignatureVerificationFailed
        assert!(matches!(
            verify_with_context(&pk_a, &msg, b"wrong-context", &sig),
            Err(PqVaultError::SignatureVerificationFailed)
        ));
        assert!(matches!(
            verify(&pk_a, &[0xCDu8; 32], &sig),
            Err(PqVaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rfc10073_appendix_e_id_mldsa65_ed25519_sha512_kat() {
        // Official RFC 10073 Appendix E vector for `id-MLDSA65-Ed25519-SHA512`
        let m = b"The quick brown fox jumps over the lazy dog.";
        let ctx = b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";

        let sk_b64 = "I6V4IFKJVV5l3fVnYBy0cV+1k6d5ao9x1mjDvKh22Tdg6XQfX7imizxJC5Pkqg5dgiBu87jiJC4bz0cp8uFGqg==";
        let pk_b64 = concat!(
            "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"
        );
        let s_empty_b64 = concat!(
            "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"
        );
        let s_ctx_b64 = concat!(
            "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"
        );

        let sk_raw = BASE64.decode(sk_b64).expect("decode sk");
        let pk_raw = BASE64.decode(pk_b64).expect("decode pk");
        let s_empty_raw = BASE64.decode(s_empty_b64).expect("decode s");
        let s_ctx_raw = BASE64.decode(s_ctx_b64).expect("decode sWithContext");

        let sk = SigningPrivateKey::from_bytes(&sk_raw).expect("parse composite sk");
        let (derived_pk, _) = keygen_from_seed(*sk.seed());
        assert_eq!(
            derived_pk.to_bytes(),
            pk_raw,
            "RFC 10073 derived pk mismatch"
        );

        let pk = SigningPublicKey::from_bytes(&pk_raw).expect("parse composite pk");
        let sig_empty = CompositeSignature::from_bytes(&s_empty_raw).expect("parse empty-ctx sig");
        let sig_ctx = CompositeSignature::from_bytes(&s_ctx_raw).expect("parse ctx sig");

        verify_with_context(&pk, m, b"", &sig_empty)
            .expect("RFC 10073 empty-context composite KAT failed");
        verify_with_context(&pk, m, ctx, &sig_ctx)
            .expect("RFC 10073 with-context composite KAT failed");
    }
}
