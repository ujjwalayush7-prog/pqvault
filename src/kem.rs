//! Spec-compliant IETF X-Wing hybrid KEM (`draft-connolly-cfrg-xwing-kem-11`).
//!
//! Combines ML-KEM-768 (FIPS 203) and X25519 with:
//! - 32-byte private decapsulation seed expanded via `SHAKE256` (96 bytes):
//!     - `expanded[0..64]`  -> `mlkem768::generate_key_pair` (`d || z`)
//!     - `expanded[64..96]` -> X25519 `StaticSecret`
//! - Exact wire ordering:
//!     - Public key (`1,216 B`): `pk_M (1,184 B) || pk_X (32 B)`
//!     - Ciphertext (`1,120 B`): `ct_M (1,088 B) || ct_X (32 B)`
//! - Exact X-Wing SHA3-256 combiner:
//!   `shared_secret = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`
//!   where `XWingLabel = b"\\.//^\\"` (hex `5c2e2f2f5e5c`).

use libcrux_ml_kem::SHARED_SECRET_SIZE;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, XofReader};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{PqVaultError, Result, fill_os_random};

/// Exact byte length of an X-Wing private decapsulation seed.
pub const XWING_SEED_LEN: usize = 32;
/// Exact byte length of an X25519 public key and ciphertext component.
pub const X25519_KEY_LEN: usize = 32;
/// Exact byte length of an ML-KEM-768 encapsulation (public) key.
pub const ML_KEM_768_PK_LEN: usize = MlKem768PublicKey::len();
/// Exact byte length of an ML-KEM-768 decapsulation (private) key.
pub const ML_KEM_768_SK_LEN: usize = MlKem768PrivateKey::len();
/// Exact byte length of an ML-KEM-768 ciphertext.
pub const ML_KEM_768_CT_LEN: usize = MlKem768Ciphertext::len();
/// Exact byte length of an X-Wing public key (`pk_M || pk_X`).
pub const XWING_PK_LEN: usize = ML_KEM_768_PK_LEN + X25519_KEY_LEN;
/// Exact byte length of an X-Wing ciphertext (`ct_M || ct_X`).
pub const XWING_CT_LEN: usize = ML_KEM_768_CT_LEN + X25519_KEY_LEN;
/// Exact byte length of the combined hybrid shared secret.
pub const HYBRID_SHARED_SECRET_LEN: usize = 32;

/// 6-byte X-Wing combiner label (`\.//^\`, hex `5c2e2f2f5e5c`) per draft-11.
pub const XWING_LABEL: [u8; 6] = *b"\\.//^\\";

/// X-Wing public key (`1,216 B`: `pk_M (1,184 B) || pk_X (32 B)`).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub mlkem: [u8; ML_KEM_768_PK_LEN],
    pub x25519: [u8; X25519_KEY_LEN],
}

/// X-Wing private key stored compactly as a 32-byte random seed, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridPrivateKey {
    seed: [u8; XWING_SEED_LEN],
}

/// Expanded X-Wing decapsulation key material derived deterministically from the
/// 32-byte seed. All secret components implement `Drop` zeroization.
pub struct ExpandedDecapsulationKey {
    pub(crate) mlkem_sk: MlKem768PrivateKey,
    pub(crate) x25519_sk: X25519StaticSecret,
    pub pk: HybridPublicKey,
}

/// X-Wing ciphertext (`1,120 B`: `ct_M (1,088 B) || ct_X (32 B)`).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub mlkem_ct: [u8; ML_KEM_768_CT_LEN],
    pub x25519_ephemeral_pk: [u8; X25519_KEY_LEN],
}

impl HybridPublicKey {
    /// Serialize as `pk_M (1,184 B) || pk_X (32 B)` (`1,216` bytes total).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(XWING_PK_LEN);
        out.extend_from_slice(&self.mlkem);
        out.extend_from_slice(&self.x25519);
        out
    }

    /// Compute raw 16-byte domain-separated SHA3-256 public key fingerprint.
    pub fn fingerprint_bytes(&self) -> [u8; 16] {
        let mut raw = [0u8; XWING_PK_LEN];
        raw[..ML_KEM_768_PK_LEN].copy_from_slice(&self.mlkem);
        raw[ML_KEM_768_PK_LEN..].copy_from_slice(&self.x25519);
        crate::compute_public_key_fingerprint_bytes(b"PQVAULT-XWING-PK-V3", &raw)
    }

    /// Compute domain-separated SHA3-256 public key fingerprint (16 bytes, uppercase hyphenated hex).
    pub fn fingerprint(&self) -> String {
        crate::format_fingerprint_hex(&self.fingerprint_bytes())
    }

    /// Deserialize from `pk_M (1,184 B) || pk_X (32 B)` and validate `pk_M`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != XWING_PK_LEN {
            return Err(PqVaultError::InvalidKeyFormat(format!(
                "expected {XWING_PK_LEN} bytes for X-Wing public key, got {}",
                bytes.len()
            )));
        }
        let mlkem: [u8; ML_KEM_768_PK_LEN] = bytes[..ML_KEM_768_PK_LEN]
            .try_into()
            .map_err(|_| PqVaultError::InvalidKeyFormat("bad ml-kem public key slice".into()))?;
        let x25519: [u8; X25519_KEY_LEN] = bytes[ML_KEM_768_PK_LEN..]
            .try_into()
            .map_err(|_| PqVaultError::InvalidKeyFormat("bad x25519 public key slice".into()))?;

        let parsed_mlkem = MlKem768PublicKey::from(&mlkem);
        if !mlkem768::validate_public_key(&parsed_mlkem) {
            return Err(PqVaultError::InvalidMlKemPublicKey);
        }

        Ok(Self { mlkem, x25519 })
    }
}

impl HybridPrivateKey {
    /// Construct from a raw 32-byte X-Wing seed.
    pub fn from_seed(seed: [u8; XWING_SEED_LEN]) -> Self {
        Self { seed }
    }

    /// Borrow the 32-byte private seed inside crate boundaries.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn seed(&self) -> &[u8; XWING_SEED_LEN] {
        &self.seed
    }

    /// Serialize the 32-byte private seed into a `Zeroizing` buffer.
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    /// Deserialize a 32-byte private seed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let seed: [u8; XWING_SEED_LEN] = bytes.try_into().map_err(|_| {
            PqVaultError::InvalidKeyFormat(format!(
                "expected {XWING_SEED_LEN} bytes for X-Wing private seed, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self { seed })
    }
}

impl HybridCiphertext {
    /// Serialize as `ct_M (1,088 B) || ct_X (32 B)` (`1,120` bytes total).
    pub fn to_bytes(&self) -> [u8; XWING_CT_LEN] {
        let mut out = [0u8; XWING_CT_LEN];
        out[..ML_KEM_768_CT_LEN].copy_from_slice(&self.mlkem_ct);
        out[ML_KEM_768_CT_LEN..].copy_from_slice(&self.x25519_ephemeral_pk);
        out
    }

    /// Deserialize from `ct_M (1,088 B) || ct_X (32 B)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != XWING_CT_LEN {
            return Err(PqVaultError::InvalidEnvelope(format!(
                "expected {XWING_CT_LEN} bytes for X-Wing ciphertext, got {}",
                bytes.len()
            )));
        }
        let mlkem_ct: [u8; ML_KEM_768_CT_LEN] = bytes[..ML_KEM_768_CT_LEN]
            .try_into()
            .map_err(|_| PqVaultError::InvalidEnvelope("bad ml-kem ciphertext slice".into()))?;
        let x25519_ephemeral_pk: [u8; X25519_KEY_LEN] = bytes[ML_KEM_768_CT_LEN..]
            .try_into()
            .map_err(|_| PqVaultError::InvalidEnvelope("bad x25519 ciphertext slice".into()))?;
        Ok(Self {
            mlkem_ct,
            x25519_ephemeral_pk,
        })
    }
}

/// Deterministically expand a 32-byte X-Wing private seed via `SHAKE256(seed)` (96 bytes):
/// - `expanded[0..64]`  -> `mlkem768::generate_key_pair` (`d || z`)
/// - `expanded[64..96]` -> X25519 `StaticSecret` and corresponding `pk_X`
pub fn expand_decapsulation_key(sk: &HybridPrivateKey) -> ExpandedDecapsulationKey {
    let mut hasher = Shake256::default();
    shake::Update::update(&mut hasher, &sk.seed);
    let mut reader = hasher.finalize_xof();

    let mut expanded = Zeroizing::new([0u8; 96]);
    reader.read(&mut *expanded);

    let mut mlkem_randomness = Zeroizing::new([0u8; 64]);
    mlkem_randomness.copy_from_slice(&expanded[0..64]);
    let kem_kp = mlkem768::generate_key_pair(*mlkem_randomness);
    let (mlkem_sk, mlkem_pk) = kem_kp.into_parts();

    let mut x_seed = Zeroizing::new([0u8; X25519_KEY_LEN]);
    x_seed.copy_from_slice(&expanded[64..96]);
    let x25519_sk = X25519StaticSecret::from(*x_seed);
    let x25519_pk = X25519PublicKey::from(&x25519_sk);

    ExpandedDecapsulationKey {
        mlkem_sk,
        x25519_sk,
        pk: HybridPublicKey {
            mlkem: *mlkem_pk.as_slice(),
            x25519: x25519_pk.to_bytes(),
        },
    }
}

/// Deterministically derive an X-Wing keypair from a 32-byte seed.
pub fn keygen_from_seed(seed: [u8; XWING_SEED_LEN]) -> (HybridPublicKey, HybridPrivateKey) {
    let sk = HybridPrivateKey::from_seed(seed);
    let expanded = expand_decapsulation_key(&sk);
    (expanded.pk.clone(), sk)
}

/// Generate a fresh X-Wing encryption keypair using a 32-byte OS random seed.
pub fn generate_keypair() -> Result<(HybridPublicKey, HybridPrivateKey)> {
    let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
    fill_os_random(&mut *seed)?;
    Ok(keygen_from_seed(*seed))
}

/// Deterministic X-Wing encapsulation (`EncapsulateDerand`) given 64 bytes of
/// encapsulation randomness (`eseed[0..32]` for ML-KEM-768, `eseed[32..64]` for
/// ephemeral X25519) per `draft-connolly-cfrg-xwing-kem-11`.
pub fn encapsulate_with_seed(
    recipient_pk: &HybridPublicKey,
    eseed: [u8; 64],
) -> Result<(HybridCiphertext, Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]>)> {
    let eseed = Zeroizing::new(eseed);
    let mlkem_pk = MlKem768PublicKey::from(&recipient_pk.mlkem);
    if !mlkem768::validate_public_key(&mlkem_pk) {
        return Err(PqVaultError::InvalidMlKemPublicKey);
    }

    let mut mlkem_eseed = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
    mlkem_eseed.copy_from_slice(&eseed[0..32]);
    let (mlkem_ct, mlkem_ss_raw) = mlkem768::encapsulate(&mlkem_pk, *mlkem_eseed);
    let mlkem_ss = Zeroizing::new(mlkem_ss_raw);

    let mut x_eseed = Zeroizing::new([0u8; X25519_KEY_LEN]);
    x_eseed.copy_from_slice(&eseed[32..64]);
    let eph_sk = X25519StaticSecret::from(*x_eseed);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let rec_x_pk = X25519PublicKey::from(recipient_pk.x25519);
    let x_shared = eph_sk.diffie_hellman(&rec_x_pk);
    if !x_shared.was_contributory() {
        return Err(PqVaultError::NonContributoryX25519);
    }

    let ct_x25519 = eph_pk.to_bytes();
    let shared_secret = xwing_combine(
        &mlkem_ss,
        x_shared.as_bytes(),
        &ct_x25519,
        &recipient_pk.x25519,
    );

    let ct = HybridCiphertext {
        mlkem_ct: *mlkem_ct.as_slice(),
        x25519_ephemeral_pk: ct_x25519,
    };
    Ok((ct, shared_secret))
}

/// Encapsulate a fresh 256-bit X-Wing shared secret to `recipient_pk`.
pub fn encapsulate(
    recipient_pk: &HybridPublicKey,
) -> Result<(HybridCiphertext, Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]>)> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    fill_os_random(&mut *eseed)?;
    encapsulate_with_seed(recipient_pk, *eseed)
}

/// Decapsulate an X-Wing `HybridCiphertext` using an already-expanded keypair.
pub fn decapsulate_expanded(
    expanded: &ExpandedDecapsulationKey,
    ct: &HybridCiphertext,
) -> Result<Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]>> {
    let eph_pk = X25519PublicKey::from(ct.x25519_ephemeral_pk);
    let x_shared = expanded.x25519_sk.diffie_hellman(&eph_pk);
    if !x_shared.was_contributory() {
        return Err(PqVaultError::NonContributoryX25519);
    }

    let mlkem_ct = MlKem768Ciphertext::from(&ct.mlkem_ct);
    let mlkem_ss = Zeroizing::new(mlkem768::decapsulate(&expanded.mlkem_sk, &mlkem_ct));

    Ok(xwing_combine(
        &mlkem_ss,
        x_shared.as_bytes(),
        &ct.x25519_ephemeral_pk,
        &expanded.pk.x25519,
    ))
}

/// Decapsulate an X-Wing `HybridCiphertext` using the 32-byte private seed `recipient_sk`.
pub fn decapsulate(
    recipient_sk: &HybridPrivateKey,
    ct: &HybridCiphertext,
) -> Result<Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]>> {
    let expanded = expand_decapsulation_key(recipient_sk);
    decapsulate_expanded(&expanded, ct)
}

/// Exact IETF X-Wing SHA3-256 combiner (`draft-connolly-cfrg-xwing-kem-11`):
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`
fn xwing_combine(
    ss_mlkem: &[u8; SHARED_SECRET_SIZE],
    ss_x25519: &[u8; X25519_KEY_LEN],
    ct_x25519: &[u8; X25519_KEY_LEN],
    pk_x25519: &[u8; X25519_KEY_LEN],
) -> Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_x25519);
    hasher.update(pk_x25519);
    hasher.update(XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_LEN]);
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_label_hex_matches_spec() {
        assert_eq!(XWING_LABEL, [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
        assert_eq!(XWING_PK_LEN, 1216);
        assert_eq!(XWING_CT_LEN, 1120);
        assert_eq!(XWING_SEED_LEN, 32);
    }

    #[test]
    fn xwing_deterministic_keygen_and_encaps_repeatability() {
        let seed = [0x42u8; 32];
        let (pk_a, sk_a) = keygen_from_seed(seed);
        let (pk_b, sk_b) = keygen_from_seed(seed);
        assert_eq!(pk_a.to_bytes(), pk_b.to_bytes());
        assert_eq!(pk_a.to_bytes().len(), 1216);
        assert_eq!(sk_a.seed(), sk_b.seed());
        assert_eq!(sk_a.to_zeroizing_bytes().len(), 32);

        // Verify exact pk_M || pk_X wire ordering
        let expanded = expand_decapsulation_key(&sk_a);
        let pk_bytes = pk_a.to_bytes();
        assert_eq!(&pk_bytes[..1184], &expanded.pk.mlkem);
        assert_eq!(&pk_bytes[1184..], &expanded.pk.x25519);

        let eseed = [0x99u8; 64];
        let (ct_a, ss_a) = encapsulate_with_seed(&pk_a, eseed).expect("det encaps a");
        let (ct_b, ss_b) = encapsulate_with_seed(&pk_b, eseed).expect("det encaps b");
        assert_eq!(ct_a.to_bytes(), ct_b.to_bytes());
        assert_eq!(ct_a.to_bytes().len(), 1120);
        assert_eq!(&*ss_a, &*ss_b);

        // Verify exact ct_M || ct_X wire ordering
        let ct_bytes = ct_a.to_bytes();
        assert_eq!(&ct_bytes[..1088], &ct_a.mlkem_ct);
        assert_eq!(&ct_bytes[1088..], &ct_a.x25519_ephemeral_pk);

        let dec_ss = decapsulate(&sk_a, &ct_a).expect("decaps");
        assert_eq!(&*dec_ss, &*ss_a);
    }

    #[test]
    fn xwing_round_trip_and_wrong_key_mismatch() {
        let (pk1, sk1) = generate_keypair().expect("keygen 1");
        let (_pk2, sk2) = generate_keypair().expect("keygen 2");
        let (ct, sender_ss) = encapsulate(&pk1).expect("encaps");
        let receiver_ss = decapsulate(&sk1, &ct).expect("decaps");
        assert_eq!(&*sender_ss, &*receiver_ss);

        let wrong_ss = decapsulate(&sk2, &ct).expect("decaps wrong");
        assert_ne!(&*sender_ss, &*wrong_ss);
    }

    #[test]
    fn xwing_rejects_low_order_x25519_ciphertext() {
        let (pk, sk) = generate_keypair().expect("keygen");
        let (mut ct, _) = encapsulate(&pk).expect("encaps");
        ct.x25519_ephemeral_pk = [0u8; 32]; // Curve25519 identity point
        assert!(matches!(
            decapsulate(&sk, &ct),
            Err(PqVaultError::NonContributoryX25519)
        ));
    }
}
