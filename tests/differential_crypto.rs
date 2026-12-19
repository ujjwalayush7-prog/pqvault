//! Differential cryptographic cross-validation between `libcrux` (runtime primitives)
//! and RustCrypto's FIPS 203 (`ml-kem`) / FIPS 204 (`ml-dsa`) crates (strictly dev-dependencies).
//!
//! Tests run across 16 randomized trials per primitive in BOTH directions:
//! - ML-KEM-768: `libcrux` keygen -> RustCrypto encaps -> `libcrux` decaps, and reverse.
//! - ML-DSA-65:  `libcrux` keygen+sign -> RustCrypto verify, and reverse, plus 1-bit tamper rejection.

use libcrux_ml_dsa::ml_dsa_65::{self as lc_dsa, MLDSA65Signature, MLDSA65VerificationKey};
use libcrux_ml_kem::mlkem768::{self as lc_kem, MlKem768Ciphertext, MlKem768PublicKey};
use ml_dsa::{
    KeyExport as _, MlDsa65, Signature as RcDsaSig, SigningKey as RcDsaSk, VerifyingKey as RcDsaVk,
};
use ml_kem::kem::{Decapsulate as _, Encapsulate as _, Kem as _};
use ml_kem::{Ciphertext as RcKemCt, MlKem768, ml_kem_768};

const TRIALS: usize = 16;

fn fill_random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS CSPRNG fill");
    buf
}

#[test]
fn differential_ml_kem_768_cross_encaps_decaps_both_directions() {
    for trial in 0..TRIALS {
        // Direction 1: libcrux keygen -> RustCrypto encaps -> libcrux decaps
        let lc_kp = lc_kem::generate_key_pair(fill_random::<64>());
        let (lc_sk, lc_pk) = lc_kp.into_parts();
        let rc_ek_bytes = ml_kem::array::Array::from(*lc_pk.as_slice());
        let rc_ek = ml_kem_768::EncapsulationKey::new(&rc_ek_bytes).expect("rc parse libcrux pk");

        let (rc_ct, rc_ss) = rc_ek.encapsulate();
        let ct_arr: [u8; 1088] = rc_ct.as_slice().try_into().expect("ct len 1088");
        let lc_ct = MlKem768Ciphertext::from(&ct_arr);
        let lc_ss = lc_kem::decapsulate(&lc_sk, &lc_ct);
        assert_eq!(
            lc_ss.as_slice(),
            rc_ss.as_slice(),
            "trial {trial}: libcrux<-RustCrypto ML-KEM-768 shared secret mismatch"
        );

        // Direction 2: RustCrypto keygen -> libcrux encaps -> RustCrypto decaps
        let (rc_dk, rc_ek2) = MlKem768::generate_keypair();
        let ek2_bytes = rc_ek2.to_bytes();
        let ek2_arr: [u8; 1184] = ek2_bytes.as_slice().try_into().expect("pk2 len 1184");
        let lc_pk2 = MlKem768PublicKey::from(&ek2_arr);
        assert!(
            lc_kem::validate_public_key(&lc_pk2),
            "trial {trial}: libcrux rejected RustCrypto ML-KEM-768 public key"
        );

        let (lc_ct2, lc_ss2) = lc_kem::encapsulate(&lc_pk2, fill_random::<32>());
        let rc_ct2 = RcKemCt::<MlKem768>::from(*lc_ct2.as_slice());
        let rc_ss2 = rc_dk.decapsulate(&rc_ct2);
        assert_eq!(
            lc_ss2.as_slice(),
            rc_ss2.as_slice(),
            "trial {trial}: RustCrypto<-libcrux ML-KEM-768 shared secret mismatch"
        );
    }
}

#[test]
fn differential_ml_dsa_65_cross_verify_and_tamper_rejection_both_directions() {
    let ctx = b"COMPSIG-MLDSA65-Ed25519-SHA512";

    for trial in 0..TRIALS {
        let mut msg = fill_random::<96>().to_vec();
        msg.push(trial as u8);

        // Direction 1: libcrux keygen + sign -> RustCrypto verify
        let lc_kp = lc_dsa::generate_key_pair(fill_random::<32>());
        let lc_sig = lc_dsa::sign(&lc_kp.signing_key, &msg, ctx, fill_random::<32>())
            .expect("libcrux ml-dsa-65 sign");

        let vk_bytes =
            ml_dsa::EncodedVerifyingKey::<MlDsa65>::from(*lc_kp.verification_key.as_ref());
        let rc_vk = RcDsaVk::<MlDsa65>::decode(&vk_bytes);

        let sig_bytes = ml_dsa::EncodedSignature::<MlDsa65>::from(*lc_sig.as_ref());
        let rc_sig = RcDsaSig::<MlDsa65>::decode(&sig_bytes).expect("rc decode libcrux sig");

        assert!(
            rc_vk.verify_with_context(&msg, ctx, &rc_sig),
            "trial {trial}: RustCrypto rejected valid libcrux ML-DSA-65 signature"
        );

        // 1-bit tampered message rejected
        let mut bad_msg = msg.clone();
        let bad_idx = trial % bad_msg.len();
        bad_msg[bad_idx] ^= 0x01;
        assert!(
            !rc_vk.verify_with_context(&bad_msg, ctx, &rc_sig),
            "trial {trial}: RustCrypto accepted tampered message"
        );

        // 1-bit tampered signature rejected (either fails decode or verify)
        let mut bad_sig_raw: [u8; 3309] = *lc_sig.as_ref();
        bad_sig_raw[trial % 48] ^= 0x01;
        let bad_sig_enc = ml_dsa::EncodedSignature::<MlDsa65>::from(bad_sig_raw);
        if let Some(decoded) = RcDsaSig::<MlDsa65>::decode(&bad_sig_enc) {
            assert!(
                !rc_vk.verify_with_context(&msg, ctx, &decoded),
                "trial {trial}: RustCrypto accepted tampered libcrux signature"
            );
        }

        // Direction 2: RustCrypto keygen + sign -> libcrux verify
        let seed_arr = ml_dsa::Seed::try_from(fill_random::<32>().as_slice()).expect("seed 32");
        let rc_sk = RcDsaSk::<MlDsa65>::from_seed(&seed_arr);
        let rc_vk2: &RcDsaVk<MlDsa65> = rc_sk.as_ref();
        let rc_sig2 = rc_sk
            .expanded_key()
            .sign_deterministic(&msg, ctx)
            .expect("RustCrypto ml-dsa-65 sign");

        let vk2_raw: [u8; 1952] = rc_vk2.to_bytes().as_slice().try_into().expect("vk2 1952");
        let lc_vk2 = MLDSA65VerificationKey::new(vk2_raw);
        let sig2_enc = rc_sig2.encode();
        let sig2_raw: [u8; 3309] = sig2_enc.as_slice().try_into().expect("sig2 3309");
        let lc_sig2 = MLDSA65Signature::new(sig2_raw);

        assert!(
            lc_dsa::verify(&lc_vk2, &msg, ctx, &lc_sig2).is_ok(),
            "trial {trial}: libcrux rejected valid RustCrypto ML-DSA-65 signature"
        );

        // 1-bit tampered message rejected
        assert!(
            lc_dsa::verify(&lc_vk2, &bad_msg, ctx, &lc_sig2).is_err(),
            "trial {trial}: libcrux accepted tampered message"
        );

        // 1-bit tampered signature rejected
        let mut bad_sig2_raw = sig2_raw;
        bad_sig2_raw[trial % 48] ^= 0x01;
        let bad_lc_sig2 = MLDSA65Signature::new(bad_sig2_raw);
        assert!(
            lc_dsa::verify(&lc_vk2, &msg, ctx, &bad_lc_sig2).is_err(),
            "trial {trial}: libcrux accepted tampered RustCrypto signature"
        );
    }
}
