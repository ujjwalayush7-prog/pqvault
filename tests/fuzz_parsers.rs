//! Property-based testing suite (`proptest`, 600 cases per target = 4,200 total) covering
//! `PQK2` key parsers, `PQV4` streaming envelopes, `PQS1` detached signatures,
//! round-trip invariants, and cross-domain replay resistance.

use std::io::Cursor;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proptest::prelude::*;
use zeroize::Zeroizing;

use pqvault::detached::{
    DETACHED_PEM_LABEL, FILE_DIGEST_LEN, MAX_COMMENT_LEN, parse_detached_signature_pem,
    sign_stream, verify_stream,
};
use pqvault::envelope::{
    CHUNK_FLAG_FINAL, CHUNK_RECORD_PREFIX_LEN, ENVELOPE_HEADER_LEN, OFF_CHUNK_SIZE, OFF_FLAGS,
    open_bytes, seal_bytes, seal_stream_with_chunk_size,
};
use pqvault::kem::{self, HybridPrivateKey, HybridPublicKey};
use pqvault::keys::{
    parse_encryption_private_key_pem_with, parse_encryption_public_key_pem,
    parse_signing_private_key_pem_with, parse_signing_public_key_pem,
};
use pqvault::sign::{
    self, COMPOSITE_SIG_LEN, ML_DSA_65_SIG_LEN, SigningPrivateKey, SigningPublicKey,
};
use pqvault::{PqVaultError, envelope};

fn fixture_enc_keys() -> &'static (HybridPublicKey, HybridPrivateKey) {
    static KEYS: OnceLock<(HybridPublicKey, HybridPrivateKey)> = OnceLock::new();
    KEYS.get_or_init(|| kem::keygen_from_seed([0x11u8; 32]))
}

fn fixture_sign_keys() -> &'static (SigningPublicKey, SigningPrivateKey) {
    static KEYS: OnceLock<(SigningPublicKey, SigningPrivateKey)> = OnceLock::new();
    KEYS.get_or_init(|| sign::keygen_from_seed([0x22u8; 64]))
}

fn wrap_pem(label: &str, payload: &[u8]) -> String {
    let b64 = BASE64.encode(payload);
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
}

fn unwrap_pem(armored: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let norm = armored.replace("\r\n", "\n");
    let start = norm.find(&begin).expect("begin") + begin.len();
    let finish = start + norm[start..].find(&end).expect("end");
    let body: String = norm[start..finish]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64.decode(body.as_bytes()).expect("b64 decode")
}

fn make_valid_pqk2_encrypted_blob(role: u8, m_cost: u32, t_cost: u32, p_cost: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(46 + 48);
    out.extend_from_slice(b"PQK2");
    out.push(role);
    out.push(0x01);
    out.extend_from_slice(&m_cost.to_be_bytes());
    out.extend_from_slice(&t_cost.to_be_bytes());
    out.extend_from_slice(&p_cost.to_be_bytes());
    out.extend_from_slice(&[0x33u8; 16]); // salt
    out.extend_from_slice(&[0x44u8; 12]); // nonce
    out.extend_from_slice(&[0x55u8; 48]); // fake ct+tag
    out
}

fn arb_trusted_comment() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just(' '),
            Just('\t'),
            proptest::char::range(' ', '~'),
            proptest::char::range('\u{00A0}', '\u{2603}'),
        ],
        0..=128,
    )
    .prop_map(|chars| {
        let mut s: String = chars
            .into_iter()
            .filter(|c| pqvault::detached::validate_trusted_comment(&c.to_string()).is_ok())
            .collect();
        while s.len() > MAX_COMMENT_LEN {
            s.pop();
        }
        s
    })
}

// ============================================================================
// 1. PQK2 Key Parser Fuzzing (512+ cases)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]

    #[test]
    fn fuzz_pqk2_arbitrary_strings_never_panic(garbage in ".*") {
        assert!(parse_encryption_public_key_pem(&garbage).is_err());
        assert!(parse_signing_public_key_pem(&garbage).is_err());
        assert!(parse_encryption_private_key_pem_with(&garbage, || Ok(Zeroizing::new("x".into()))).is_err());
        assert!(parse_signing_private_key_pem_with(&garbage, || Ok(Zeroizing::new("x".into()))).is_err());
    }

    #[test]
    fn fuzz_pqk2_arbitrary_pem_payloads_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..=4096)) {
        let enc_pub = wrap_pem("PQVAULT PUBLIC KEY", &raw);
        let sign_pub = wrap_pem("PQVAULT COMPOSITE SIGNING PUBLIC KEY", &raw);
        let enc_priv = wrap_pem("PQVAULT ENCRYPTED ENCRYPTION KEY", &raw);
        let sign_priv = wrap_pem("PQVAULT UNENCRYPTED COMPOSITE SIGNING KEY", &raw);

        let _ = parse_encryption_public_key_pem(&enc_pub);
        let _ = parse_signing_public_key_pem(&sign_pub);
        let _ = parse_encryption_private_key_pem_with(&enc_priv, || Err(PqVaultError::PassphraseInput("noop".into())));
        let _ = parse_signing_private_key_pem_with(&sign_priv, || Err(PqVaultError::PassphraseInput("noop".into())));
    }

    #[test]
    fn fuzz_pqk2_hostile_argon2_params_and_truncations_fail_before_kdf(
        m_cost in prop_oneof![0u32..=7u32, 262_145u32..=u32::MAX],
        t_cost in prop_oneof![Just(0u32), 11u32..=u32::MAX],
        p_cost in prop_oneof![Just(0u32), 17u32..=u32::MAX],
        trunc_len in 0usize..=46usize,
        role in any::<u8>(),
    ) {
        // Test individual out-of-range parameters against valid base parameters
        let hostile_m = wrap_pem("PQVAULT ENCRYPTED ENCRYPTION KEY", &make_valid_pqk2_encrypted_blob(0x02, m_cost, 3, 1));
        assert!(parse_encryption_private_key_pem_with(&hostile_m, || panic!("KDF prompt must not be invoked on invalid m_cost")).is_err());

        let hostile_t = wrap_pem("PQVAULT ENCRYPTED COMPOSITE SIGNING KEY", &make_valid_pqk2_encrypted_blob(0x04, 65_536, t_cost, 1));
        assert!(parse_signing_private_key_pem_with(&hostile_t, || panic!("KDF prompt must not be invoked on invalid t_cost")).is_err());

        let hostile_p = wrap_pem("PQVAULT ENCRYPTED ENCRYPTION KEY", &make_valid_pqk2_encrypted_blob(0x02, 65_536, 3, p_cost));
        assert!(parse_encryption_private_key_pem_with(&hostile_p, || panic!("KDF prompt must not be invoked on invalid p_cost")).is_err());

        // Truncated and role-corrupted blobs
        let valid_like = make_valid_pqk2_encrypted_blob(role, 65_536, 3, 1);
        let trunc_pem = wrap_pem("PQVAULT ENCRYPTED COMPOSITE SIGNING KEY", &valid_like[..trunc_len]);
        assert!(parse_signing_private_key_pem_with(&trunc_pem, || Err(PqVaultError::PassphraseInput("noop".into()))).is_err());
    }
}

// ============================================================================
// 2. PQV4 Envelope Parser Property Testing (600 cases)
// ============================================================================

fn fixture_envelopes() -> &'static (Vec<u8>, Vec<u8>) {
    static ENVS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    ENVS.get_or_init(|| {
        let (enc_pk, _) = fixture_enc_keys();
        let (_, sign_sk) = fixture_sign_keys();
        let payload = vec![0xA7u8; 10_000];
        let mut unsigned = Vec::new();
        let mut cur1 = Cursor::new(&payload);
        seal_stream_with_chunk_size(enc_pk, &mut cur1, &mut unsigned, None, 4096)
            .expect("seal unsigned");

        let mut signed = Vec::new();
        let mut cur2 = Cursor::new(&payload);
        seal_stream_with_chunk_size(enc_pk, &mut cur2, &mut signed, Some(sign_sk), 4096)
            .expect("seal signed");
        (unsigned, signed)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]

    #[test]
    fn fuzz_pqv4_arbitrary_bytes_fail_cleanly(raw in proptest::collection::vec(any::<u8>(), 0..=4096)) {
        let (_, enc_sk) = fixture_enc_keys();
        let (sign_pk, _) = fixture_sign_keys();
        assert!(open_bytes(enc_sk, &raw, None).is_err());
        assert!(open_bytes(enc_sk, &raw, Some(sign_pk)).is_err());
    }

    #[test]
    fn fuzz_pqv4_mutated_envelopes_fail_cleanly(
        idx_a in any::<prop::sample::Index>(),
        xor_a in 1u8..=u8::MAX,
        trunc_frac in 0usize..=100usize,
        trailing in proptest::collection::vec(any::<u8>(), 1..=64),
        bad_chunk_size in prop_oneof![0u32..=4095u32, 1_048_577u32..=u32::MAX],
        bad_chunk_len in prop_oneof![0u32..=15u32, Just(4096u32 + 17u32), Just(u32::MAX)],
        use_signed in any::<bool>(),
    ) {
        let (_, enc_sk) = fixture_enc_keys();
        let (sign_pk, _) = fixture_sign_keys();
        let (unsigned, signed) = fixture_envelopes();
        let base = if use_signed { signed } else { unsigned };
        let verifier = if use_signed { Some(sign_pk) } else { None };

        // 1) Random byte flip anywhere
        let mut flipped = base.clone();
        let pos = idx_a.index(flipped.len());
        flipped[pos] ^= xor_a;
        assert!(open_bytes(enc_sk, &flipped, verifier).is_err());

        // 2) Truncation at arbitrary offset < len
        let trunc_at = (base.len() - 1) * trunc_frac / 100;
        assert!(open_bytes(enc_sk, &base[..trunc_at], verifier).is_err());

        // 3) Trailing garbage bytes appended
        let mut extended = base.clone();
        extended.extend_from_slice(&trailing);
        assert!(open_bytes(enc_sk, &extended, verifier).is_err());

        // 4) Forged chunk_size in header
        let mut bad_cs = base.clone();
        bad_cs[OFF_CHUNK_SIZE..OFF_CHUNK_SIZE + 4].copy_from_slice(&bad_chunk_size.to_be_bytes());
        assert!(open_bytes(enc_sk, &bad_cs, verifier).is_err());

        // 5) Forged first chunk_flags and chunk length prefix
        let mut bad_cl = base.clone();
        bad_cl[ENVELOPE_HEADER_LEN + 1..ENVELOPE_HEADER_LEN + CHUNK_RECORD_PREFIX_LEN]
            .copy_from_slice(&bad_chunk_len.to_be_bytes());
        assert!(open_bytes(enc_sk, &bad_cl, verifier).is_err());

        let mut bad_cf = base.clone();
        bad_cf[ENVELOPE_HEADER_LEN] = CHUNK_FLAG_FINAL ^ 0x02;
        assert!(open_bytes(enc_sk, &bad_cf, verifier).is_err());
    }
}

// ============================================================================
// 3. PQS1 Detached Signature Parser Fuzzing (512+ cases)
// ============================================================================

fn fixture_detached() -> &'static (Vec<u8>, String, Vec<u8>) {
    static DET: OnceLock<(Vec<u8>, String, Vec<u8>)> = OnceLock::new();
    DET.get_or_init(|| {
        let (_, sign_sk) = fixture_sign_keys();
        let payload = b"pqvault detached fuzzing baseline payload".to_vec();
        let mut r = Cursor::new(&payload);
        let pem = sign_stream(sign_sk, &mut r, Some("fuzz-trusted-comment")).expect("sign");
        let raw = unwrap_pem(&pem, DETACHED_PEM_LABEL);
        (payload, pem, raw)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]

    #[test]
    fn fuzz_pqs1_arbitrary_and_mutated_detached_sigs_never_verify(
        garbage in ".*",
        flip_idx in any::<prop::sample::Index>(),
        flip_mask in 1u8..=u8::MAX,
        bad_comment_len in 1025u16..=u16::MAX,
        bad_ctrl in prop_oneof![Just(0x00u8), 0x01u8..=0x08u8, 0x0Au8..=0x1Fu8, Just(0x7Fu8), 0x80u8..=0xFFu8],
        trunc_frac in 0usize..=100usize,
    ) {
        let (sign_pk, _) = fixture_sign_keys();
        let (payload, _, valid_raw) = fixture_detached();

        assert!(parse_detached_signature_pem(&garbage).is_err());

        // 1) Mutate any single byte inside the decoded PQS1 payload
        let mut mutated = valid_raw.clone();
        let pos = flip_idx.index(mutated.len());
        mutated[pos] ^= flip_mask;
        let mutated_pem = wrap_pem(DETACHED_PEM_LABEL, &mutated);
        let mut r1 = Cursor::new(payload);
        assert!(verify_stream(sign_pk, &mut r1, &mutated_pem).is_err());

        // 2) Specifically flip inside ML-DSA-65 slice vs Ed25519 slice
        let sig_start = valid_raw.len() - COMPOSITE_SIG_LEN;
        let mut flip_mldsa = valid_raw.clone();
        let mldsa_pos = flip_idx.index(ML_DSA_65_SIG_LEN);
        flip_mldsa[sig_start + mldsa_pos] ^= flip_mask;
        let mut r2 = Cursor::new(payload);
        assert!(verify_stream(sign_pk, &mut r2, &wrap_pem(DETACHED_PEM_LABEL, &flip_mldsa)).is_err());

        let mut flip_ed = valid_raw.clone();
        let ed_pos = flip_idx.index(COMPOSITE_SIG_LEN - ML_DSA_65_SIG_LEN);
        flip_ed[sig_start + ML_DSA_65_SIG_LEN + ed_pos] ^= flip_mask;
        let mut r3 = Cursor::new(payload);
        assert!(verify_stream(sign_pk, &mut r3, &wrap_pem(DETACHED_PEM_LABEL, &flip_ed)).is_err());

        // 3) Oversized comment_len
        let mut bad_clen = valid_raw.clone();
        bad_clen[21..23].copy_from_slice(&bad_comment_len.to_be_bytes());
        assert!(parse_detached_signature_pem(&wrap_pem(DETACHED_PEM_LABEL, &bad_clen)).is_err());

        // 4) Disallowed control char or invalid UTF-8 in comment
        let mut bad_utf8 = valid_raw.clone();
        bad_utf8[23] = bad_ctrl;
        let mut r4 = Cursor::new(payload);
        assert!(verify_stream(sign_pk, &mut r4, &wrap_pem(DETACHED_PEM_LABEL, &bad_utf8)).is_err());

        // 5) Truncated payload
        let trunc_at = (valid_raw.len() - 1) * trunc_frac / 100;
        assert!(parse_detached_signature_pem(&wrap_pem(DETACHED_PEM_LABEL, &valid_raw[..trunc_at])).is_err());
    }
}

// ============================================================================
// 4. Property Round-Trip Tests + Cross-Domain Replay Test (512+ cases)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]

    #[test]
    fn fuzz_pqv4_and_pqs1_round_trip_arbitrary_payloads_and_comments(
        payload in proptest::collection::vec(any::<u8>(), 0..=8192),
        comment in arb_trusted_comment(),
        chunk_size in prop_oneof![Just(4096usize), Just(65_536usize)],
    ) {
        let (enc_pk, enc_sk) = fixture_enc_keys();
        let (sign_pk, sign_sk) = fixture_sign_keys();

        // PQV4 signed streaming verified round-trip (via spooled writer)
        let mut sealed = Vec::new();
        let mut cur_in = Cursor::new(&payload);
        seal_stream_with_chunk_size(enc_pk, &mut cur_in, &mut sealed, Some(sign_sk), chunk_size)
            .expect("seal_stream");
        let mut dec_out = Vec::new();
        let mut cur_sealed = Cursor::new(&sealed);
        let (_, status) = envelope::open_reader_to_writer_verified(
            enc_sk,
            &mut cur_sealed,
            &mut dec_out,
            Some(sign_pk),
        )
        .expect("open_reader_to_writer_verified");
        prop_assert_eq!(status, envelope::SignatureStatus::Verified);
        prop_assert_eq!(&dec_out, &payload);

        // PQS1 detached round-trip
        let mut r_sign = Cursor::new(&payload);
        let armored = sign_stream(sign_sk, &mut r_sign, Some(&comment)).expect("sign_stream");
        let mut r_verify = Cursor::new(&payload);
        let verified = verify_stream(sign_pk, &mut r_verify, &armored).expect("verify_stream");
        if comment.is_empty() {
            prop_assert_eq!(verified.comment, None);
        } else {
            prop_assert_eq!(verified.comment.as_deref(), Some(comment.as_str()));
        }
    }
}

#[test]
fn cross_domain_replay_between_pqs1_and_pqv4_always_fails() {
    use sha3::{Digest, Sha3_256};

    let (enc_pk, enc_sk) = fixture_enc_keys();
    let (sign_pk, sign_sk) = fixture_sign_keys();
    let payload = b"cross-domain-replay-test-payload";

    // 1. Take a valid PQS1 signature and attempt to use it as a PQV4 envelope trailer
    //    (even when PQS1 signs over the exact identity-bound PQV4 transcript digest!).
    let env = seal_bytes(enc_pk, payload, Some(sign_sk)).expect("seal");
    let trailer_start = env.len() - (4 + COMPOSITE_SIG_LEN);
    let mut h = Sha3_256::new();
    h.update(&env[..trailer_start]);
    h.update(enc_pk.fingerprint_bytes());
    h.update(sign_pk.fingerprint_bytes());
    let transcript_digest = h.finalize();

    // Sign raw transcript_digest via PQS1
    let mut r_digest = Cursor::new(transcript_digest.as_slice());
    let detached_pem = sign_stream(sign_sk, &mut r_digest, None).expect("pqs1 sign");
    let detached_parsed = parse_detached_signature_pem(&detached_pem).expect("parse pqs1");

    let mut replayed_env = env.clone();
    let env_sig_start = env.len() - COMPOSITE_SIG_LEN;
    replayed_env[env_sig_start..].copy_from_slice(detached_parsed.signature.as_bytes());
    assert!(matches!(
        open_bytes(enc_sk, &replayed_env, Some(sign_pk)),
        Err(PqVaultError::SignatureVerificationFailed)
    ));

    // 2. Take a valid PQV4 signature produced over PQS1's exact metadata_digest,
    //    and splice it into a PQS1 container -> must fail strict context verification!
    let mut r_target = Cursor::new(payload);
    let valid_pqs1_pem = sign_stream(sign_sk, &mut r_target, Some("domain")).expect("pqs1 sign");
    let mut valid_pqs1_raw = unwrap_pem(&valid_pqs1_pem, DETACHED_PEM_LABEL);
    let meta_end = valid_pqs1_raw.len() - COMPOSITE_SIG_LEN;
    let pqs1_meta_digest = Sha3_256::digest(&valid_pqs1_raw[..meta_end]);
    assert_eq!(pqs1_meta_digest.len(), FILE_DIGEST_LEN);

    let pqv4_context_sig = sign::sign(sign_sk, &pqs1_meta_digest).expect("pqv4-context sign");
    valid_pqs1_raw[meta_end..].copy_from_slice(pqv4_context_sig.as_bytes());
    let replayed_pqs1_pem = wrap_pem(DETACHED_PEM_LABEL, &valid_pqs1_raw);

    let mut r_check = Cursor::new(payload);
    assert!(matches!(
        verify_stream(sign_pk, &mut r_check, &replayed_pqs1_pem),
        Err(PqVaultError::SignatureVerificationFailed)
    ));

    // Sanity check flags still unaffected
    assert_eq!(env[OFF_FLAGS], 0x01);
}
