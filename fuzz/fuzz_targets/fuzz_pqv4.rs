#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pqvault::envelope::open_bytes;
use pqvault::kem::{self, HybridPrivateKey};
use pqvault::sign::{self, SigningPublicKey};

fn fixture_enc_sk() -> &'static HybridPrivateKey {
    static SK: OnceLock<HybridPrivateKey> = OnceLock::new();
    SK.get_or_init(|| kem::keygen_from_seed([0x11u8; 32]).1)
}

fn fixture_sign_pk() -> &'static SigningPublicKey {
    static PK: OnceLock<SigningPublicKey> = OnceLock::new();
    PK.get_or_init(|| sign::keygen_from_seed([0x22u8; 64]).0)
}

fuzz_target!(|data: &[u8]| {
    let _ = open_bytes(fixture_enc_sk(), data, None);
    let _ = open_bytes(fixture_enc_sk(), data, Some(fixture_sign_pk()));
});
