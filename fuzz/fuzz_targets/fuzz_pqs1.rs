#![no_main]

use std::io::Cursor;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pqvault::detached::{parse_detached_signature_pem, verify_stream};
use pqvault::sign::{self, SigningPublicKey};

fn fixture_sign_pk() -> &'static SigningPublicKey {
    static PK: OnceLock<SigningPublicKey> = OnceLock::new();
    PK.get_or_init(|| sign::keygen_from_seed([0x22u8; 64]).0)
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_detached_signature_pem(text);
        let mut reader = Cursor::new(b"fuzz-target-payload");
        let _ = verify_stream(fixture_sign_pk(), &mut reader, text);
    }
});
