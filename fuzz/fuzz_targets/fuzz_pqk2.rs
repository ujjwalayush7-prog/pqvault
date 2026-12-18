#![no_main]

use libfuzzer_sys::fuzz_target;
use pqvault::PqVaultError;
use pqvault::keys::{
    parse_encryption_private_key_pem_with, parse_encryption_public_key_pem,
    parse_signing_private_key_pem_with, parse_signing_public_key_pem,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_encryption_public_key_pem(text);
        let _ = parse_signing_public_key_pem(text);
        let _ = parse_encryption_private_key_pem_with(text, || {
            Err(PqVaultError::PassphraseInput("fuzz-noop".into()))
        });
        let _ = parse_signing_private_key_pem_with(text, || {
            Err(PqVaultError::PassphraseInput("fuzz-noop".into()))
        });
    }
});
