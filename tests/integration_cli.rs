//! End-to-end CLI integration tests for `pqvault` v3.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvault_e2e_v3_{name}_{}_{}",
        std::process::id(),
        getrandom::u64().expect("rng")
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cli_passphrase_env_keygen_encrypt_sign_verify_decrypt_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("passphrase_roundtrip");
    let alice_dir = root.join("alice");
    let bob_dir = root.join("bob");

    let alice_pass = "alice-v2-post-quantum-passphrase";
    let bob_pass = "bob-v2-post-quantum-passphrase";

    // 1. Keygen for Alice and Bob using --passphrase-env
    let out = Command::new(bin)
        .env("ALICE_PASS", alice_pass)
        .args(["keygen", "--out"])
        .arg(&alice_dir)
        .args(["--passphrase-env", "ALICE_PASS"])
        .output()
        .expect("run keygen alice");
    assert!(
        out.status.success(),
        "alice keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let alice_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(alice_stdout.contains("fingerprint:"));

    let out = Command::new(bin)
        .env("BOB_PASS", bob_pass)
        .args(["keygen", "--out"])
        .arg(&bob_dir)
        .args(["--passphrase-env", "BOB_PASS"])
        .output()
        .expect("run keygen bob");
    assert!(
        out.status.success(),
        "bob keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Confirm private keys are Argon2id encrypted PEM blocks on disk
    assert!(
        fs::read_to_string(bob_dir.join("enc.key"))
            .expect("read bob enc.key")
            .contains("-----BEGIN PQVAULT ENCRYPTED ENCRYPTION KEY-----")
    );
    assert!(
        fs::read_to_string(alice_dir.join("sign.key"))
            .expect("read alice sign.key")
            .contains("-----BEGIN PQVAULT ENCRYPTED COMPOSITE SIGNING KEY-----")
    );
    assert!(
        fs::read_to_string(alice_dir.join("sign.pub"))
            .expect("read alice sign.pub")
            .contains("-----BEGIN PQVAULT COMPOSITE SIGNING PUBLIC KEY-----")
    );

    // 2. Encrypt + sign multi-chunk binary file (> 128 KiB) from Alice to Bob
    let input_path = root.join("payload.bin");
    let mut payload = vec![0u8; 150_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    fs::write(&input_path, &payload).expect("write input");

    let pqv_path = root.join("payload.pqv");
    let out = Command::new(bin)
        .env("ALICE_PASS", alice_pass)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .arg("--in")
        .arg(&input_path)
        .arg("--out")
        .arg(&pqv_path)
        .arg("--sign")
        .arg(alice_dir.join("sign.key"))
        .args(["--passphrase-env", "ALICE_PASS"])
        .output()
        .expect("run encrypt");
    assert!(
        out.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Decrypt + strictly verify signature as Bob
    let recovered_path = root.join("recovered.bin");
    let out = Command::new(bin)
        .env("BOB_PASS", bob_pass)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .args(["--passphrase-env", "BOB_PASS"])
        .output()
        .expect("run decrypt");
    assert!(
        out.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&recovered_path).expect("read recovered"), payload);

    // 4. Wrong passphrase must fail cleanly and leave no output file
    let bad_pass_out = root.join("bad_pass.bin");
    let out = Command::new(bin)
        .env("BOB_PASS", "definitely-wrong-passphrase")
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&bad_pass_out)
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .args(["--passphrase-env", "BOB_PASS"])
        .output()
        .expect("run decrypt wrong passphrase");
    assert!(!out.status.success());
    assert!(!bad_pass_out.exists());

    // 5. Wrong signer (Bob's sign.pub instead of Alice's) must fail cleanly and leave no output file
    let bad_signer_out = root.join("bad_signer.bin");
    let out = Command::new(bin)
        .env("BOB_PASS", bob_pass)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&bad_signer_out)
        .arg("--verify")
        .arg(bob_dir.join("sign.pub"))
        .args(["--passphrase-env", "BOB_PASS"])
        .output()
        .expect("run decrypt wrong signer");
    assert!(!out.status.success());
    assert!(!bad_signer_out.exists());

    // 6. Explicit --no-passphrase + inline --message round-trip
    let nopass_dir = root.join("nopass");
    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&nopass_dir)
        .arg("--no-passphrase")
        .output()
        .expect("run keygen --no-passphrase");
    assert!(out.status.success());
    assert!(
        fs::read_to_string(nopass_dir.join("enc.key"))
            .expect("read nopass enc.key")
            .contains("-----BEGIN PQVAULT UNENCRYPTED ENCRYPTION KEY-----")
    );

    let msg_pqv = root.join("inline.pqv");
    let msg_out = root.join("inline.txt");
    let text = "Hello IETF X-Wing + PQV3 streaming world!";
    let out = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(nopass_dir.join("enc.pub"))
        .args(["--message", text, "--out"])
        .arg(&msg_pqv)
        .output()
        .expect("run inline encrypt");
    assert!(out.status.success());

    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(nopass_dir.join("enc.key"))
        .arg("--in")
        .arg(&msg_pqv)
        .arg("--out")
        .arg(&msg_out)
        .output()
        .expect("run inline decrypt");
    assert!(out.status.success());
    assert_eq!(fs::read_to_string(&msg_out).expect("read msg"), text);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_piped_stdin_prompts_crlf_and_eof_fail_fast() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("piped_prompts");
    let keys_dir = root.join("keys");

    // 1. Empty stdin (EOF) must fail immediately rather than hanging on CONIN$
    let mut child = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keygen eof");
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait keygen eof");
    assert!(!out.status.success());

    // 2. Piped CRLF passphrases (with confirm) work cleanly for keygen, encrypt --sign, decrypt --key
    let mut child = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keygen piped");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"my crlf secret\r\nmy crlf secret\r\n")
        .expect("write passphrases");
    let out = child.wait_with_output().expect("wait keygen piped");
    assert!(
        out.status.success(),
        "piped keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let pqv = root.join("msg.pqv");
    let mut child = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(keys_dir.join("enc.pub"))
        .args(["--message", "piped prompt message", "--out"])
        .arg(&pqv)
        .arg("--sign")
        .arg(keys_dir.join("sign.key"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn encrypt piped");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"my crlf secret\r\n")
        .expect("write sign passphrase");
    let out = child.wait_with_output().expect("wait encrypt piped");
    assert!(
        out.status.success(),
        "piped encrypt --sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dec = root.join("msg.txt");
    let mut child = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(keys_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv)
        .arg("--out")
        .arg(&dec)
        .arg("--verify")
        .arg(keys_dir.join("sign.pub"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decrypt piped");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"my crlf secret\r\n")
        .expect("write decrypt passphrase");
    let out = child.wait_with_output().expect("wait decrypt piped");
    assert!(
        out.status.success(),
        "piped decrypt --key failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&dec).expect("read dec"),
        "piped prompt message"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_detached_sign_and_verify_with_comments_and_tamper_rejection() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("detached_sign_verify");
    let keys_dir = root.join("keys");
    let other_dir = root.join("other");
    let pass = "detached-sig-passphrase-v3";

    let out = Command::new(bin)
        .env("SIGN_PASS", pass)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .args(["--passphrase-env", "SIGN_PASS"])
        .output()
        .expect("keygen signer");
    assert!(out.status.success());

    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&other_dir)
        .arg("--no-passphrase")
        .output()
        .expect("keygen other");
    assert!(out.status.success());

    let artifact_path = root.join("release.bin");
    let mut artifact = vec![0u8; 140_000];
    for (i, b) in artifact.iter_mut().enumerate() {
        *b = ((i * 53 + 7) & 0xFF) as u8;
    }
    fs::write(&artifact_path, &artifact).expect("write artifact");

    // 1. Sign using default `--out` (<in>.pqsig) and trusted comment
    let out = Command::new(bin)
        .env("SIGN_PASS", pass)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--in")
        .arg(&artifact_path)
        .args(["--comment", "release v1.0", "--passphrase-env", "SIGN_PASS"])
        .output()
        .expect("run pqvault sign");
    assert!(
        out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let default_sig_path = root.join("release.bin.pqsig");
    assert!(default_sig_path.exists());
    let sig_pem = fs::read_to_string(&default_sig_path).expect("read pqsig");
    assert!(sig_pem.contains("-----BEGIN PQVAULT DETACHED SIGNATURE-----"));

    // 2. Verify using default `--sig` (<in>.pqsig)
    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .output()
        .expect("run pqvault verify");
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(verify_stdout.contains("release v1.0"));

    // 3. Wrong public key must fail non-zero
    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(other_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .arg("--sig")
        .arg(&default_sig_path)
        .output()
        .expect("run verify wrong key");
    assert!(!out.status.success());

    // 4. Tamper trusted comment inside PEM payload -> must fail verification
    let tampered_sig_path = root.join("tampered_comment.pqsig");
    let mut lines: Vec<String> = sig_pem.lines().map(|l| l.to_string()).collect();
    let mut chars: Vec<char> = lines[1].chars().collect();
    // Byte 23 (start of comment `"release v1.0"`) falls around Base64 index 30..46
    chars[34] = if chars[34] == 'A' { 'B' } else { 'A' };
    lines[1] = chars.into_iter().collect();
    fs::write(&tampered_sig_path, format!("{}\n", lines.join("\n"))).expect("write tampered pqsig");
    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .arg("--sig")
        .arg(&tampered_sig_path)
        .output()
        .expect("run verify tampered sig");
    assert!(!out.status.success());

    // 5. Tamper target file -> must fail verification
    let mut modified_artifact = artifact;
    modified_artifact[70_000] ^= 0x01;
    fs::write(&artifact_path, modified_artifact).expect("overwrite artifact");
    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .output()
        .expect("run verify tampered file");
    assert!(!out.status.success());

    let _ = fs::remove_dir_all(&root);
}
