//! End-to-end CLI integration tests for `pqvault` v4 covering overwrite safety,
//! fail-closed authentication, `0600` creation permissions, pipes (`-`), fingerprint
//! checks, separate passphrases, `passwd`, bidi rejection, and exit codes `0..=4`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvault_e2e_v4_{name}_{}_{}",
        std::process::id(),
        getrandom::u64().expect("rng")
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_passphrase_file(path: &std::path::Path, contents: &str) {
    fs::write(path, contents).expect("write passphrase file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 passphrase file");
    }
}

fn extract_fingerprint_from_stdout(text: &str) -> String {
    text.lines()
        .find(|line| line.starts_with("Fingerprint : "))
        .and_then(|line| line.split("Fingerprint : ").nth(1))
        .expect("fingerprint output line")
        .trim()
        .to_string()
}

#[test]
fn cli_end_to_end_force_auth_fingerprint_and_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("e2e_exit_codes");
    let alice_dir = root.join("alice");
    let bob_dir = root.join("bob");

    let alice_pass = "alice-v4-strong-passphrase-01";
    let bob_enc_pass = "bob-v4-enc-strong-passphrase-01";
    let bob_sign_pass = "bob-v4-sign-strong-passphrase-02";

    let alice_pass_file = root.join("alice.pass");
    let bob_enc_pass_file = root.join("bob_enc.pass");
    let bob_sign_pass_file = root.join("bob_sign.pass");
    write_passphrase_file(&alice_pass_file, &format!("{alice_pass}\r\n"));
    write_passphrase_file(&bob_enc_pass_file, &format!("{bob_enc_pass}\n"));
    write_passphrase_file(&bob_sign_pass_file, &format!("{bob_sign_pass}\n"));

    // Exit code 3: short passphrase (< 12 chars) rejected on keygen
    let short_dir = root.join("short");
    let out = Command::new(bin)
        .env("SHORT_PASS", "too-short11")
        .args(["keygen", "--out"])
        .arg(&short_dir)
        .args(["--passphrase-env", "SHORT_PASS"])
        .output()
        .expect("run short pass keygen");
    assert_eq!(out.status.code(), Some(3));
    assert!(!short_dir.exists());

    // Alice keygen via --passphrase-file -> exit code 0
    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&alice_dir)
        .arg("--passphrase-file")
        .arg(&alice_pass_file)
        .output()
        .expect("run keygen alice");
    assert_eq!(out.status.code(), Some(0));

    // Bob keygen with separate encryption vs signing passphrase files -> exit code 0
    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&bob_dir)
        .arg("--enc-passphrase-file")
        .arg(&bob_enc_pass_file)
        .arg("--sign-passphrase-file")
        .arg(&bob_sign_pass_file)
        .output()
        .expect("run keygen bob separate");
    assert_eq!(out.status.code(), Some(0));

    // Refuse silent keygen overwrite without --force -> exit code 4
    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&bob_dir)
        .arg("--no-passphrase")
        .output()
        .expect("run duplicate keygen");
    assert_eq!(out.status.code(), Some(4));

    // Verify Unix 0600 permissions on private keys
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in ["enc.key", "sign.key"] {
            let mode = fs::metadata(alice_dir.join(rel))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "alice {rel} must be 0600");
        }
    }

    // `pqvault fingerprint` on public and private key agrees
    let bob_pub_fp_out = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(bob_dir.join("enc.pub"))
        .output()
        .expect("fingerprint enc.pub");
    assert_eq!(bob_pub_fp_out.status.code(), Some(0));
    let bob_fp = extract_fingerprint_from_stdout(&String::from_utf8_lossy(&bob_pub_fp_out.stdout));

    let bob_priv_fp_out = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("fingerprint enc.key");
    assert_eq!(bob_priv_fp_out.status.code(), Some(0));
    let bob_priv_fp =
        extract_fingerprint_from_stdout(&String::from_utf8_lossy(&bob_priv_fp_out.stdout));
    assert_eq!(bob_fp, bob_priv_fp);

    // Prepare 150 KB binary payload
    let input_path = root.join("payload.bin");
    let mut payload = vec![0u8; 150_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    fs::write(&input_path, &payload).expect("write input");

    let pqv_path = root.join("payload.pqv");
    let alice_fp_out = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(alice_dir.join("enc.pub"))
        .output()
        .expect("fingerprint alice");
    let wrong_fp = extract_fingerprint_from_stdout(&String::from_utf8_lossy(&alice_fp_out.stdout));

    // Wrong --recipient-fingerprint must fail BEFORE writing --out with exit code 2
    let out = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .args(["--recipient-fingerprint", &wrong_fp, "--in"])
        .arg(&input_path)
        .arg("--out")
        .arg(&pqv_path)
        .output()
        .expect("encrypt wrong recipient fp");
    assert_eq!(out.status.code(), Some(2));
    assert!(!pqv_path.exists());

    // Valid --recipient-fingerprint (lowercase & stripped hyphens accepted) + composite signing
    let compact_bob_fp = bob_fp.replace('-', "").to_ascii_lowercase();
    let out = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .args(["--recipient-fingerprint", &compact_bob_fp, "--in"])
        .arg(&input_path)
        .arg("--out")
        .arg(&pqv_path)
        .arg("--sign")
        .arg(alice_dir.join("sign.key"))
        .arg("--passphrase-file")
        .arg(&alice_pass_file)
        .output()
        .expect("encrypt signed");
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains(&bob_fp));

    // Encrypting again without --force refuses overwrite -> exit code 4
    let out = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .arg("--in")
        .arg(&input_path)
        .arg("--out")
        .arg(&pqv_path)
        .output()
        .expect("encrypt overwrite refused");
    assert_eq!(out.status.code(), Some(4));

    // Fail-closed decrypt: omitting both --verify and --no-verify fails immediately with exit code 1
    let recovered_path = root.join("recovered.bin");
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .output()
        .expect("decrypt fail-closed");
    assert_eq!(out.status.code(), Some(1));
    assert!(!recovered_path.exists());

    // Decrypt with wrong passphrase -> exit code 3
    let out = Command::new(bin)
        .env("WRONG_PASS", "definitely-wrong-passphrase-12")
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .args(["--passphrase-env", "WRONG_PASS"])
        .output()
        .expect("decrypt wrong passphrase");
    assert_eq!(out.status.code(), Some(3));
    assert!(!recovered_path.exists());

    // Decrypt with wrong signer --verify -> exit code 2
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--verify")
        .arg(bob_dir.join("sign.pub"))
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt wrong signer");
    assert_eq!(out.status.code(), Some(2));
    assert!(!recovered_path.exists());

    // Decrypt with valid --verify -> exit code 0 & exact plaintext & 0600 on Unix
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt valid");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&recovered_path).expect("read recovered"), payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dec_mode = fs::metadata(&recovered_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dec_mode, 0o600, "decrypted file must have mode 0600");
    }

    // Decrypting to existing --out without --force refuses overwrite -> exit code 4
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--no-verify")
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt overwrite refused");
    assert_eq!(out.status.code(), Some(4));

    // Decrypting with explicit --force and --no-verify succeeds with warning
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&pqv_path)
        .arg("--out")
        .arg(&recovered_path)
        .arg("--no-verify")
        .arg("--force")
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt --force --no-verify");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("was NOT verified"));

    // Corrupting ciphertext triggers exit code 2
    let mut tampered = fs::read(&pqv_path).expect("read pqv");
    tampered[1200] ^= 0x40;
    let tampered_path = root.join("tampered.pqv");
    fs::write(&tampered_path, &tampered).expect("write tampered");
    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&tampered_path)
        .arg("--out")
        .arg(root.join("should_not_exist.bin"))
        .arg("--no-verify")
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt tampered");
    assert_eq!(out.status.code(), Some(2));
    assert!(!root.join("should_not_exist.bin").exists());

    // Passing --verify on an unsigned envelope fails cleanly with exit code 2
    let unsigned_pqv = root.join("unsigned.pqv");
    let out = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .arg("--in")
        .arg(&input_path)
        .arg("--out")
        .arg(&unsigned_pqv)
        .output()
        .expect("encrypt unsigned");
    assert_eq!(out.status.code(), Some(0));

    let out = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&unsigned_pqv)
        .arg("--out")
        .arg(root.join("unsigned_fail.bin"))
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .arg("--passphrase-file")
        .arg(&bob_enc_pass_file)
        .output()
        .expect("decrypt verify unsigned");
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_pipes_stdin_stdout_and_unverified_stdout_protection() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("pipes");
    let keys_dir = root.join("keys");
    let pass = "pipe-strong-passphrase-v4";
    let pass_file = root.join("pipe.pass");
    write_passphrase_file(&pass_file, &format!("{pass}\n"));

    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .output()
        .expect("keygen");
    assert_eq!(out.status.code(), Some(0));

    // Multi-chunk stdin -> stdout encryption
    let payload: Vec<u8> = (0..140_000usize)
        .map(|i| ((i * 29 + 3) & 0xFF) as u8)
        .collect();
    let mut enc_child = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(keys_dir.join("enc.pub"))
        .args(["--in", "-", "--out", "-", "--sign"])
        .arg(keys_dir.join("sign.key"))
        .arg("--passphrase-file")
        .arg(&pass_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn encrypt pipe");
    enc_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&payload)
        .expect("write payload");
    let enc_out = enc_child.wait_with_output().expect("wait encrypt pipe");
    assert_eq!(
        enc_out.status.code(),
        Some(0),
        "encrypt pipe failed: {}",
        String::from_utf8_lossy(&enc_out.stderr)
    );
    let envelope_bytes = enc_out.stdout;

    // Decryption via stdin without non-interactive passphrase source fails fast (exit code 3)
    let mut bad_child = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(keys_dir.join("enc.key"))
        .args(["--in", "-", "--out", "-", "--verify"])
        .arg(keys_dir.join("sign.pub"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decrypt no pass");
    bad_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&envelope_bytes)
        .ok();
    let bad_out = bad_child.wait_with_output().expect("wait decrypt no pass");
    assert_eq!(bad_out.status.code(), Some(3));
    assert!(bad_out.stdout.is_empty());

    // Tampered trailing signature: decrypt --out - --verify MUST emit 0 bytes to stdout and exit 2
    let mut tampered_sig = envelope_bytes.clone();
    let last = tampered_sig.len() - 1;
    tampered_sig[last] ^= 0x01;
    let mut tam_child = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(keys_dir.join("enc.key"))
        .args(["--in", "-", "--out", "-", "--verify"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--passphrase-file")
        .arg(&pass_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tampered pipe");
    tam_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&tampered_sig)
        .expect("write tampered");
    let tam_out = tam_child.wait_with_output().expect("wait tampered");
    assert_eq!(tam_out.status.code(), Some(2));
    assert!(
        tam_out.stdout.is_empty(),
        "unverified plaintext MUST NOT reach stdout"
    );

    // Valid decrypt --in - --out - --verify round-trip
    let mut dec_child = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(keys_dir.join("enc.key"))
        .args(["--in", "-", "--out", "-", "--verify"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--passphrase-file")
        .arg(&pass_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decrypt pipe");
    dec_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&envelope_bytes)
        .expect("write env");
    let dec_out = dec_child.wait_with_output().expect("wait decrypt pipe");
    assert_eq!(
        dec_out.status.code(),
        Some(0),
        "decrypt pipe failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    assert_eq!(dec_out.stdout, payload);

    // Detached sign --in - --out <sig> + verify --in - --sig <sig>
    let sig_file = root.join("stdin.pqsig");
    let mut sign_child = Command::new(bin)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .args(["--in", "-", "--out"])
        .arg(&sig_file)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sign stdin");
    sign_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&payload)
        .expect("write stdin payload");
    let sign_out = sign_child.wait_with_output().expect("wait sign stdin");
    assert_eq!(sign_out.status.code(), Some(0));

    let mut ver_child = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .args(["--in", "-", "--sig"])
        .arg(&sig_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify stdin");
    ver_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&payload)
        .expect("write verify payload");
    let ver_out = ver_child.wait_with_output().expect("wait verify stdin");
    assert_eq!(ver_out.status.code(), Some(0));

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
    assert_eq!(out.status.code(), Some(3));

    // 2. Piped CRLF passphrases with `--separate-passphrases` work cleanly
    let mut child = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .arg("--separate-passphrases")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keygen separate piped");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            b"enc crlf secret 12\r\nenc crlf secret 12\r\nsign crlf secret 34\r\nsign crlf secret 34\r\n",
        )
        .expect("write passphrases");
    let out = child.wait_with_output().expect("wait keygen piped");
    assert_eq!(
        out.status.code(),
        Some(0),
        "piped separate keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let msg_file = root.join("msg.txt");
    fs::write(&msg_file, b"piped prompt message").expect("write msg");
    let pqv = root.join("msg.pqv");
    let mut child = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(keys_dir.join("enc.pub"))
        .arg("--in")
        .arg(&msg_file)
        .arg("--out")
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
        .write_all(b"sign crlf secret 34\r\n")
        .expect("write sign passphrase");
    let out = child.wait_with_output().expect("wait encrypt piped");
    assert_eq!(
        out.status.code(),
        Some(0),
        "piped encrypt --sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dec = root.join("msg_dec.txt");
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
        .write_all(b"enc crlf secret 12\r\n")
        .expect("write decrypt passphrase");
    let out = child.wait_with_output().expect("wait decrypt piped");
    assert_eq!(
        out.status.code(),
        Some(0),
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
fn cli_passwd_rotation_detached_sign_verify_and_bidi_rejection() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("passwd_detached");
    let keys_dir = root.join("keys");
    let old_pass = "old-strong-passphrase-123";
    let new_pass = "new-rotated-passphrase-456";
    let old_file = root.join("old.pass");
    let new_file = root.join("new.pass");
    write_passphrase_file(&old_file, &format!("{old_pass}\n"));
    write_passphrase_file(&new_file, &format!("{new_pass}\n"));

    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .arg("--passphrase-file")
        .arg(&old_file)
        .output()
        .expect("keygen");
    assert_eq!(out.status.code(), Some(0));

    // In-place `passwd` on enc.key (Unix fd test on unix, file rotation universally)
    let rotated_copy = root.join("rotated_enc.key");
    let out = Command::new(bin)
        .args(["passwd", "--key"])
        .arg(keys_dir.join("enc.key"))
        .arg("--out")
        .arg(&rotated_copy)
        .arg("--passphrase-file")
        .arg(&old_file)
        .arg("--new-passphrase-file")
        .arg(&new_file)
        .output()
        .expect("passwd to out");
    assert_eq!(out.status.code(), Some(0));

    // Running passwd again to existing --out without --force -> exit code 4
    let out = Command::new(bin)
        .args(["passwd", "--key"])
        .arg(keys_dir.join("enc.key"))
        .arg("--out")
        .arg(&rotated_copy)
        .arg("--passphrase-file")
        .arg(&old_file)
        .arg("--new-passphrase-file")
        .arg(&new_file)
        .output()
        .expect("passwd duplicate out");
    assert_eq!(out.status.code(), Some(4));

    // In-place rotation on sign.key
    let out = Command::new(bin)
        .args(["passwd", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--passphrase-file")
        .arg(&old_file)
        .arg("--new-passphrase-file")
        .arg(&new_file)
        .output()
        .expect("passwd in-place sign.key");
    assert_eq!(out.status.code(), Some(0));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&rotated_copy)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(keys_dir.join("sign.key"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Detached sign with old passphrase fails (exit code 3), new passphrase succeeds (exit code 0)
    let artifact_path = root.join("release.bin");
    fs::write(&artifact_path, b"release binary payload v4").expect("write artifact");

    let out = Command::new(bin)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--in")
        .arg(&artifact_path)
        .arg("--passphrase-file")
        .arg(&old_file)
        .output()
        .expect("sign old pass");
    assert_eq!(out.status.code(), Some(3));

    // Bidi comment (`U+202E` RLO) rejected immediately
    let out = Command::new(bin)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--in")
        .arg(&artifact_path)
        .args(["--comment", "bad-\u{202E}rlo.txt", "--passphrase-file"])
        .arg(&new_file)
        .output()
        .expect("sign bidi comment");
    assert_eq!(out.status.code(), Some(1));

    // Valid sign & verify
    let out = Command::new(bin)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--in")
        .arg(&artifact_path)
        .args(["--comment", "release v0.4.0", "--passphrase-file"])
        .arg(&new_file)
        .output()
        .expect("sign valid");
    assert_eq!(out.status.code(), Some(0));

    // Overwriting .pqsig without --force refuses with exit code 4
    let out = Command::new(bin)
        .args(["sign", "--key"])
        .arg(keys_dir.join("sign.key"))
        .arg("--in")
        .arg(&artifact_path)
        .arg("--passphrase-file")
        .arg(&new_file)
        .output()
        .expect("sign duplicate");
    assert_eq!(out.status.code(), Some(4));

    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .output()
        .expect("verify valid");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("release v0.4.0"));

    // Corrupt artifact triggers exit code 2 (DigestMismatch)
    fs::write(&artifact_path, b"modified binary payload v4").expect("modify artifact");
    let out = Command::new(bin)
        .args(["verify", "--key"])
        .arg(keys_dir.join("sign.pub"))
        .arg("--in")
        .arg(&artifact_path)
        .output()
        .expect("verify modified");
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn cli_unix_passphrase_fd_and_force_key_overwrite() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("unix_fd");
    let keys_dir = root.join("fd_keys");

    let mut child = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&keys_dir)
        .args(["--passphrase-fd", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keygen --passphrase-fd");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"unix-fd-passphrase-123\n")
        .expect("write fd pass");
    let out = child.wait_with_output().expect("wait keygen fd");
    assert_eq!(
        out.status.code(),
        Some(0),
        "unix passphrase-fd keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    use std::os::unix::fs::PermissionsExt;
    for rel in ["enc.key", "sign.key"] {
        let mode = fs::metadata(keys_dir.join(rel))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Also verify `pqvault fingerprint` succeeds using `--passphrase-fd 0`
    let mut fp_child = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(keys_dir.join("enc.key"))
        .args(["--passphrase-fd", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fingerprint fd");
    fp_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"unix-fd-passphrase-123\n")
        .expect("write fd pass");
    let fp_out = fp_child.wait_with_output().expect("wait fingerprint fd");
    assert_eq!(fp_out.status.code(), Some(0));

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn cli_unix_rejects_open_passphrase_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("unix_pass_perms");
    let open_pass_file = root.join("open.pass");
    fs::write(&open_pass_file, b"too-open-passphrase-123\n").expect("write pass");
    fs::set_permissions(&open_pass_file, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    // 0644 passphrase file must be rejected before generating keys
    let out_dir = root.join("rejected_keys");
    let out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&out_dir)
        .arg("--passphrase-file")
        .arg(&open_pass_file)
        .output()
        .expect("run keygen with 0644 passphrase file");
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("0600"));
    assert!(!out_dir.exists());

    // After tightening to 0600, the exact same file succeeds
    fs::set_permissions(&open_pass_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let ok_out_dir = root.join("ok_keys");
    let ok_out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&ok_out_dir)
        .arg("--passphrase-file")
        .arg(&open_pass_file)
        .output()
        .expect("run keygen with 0600 passphrase file");
    assert_eq!(ok_out.status.code(), Some(0));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_inspect_verify_fingerprint_and_custom_chunk_sizes() {
    let bin = env!("CARGO_BIN_EXE_pqvault");
    let root = temp_test_dir("v042_features");
    let alice_dir = root.join("alice");
    let bob_dir = root.join("bob");
    let pass_file = root.join("test.pass");
    write_passphrase_file(&pass_file, "v042-cli-strong-passphrase\n");

    for dir in [&alice_dir, &bob_dir] {
        let out = Command::new(bin)
            .args(["keygen", "--out"])
            .arg(dir)
            .arg("--passphrase-file")
            .arg(&pass_file)
            .output()
            .expect("keygen");
        assert_eq!(out.status.code(), Some(0));
    }

    let alice_fp_out = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(alice_dir.join("sign.pub"))
        .output()
        .expect("alice sign fp");
    assert_eq!(alice_fp_out.status.code(), Some(0));
    let alice_fp = extract_fingerprint_from_stdout(&String::from_utf8_lossy(&alice_fp_out.stdout));
    let alice_fp_compact = alice_fp.replace('-', "").to_ascii_lowercase();

    let bob_fp_out = Command::new(bin)
        .args(["fingerprint", "--key"])
        .arg(bob_dir.join("sign.pub"))
        .output()
        .expect("bob sign fp");
    assert_eq!(bob_fp_out.status.code(), Some(0));
    let bob_fp = extract_fingerprint_from_stdout(&String::from_utf8_lossy(&bob_fp_out.stdout));

    // Reject invalid / out-of-range --chunk-size values
    let payload_path = root.join("chunk_payload.bin");
    let payload: Vec<u8> = (0..18_000usize)
        .map(|i| ((i * 53 + 7) & 0xFF) as u8)
        .collect();
    fs::write(&payload_path, &payload).expect("write payload");

    for bad_cs in ["4095", "2m", "bad"] {
        let out = Command::new(bin)
            .args(["encrypt", "--recipient"])
            .arg(bob_dir.join("enc.pub"))
            .args(["--chunk-size", bad_cs, "--in"])
            .arg(&payload_path)
            .arg("--out")
            .arg(root.join("bad_cs.pqv"))
            .output()
            .expect("encrypt bad chunk-size");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for chunk-size `{bad_cs}`"
        );
    }

    // Round-trip 4k, 256k, and 1m chunk sizes + inspect exact header metadata
    for (flag, expected_bytes) in [("4k", 4_096usize), ("256k", 262_144), ("1m", 1_048_576)] {
        let pqv = root.join(format!("signed_{flag}.pqv"));
        let enc_out = Command::new(bin)
            .args(["encrypt", "--recipient"])
            .arg(bob_dir.join("enc.pub"))
            .args(["--chunk-size", flag, "--in"])
            .arg(&payload_path)
            .arg("--out")
            .arg(&pqv)
            .arg("--sign")
            .arg(alice_dir.join("sign.key"))
            .arg("--passphrase-file")
            .arg(&pass_file)
            .output()
            .expect("encrypt custom chunk");
        assert_eq!(enc_out.status.code(), Some(0));

        let inspect_out = Command::new(bin)
            .args(["inspect"])
            .arg(&pqv)
            .output()
            .expect("inspect signed");
        assert_eq!(inspect_out.status.code(), Some(0));
        let inspect_txt = String::from_utf8_lossy(&inspect_out.stdout);
        assert!(inspect_txt.contains("Format      : PQV4 (version 0x04)"));
        assert!(inspect_txt.contains("Flags       : 0x01"));
        assert!(inspect_txt.contains(&format!("Chunk size  : {expected_bytes} bytes")));
        assert!(inspect_txt.contains("present (PQVS composite trailer, 3377 B)"));

        let dec = root.join(format!("dec_{flag}.bin"));
        let dec_out = Command::new(bin)
            .args(["decrypt", "--key"])
            .arg(bob_dir.join("enc.key"))
            .arg("--in")
            .arg(&pqv)
            .arg("--out")
            .arg(&dec)
            .arg("--verify")
            .arg(alice_dir.join("sign.pub"))
            .args([
                "--verify-fingerprint",
                &alice_fp_compact,
                "--passphrase-file",
            ])
            .arg(&pass_file)
            .output()
            .expect("decrypt pinned");
        assert_eq!(dec_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&dec_out.stderr).contains(&alice_fp));
        assert_eq!(fs::read(&dec).expect("read dec"), payload);
    }

    // Inspect unsigned envelope
    let unsigned_pqv = root.join("unsigned.pqv");
    let enc_u = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(bob_dir.join("enc.pub"))
        .arg("--in")
        .arg(&payload_path)
        .arg("--out")
        .arg(&unsigned_pqv)
        .output()
        .expect("encrypt unsigned");
    assert_eq!(enc_u.status.code(), Some(0));
    let inspect_u = Command::new(bin)
        .args(["inspect"])
        .arg(&unsigned_pqv)
        .output()
        .expect("inspect unsigned");
    assert_eq!(inspect_u.status.code(), Some(0));
    let inspect_u_txt = String::from_utf8_lossy(&inspect_u.stdout);
    assert!(inspect_u_txt.contains("Flags       : 0x00"));
    assert!(inspect_u_txt.contains("none (unsigned)"));
    assert!(inspect_u_txt.contains("Chunk size  : 65536 bytes"));

    // Inspect invalid & truncated files -> non-zero exit
    let bad_file = root.join("not_a_pqv.bin");
    fs::write(&bad_file, b"garbage bytes").expect("write garbage");
    assert_ne!(
        Command::new(bin)
            .args(["inspect"])
            .arg(&bad_file)
            .output()
            .expect("inspect bad")
            .status
            .code(),
        Some(0)
    );
    let trunc_file = root.join("trunc_header.pqv");
    fs::write(
        &trunc_file,
        &fs::read(&unsigned_pqv).expect("read pqv")[..1146],
    )
    .expect("write trunc");
    assert_ne!(
        Command::new(bin)
            .args(["inspect"])
            .arg(&trunc_file)
            .output()
            .expect("inspect trunc")
            .status
            .code(),
        Some(0)
    );

    // Mismatched --verify-fingerprint on decrypt fails with exit code 2 before writing output
    let signed_4k = root.join("signed_4k.pqv");
    let blocked_out = root.join("blocked_dec.bin");
    let bad_pin_dec = Command::new(bin)
        .args(["decrypt", "--key"])
        .arg(bob_dir.join("enc.key"))
        .arg("--in")
        .arg(&signed_4k)
        .arg("--out")
        .arg(&blocked_out)
        .arg("--verify")
        .arg(alice_dir.join("sign.pub"))
        .args(["--verify-fingerprint", &bob_fp, "--passphrase-file"])
        .arg(&pass_file)
        .output()
        .expect("decrypt wrong verify-fingerprint");
    assert_eq!(bad_pin_dec.status.code(), Some(2));
    assert!(!blocked_out.exists());

    // Detached sign + verify --verify-fingerprint matching (prints to stderr) & mismatching (exit 2)
    let sign_out = Command::new(bin)
        .args(["sign", "--key"])
        .arg(alice_dir.join("sign.key"))
        .arg("--in")
        .arg(&payload_path)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .output()
        .expect("sign");
    assert_eq!(sign_out.status.code(), Some(0));

    let ver_ok = Command::new(bin)
        .args(["verify", "--key"])
        .arg(alice_dir.join("sign.pub"))
        .args(["--verify-fingerprint", &alice_fp_compact, "--in"])
        .arg(&payload_path)
        .output()
        .expect("verify ok pinned");
    assert_eq!(ver_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver_ok.stderr).contains(&alice_fp));

    let ver_bad = Command::new(bin)
        .args(["verify", "--key"])
        .arg(alice_dir.join("sign.pub"))
        .args(["--verify-fingerprint", &bob_fp, "--in"])
        .arg(&payload_path)
        .output()
        .expect("verify mismatch pinned");
    assert_eq!(ver_bad.status.code(), Some(2));

    let _ = fs::remove_dir_all(&root);
}
