//! CLI entrypoint for `pqvault` v3.

use std::fs;
use std::path::PathBuf;
use std::process;

use clap::{ArgAction, Args, Parser, Subcommand};
use zeroize::Zeroizing;

use pqvault::detached;
use pqvault::envelope::{self, SignatureStatus};
use pqvault::keys::Argon2Params;
use pqvault::{PqVaultError, Result, bench, kem, keys, sign};

#[derive(Parser)]
#[command(
    name = "pqvault",
    version,
    about = "Post-RSA CLI for IETF X-Wing (X25519 + ML-KEM-768) streaming encryption and RFC 10073 composite ML-DSA-65 + Ed25519 signing"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate X-Wing encryption keys and composite ML-DSA-65 + Ed25519 signing keys
    Keygen(KeygenArgs),
    /// Stream-encrypt a file or UTF-8 message into a PQV3 envelope (optionally composite-signed)
    Encrypt(EncryptArgs),
    /// Strictly verify (when --verify is given) and stream-decrypt a PQV3 envelope
    Decrypt(DecryptArgs),
    /// Sign a standalone file with RFC 10073 composite ML-DSA-65 + Ed25519 (PQS1)
    Sign(SignArgs),
    /// Verify a standalone PQS1 detached file signature
    Verify(VerifyArgs),
    /// Benchmark X-Wing, RFC 10073 composite signatures, and 64 KiB PQV3 streaming vs. RSA-2048
    Bench,
}

#[derive(Args)]
struct KeygenArgs {
    /// Output directory where enc.pub, enc.key, sign.pub, and sign.key are written
    #[arg(long, value_name = "DIR")]
    out: PathBuf,

    /// Read private-key encryption passphrase from the named environment variable
    #[arg(long, value_name = "ENV_VAR", conflicts_with = "no_passphrase")]
    passphrase_env: Option<String>,

    /// Store private keys unencrypted on disk (explicitly opts out of Argon2id protection)
    #[arg(long, action = ArgAction::SetTrue)]
    no_passphrase: bool,
}

#[derive(Args)]
struct EncryptArgs {
    /// Recipient's armored X-Wing encryption public key (enc.pub)
    #[arg(long, value_name = "ENC_PUB")]
    recipient: PathBuf,

    /// Input plaintext file to stream-encrypt
    #[arg(long = "in", value_name = "FILE", conflicts_with = "message")]
    input: Option<PathBuf>,

    /// Inline UTF-8 message text to encrypt instead of a file
    #[arg(long, value_name = "TEXT", required_unless_present = "input")]
    message: Option<String>,

    /// Output encrypted PQV3 envelope file (.pqv)
    #[arg(long, value_name = "OUT_PQV")]
    out: PathBuf,

    /// Optional sender composite ML-DSA-65 + Ed25519 signing private key (sign.key)
    #[arg(long, value_name = "SIGN_KEY")]
    sign: Option<PathBuf>,

    /// Read signing key passphrase from the named environment variable
    #[arg(long, value_name = "ENV_VAR")]
    passphrase_env: Option<String>,
}

#[derive(Args)]
struct DecryptArgs {
    /// Recipient's armored X-Wing private key (enc.key)
    #[arg(long, value_name = "ENC_KEY")]
    key: PathBuf,

    /// Input encrypted PQV3 envelope file (.pqv)
    #[arg(long = "in", value_name = "FILE_PQV")]
    input: PathBuf,

    /// Output file path for decrypted plaintext
    #[arg(long, value_name = "OUT_FILE")]
    out: PathBuf,

    /// Sender's composite ML-DSA-65 + Ed25519 signing public key (sign.pub); verified before decrypting
    #[arg(long, value_name = "SIGN_PUB")]
    verify: Option<PathBuf>,

    /// Read decryption key passphrase from the named environment variable
    #[arg(long, value_name = "ENV_VAR")]
    passphrase_env: Option<String>,
}

#[derive(Args)]
struct SignArgs {
    /// Signer's composite signing private key (sign.key)
    #[arg(long, value_name = "SIGN_KEY")]
    key: PathBuf,

    /// Input file to sign in constant RAM
    #[arg(long = "in", value_name = "FILE")]
    input: PathBuf,

    /// Output detached PQS1 signature path (defaults to <in>.pqsig)
    #[arg(long, value_name = "OUT_PQSIG")]
    out: Option<PathBuf>,

    /// Optional authenticated UTF-8 trusted comment (<= 1,024 bytes)
    #[arg(long, value_name = "TEXT")]
    comment: Option<String>,

    /// Read signing key passphrase from the named environment variable
    #[arg(long, value_name = "ENV_VAR")]
    passphrase_env: Option<String>,
}

#[derive(Args)]
struct VerifyArgs {
    /// Signer's composite signing public key (sign.pub)
    #[arg(long, value_name = "SIGN_PUB")]
    key: PathBuf,

    /// Input file whose integrity and signature are verified
    #[arg(long = "in", value_name = "FILE")]
    input: PathBuf,

    /// Detached PQS1 signature file (defaults to <in>.pqsig)
    #[arg(long, value_name = "FILE_PQSIG")]
    sig: Option<PathBuf>,
}

fn default_pqsig_path(input: &std::path::Path) -> PathBuf {
    let mut os = input.as_os_str().to_os_string();
    os.push(".pqsig");
    PathBuf::from(os)
}

fn read_passphrase_env(var_name: &str) -> Result<Zeroizing<String>> {
    let val = std::env::var(var_name).map_err(|_| {
        PqVaultError::PassphraseInput(format!(
            "environment variable `{var_name}` is not set or not valid UTF-8"
        ))
    })?;
    if val.is_empty() {
        return Err(PqVaultError::PassphraseInput(format!(
            "environment variable `{var_name}` is empty; use --no-passphrase to opt out"
        )));
    }
    Ok(Zeroizing::new(val))
}

fn strip_trailing_newlines(mut s: Zeroizing<String>) -> Zeroizing<String> {
    while s.ends_with(['\r', '\n']) {
        s.pop();
    }
    s
}

fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::{BufRead, IsTerminal, Write};

    if std::io::stdin().is_terminal() {
        let raw = Zeroizing::new(rpassword::prompt_password(prompt).map_err(|e| {
            if e.kind() == std::io::ErrorKind::Interrupted {
                PqVaultError::PassphraseInput("passphrase prompt cancelled (Ctrl+C)".into())
            } else {
                PqVaultError::PassphraseInput(format!(
                    "{e}; use --passphrase-env <ENV_VAR> in non-interactive sessions"
                ))
            }
        })?);
        return Ok(strip_trailing_newlines(raw));
    }

    // Non-TTY / piped stdin fallback: avoids blocking on Windows CONIN$ when stdin is redirected.
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();

    let mut line = Zeroizing::new(String::new());
    let bytes_read = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| PqVaultError::PassphraseInput(e.to_string()))?;
    let _ = writeln!(stderr);
    if bytes_read == 0 {
        return Err(PqVaultError::PassphraseInput(
            "no passphrase available on non-interactive stdin (EOF); pass --passphrase-env <ENV_VAR> or --no-passphrase".into(),
        ));
    }
    Ok(strip_trailing_newlines(line))
}

fn prompt_new_passphrase() -> Result<Zeroizing<String>> {
    let first = read_secret_line("Enter passphrase to encrypt private keys: ")?;
    if first.is_empty() {
        return Err(PqVaultError::PassphraseInput(
            "passphrase cannot be empty (pass --no-passphrase to skip encryption)".into(),
        ));
    }
    let confirm = read_secret_line("Confirm passphrase: ")?;
    if *first != *confirm {
        return Err(PqVaultError::PassphraseInput(
            "passphrases did not match".into(),
        ));
    }
    Ok(first)
}

fn resolve_unlock_passphrase(
    passphrase_env: Option<&str>,
    prompt_label: &str,
) -> Result<Zeroizing<String>> {
    match passphrase_env {
        Some(var_name) => read_passphrase_env(var_name),
        None => {
            let prompt = format!("Enter passphrase for {prompt_label}: ");
            read_secret_line(&prompt)
        }
    }
}

fn cmd_keygen(args: KeygenArgs) -> Result<()> {
    let passphrase: Option<Zeroizing<String>> = if args.no_passphrase {
        None
    } else if let Some(ref var_name) = args.passphrase_env {
        Some(read_passphrase_env(var_name)?)
    } else {
        Some(prompt_new_passphrase()?)
    };

    fs::create_dir_all(&args.out)?;

    let (enc_pk, enc_sk) = kem::generate_keypair()?;
    let (sign_pk, sign_sk) = sign::generate_keypair()?;

    let enc_pub_path = args.out.join("enc.pub");
    let enc_key_path = args.out.join("enc.key");
    let sign_pub_path = args.out.join("sign.pub");
    let sign_key_path = args.out.join("sign.key");

    let kdf = Argon2Params::default();
    let pass_ref = passphrase.as_deref().map(|s| s.as_str());

    keys::save_encryption_public_key(&enc_pub_path, &enc_pk)?;
    keys::save_encryption_private_key(&enc_key_path, &enc_sk, pass_ref, kdf)?;
    keys::save_signing_public_key(&sign_pub_path, &sign_pk)?;
    keys::save_signing_private_key(&sign_key_path, &sign_sk, pass_ref, kdf)?;

    let protection = if passphrase.is_some() {
        format!(
            "Argon2id (m={} KiB, t={}, p={}) + AES-256-GCM",
            kdf.m_cost, kdf.t_cost, kdf.p_cost
        )
    } else {
        "UNENCRYPTED (--no-passphrase)".to_string()
    };

    println!("Generated pqvault v3 keypairs in {}:", args.out.display());
    println!(
        "  Encryption public  : {} (X-Wing {} B: ML-KEM-768 {} B || X25519 {} B)\n                       fingerprint: {}",
        enc_pub_path.display(),
        kem::XWING_PK_LEN,
        kem::ML_KEM_768_PK_LEN,
        kem::X25519_KEY_LEN,
        enc_pk.fingerprint()
    );
    println!(
        "  Encryption private : {} (X-Wing seed {} B, {protection})",
        enc_key_path.display(),
        kem::XWING_SEED_LEN
    );
    println!(
        "  Signing public     : {} (Composite ML-DSA-65+Ed25519 {} B: {} B || {} B)\n                       fingerprint: {}",
        sign_pub_path.display(),
        sign::COMPOSITE_SIGN_PK_LEN,
        sign::ML_DSA_65_PK_LEN,
        sign::ED25519_PK_LEN,
        sign_pk.fingerprint()
    );
    println!(
        "  Signing private    : {} (Composite seed {} B vs 4,032 B v2, {protection})",
        sign_key_path.display(),
        sign::COMPOSITE_SIGN_SEED_LEN
    );
    Ok(())
}

fn cmd_encrypt(args: EncryptArgs) -> Result<()> {
    let recipient_pk = keys::load_encryption_public_key(&args.recipient)?;
    let signer_sk = match &args.sign {
        Some(path) => Some(keys::load_signing_private_key_with(path, || {
            resolve_unlock_passphrase(args.passphrase_env.as_deref(), &path.display().to_string())
        })?),
        None => None,
    };

    let (plain_len, env_len) = match (&args.input, args.message) {
        (Some(in_path), None) => {
            envelope::seal_file(&recipient_pk, in_path, &args.out, signer_sk.as_ref())?
        }
        (None, Some(msg)) => {
            let msg_bytes = Zeroizing::new(msg.into_bytes());
            let written = envelope::seal_bytes_to_file(
                &recipient_pk,
                &msg_bytes,
                &args.out,
                signer_sk.as_ref(),
            )?;
            (msg_bytes.len() as u64, written)
        }
        _ => {
            return Err(PqVaultError::InvalidEnvelope(
                "specify exactly one of --in or --message".into(),
            ));
        }
    };

    println!(
        "Encrypted {plain_len} bytes -> {} ({env_len} bytes PQV3, {}).",
        args.out.display(),
        if signer_sk.is_some() {
            "signed with id-MLDSA65-Ed25519-SHA512"
        } else {
            "unsigned"
        }
    );
    Ok(())
}

fn cmd_decrypt(args: DecryptArgs) -> Result<()> {
    let recipient_sk = keys::load_encryption_private_key_with(&args.key, || {
        resolve_unlock_passphrase(
            args.passphrase_env.as_deref(),
            &args.key.display().to_string(),
        )
    })?;
    let expected_signer = match &args.verify {
        Some(path) => Some(keys::load_signing_public_key(path)?),
        None => None,
    };

    let (plain_len, sig_status) = envelope::open_file(
        &recipient_sk,
        &args.input,
        &args.out,
        expected_signer.as_ref(),
    )?;

    if sig_status == SignatureStatus::PresentUnverified {
        eprintln!(
            "Warning: envelope contains a composite ML-DSA-65 + Ed25519 signature, but --verify was not provided; signature was NOT verified."
        );
    }

    let status_label = match sig_status {
        SignatureStatus::Verified => "signature verified (id-MLDSA65-Ed25519-SHA512)",
        SignatureStatus::PresentUnverified => "signature present (UNVERIFIED)",
        SignatureStatus::Unsigned => "unsigned",
    };

    println!(
        "Decrypted {plain_len} bytes -> {} ({status_label}).",
        args.out.display()
    );
    Ok(())
}

fn format_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn cmd_sign(args: SignArgs) -> Result<()> {
    let sk = keys::load_signing_private_key_with(&args.key, || {
        resolve_unlock_passphrase(
            args.passphrase_env.as_deref(),
            &args.key.display().to_string(),
        )
    })?;
    let out_path = args.out.unwrap_or_else(|| default_pqsig_path(&args.input));
    let digest = detached::sign_file(&sk, &args.input, &out_path, args.comment.as_deref())?;
    let expanded = sign::expand_signing_key(&sk);

    println!(
        "Signed {} -> {} (PQS1, id-MLDSA65-Ed25519-SHA512).",
        args.input.display(),
        out_path.display()
    );
    println!("  Signer fingerprint : {}", expanded.pk.fingerprint());
    println!("  File SHA3-256      : {}", format_hex_lower(&digest));
    if let Some(ref c) = args.comment
        && !c.is_empty()
    {
        println!("  Trusted comment    : {c}");
    }
    Ok(())
}

fn cmd_verify(args: VerifyArgs) -> Result<()> {
    let pk = keys::load_signing_public_key(&args.key)?;
    let sig_path = args.sig.unwrap_or_else(|| default_pqsig_path(&args.input));
    let verified = detached::verify_file(&pk, &args.input, &sig_path)?;

    println!(
        "Verified {} against {} (PQS1, id-MLDSA65-Ed25519-SHA512).",
        args.input.display(),
        sig_path.display()
    );
    println!("  Signer fingerprint : {}", verified.signer_fingerprint);
    println!(
        "  File SHA3-256      : {}",
        format_hex_lower(&verified.file_digest)
    );
    match verified.comment {
        Some(comment) => println!("  Trusted comment    : {comment}"),
        None => println!("  Trusted comment    : (none)"),
    }
    Ok(())
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen(args) => cmd_keygen(args),
        Commands::Encrypt(args) => cmd_encrypt(args),
        Commands::Decrypt(args) => cmd_decrypt(args),
        Commands::Sign(args) => cmd_sign(args),
        Commands::Verify(args) => cmd_verify(args),
        Commands::Bench => bench::run_benchmarks(),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("pqvault error: {err}");
        process::exit(1);
    }
}
