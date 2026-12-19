//! CLI entrypoint for `pqvault` v4.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::process;

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand};
use zeroize::Zeroizing;

use pqvault::detached;
use pqvault::envelope::{self, SignatureStatus};
use pqvault::keys::{Argon2Params, PrivateKeyMaterial};
use pqvault::{
    PqVaultError, Result, bench, ensure_can_write, format_fingerprint_hex, kem, keys,
    parse_fingerprint_hex, sign, validate_new_passphrase,
};

const MAX_PASSPHRASE_FILE_BYTES: u64 = 4096;

#[derive(Parser)]
#[command(
    name = "pqvault",
    version,
    about = "Experimental post-RSA CLI for IETF X-Wing (ML-KEM-768 + X25519) streaming encryption and RFC 10073 composite ML-DSA-65 + Ed25519 signing"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate X-Wing encryption keys and composite ML-DSA-65 + Ed25519 signing keys
    Keygen(KeygenArgs),
    /// Stream-encrypt a file or stdin (`--in -`) into a PQV4 envelope (optionally composite-signed)
    Encrypt(EncryptArgs),
    /// Strictly verify (`--verify`) or opt-out (`--no-verify`) and stream-decrypt a PQV4 envelope
    Decrypt(DecryptArgs),
    /// Sign a file or stdin (`--in -`) with RFC 10073 composite ML-DSA-65 + Ed25519 (PQS1)
    Sign(SignArgs),
    /// Verify a standalone PQS1 detached signature against a file or stdin (`--in -`)
    Verify(VerifyArgs),
    /// Display the domain-separated 128-bit fingerprint for a public or private PQK2 key
    Fingerprint(FingerprintArgs),
    /// Rotate or strip the passphrase on an existing PQK2 private key atomically
    Passwd(PasswdArgs),
    /// Display header metadata for a PQV4 envelope without needing any private key
    Inspect(InspectArgs),
    /// Benchmark X-Wing, RFC 10073 composite signatures, and 64 KiB PQV4 streaming vs. RSA-2048
    Bench,
}

#[derive(Args, Default, Clone)]
struct UnlockPassphraseOpts {
    /// Read passphrase from the named environment variable (caution: visible in process env on multi-user hosts)
    #[arg(long, value_name = "ENV_VAR")]
    passphrase_env: Option<String>,

    /// Read first line of passphrase from a file path (trailing CR/LF trimmed)
    #[arg(long, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,

    /// Read first line of passphrase from an inherited Unix file descriptor (`/dev/fd/<FD>`)
    #[cfg(unix)]
    #[arg(long, value_name = "FD")]
    passphrase_fd: Option<i32>,
}

#[derive(Args)]
#[command(
    group(
        ArgGroup::new("shared_passphrase_src")
            .args(["passphrase_env", "passphrase_file"])
    ),
    group(
        ArgGroup::new("enc_passphrase_src")
            .args(["enc_passphrase_env", "enc_passphrase_file"])
    ),
    group(
        ArgGroup::new("sign_passphrase_src")
            .args(["sign_passphrase_env", "sign_passphrase_file"])
    ),
)]
struct KeygenArgs {
    /// Output directory where enc.pub, enc.key, sign.pub, and sign.key are written
    #[arg(long, value_name = "DIR")]
    out: PathBuf,

    /// Allow overwriting existing key files in `--out`
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,

    /// Read shared private-key encryption passphrase from an environment variable
    #[arg(
        long,
        value_name = "ENV_VAR",
        conflicts_with_all = ["no_passphrase", "separate_passphrases", "enc_passphrase_env", "enc_passphrase_file", "sign_passphrase_env", "sign_passphrase_file"]
    )]
    passphrase_env: Option<String>,

    /// Read shared private-key encryption passphrase from a file path
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["no_passphrase", "separate_passphrases", "enc_passphrase_env", "enc_passphrase_file", "sign_passphrase_env", "sign_passphrase_file"]
    )]
    passphrase_file: Option<PathBuf>,

    /// Read shared private-key encryption passphrase from an inherited Unix file descriptor (`/dev/fd/<FD>`)
    #[cfg(unix)]
    #[arg(
        long,
        value_name = "FD",
        conflicts_with_all = ["no_passphrase", "separate_passphrases", "passphrase_env", "passphrase_file", "enc_passphrase_env", "enc_passphrase_file", "sign_passphrase_env", "sign_passphrase_file"]
    )]
    passphrase_fd: Option<i32>,

    /// Store private keys unencrypted on disk (explicitly opts out of Argon2id protection)
    #[arg(
        long,
        action = ArgAction::SetTrue,
        conflicts_with_all = ["separate_passphrases", "enc_passphrase_env", "enc_passphrase_file", "sign_passphrase_env", "sign_passphrase_file"]
    )]
    no_passphrase: bool,

    /// Prompt interactively for distinct passphrases on enc.key and sign.key
    #[arg(
        long,
        action = ArgAction::SetTrue,
        conflicts_with_all = ["enc_passphrase_env", "enc_passphrase_file", "sign_passphrase_env", "sign_passphrase_file"]
    )]
    separate_passphrases: bool,

    /// Read passphrase specifically for enc.key from an environment variable
    #[arg(long, value_name = "ENV_VAR")]
    enc_passphrase_env: Option<String>,

    /// Read passphrase specifically for enc.key from a file path
    #[arg(long, value_name = "PATH")]
    enc_passphrase_file: Option<PathBuf>,

    /// Read passphrase specifically for sign.key from an environment variable
    #[arg(long, value_name = "ENV_VAR")]
    sign_passphrase_env: Option<String>,

    /// Read passphrase specifically for sign.key from a file path
    #[arg(long, value_name = "PATH")]
    sign_passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
#[command(group(ArgGroup::new("passphrase_src").args(unlock_group_args())))]
struct EncryptArgs {
    /// Recipient's armored X-Wing encryption public key (enc.pub)
    #[arg(long, value_name = "ENC_PUB")]
    recipient: PathBuf,

    /// Expected 128-bit recipient public key fingerprint (hex, ignoring hyphens/spaces)
    #[arg(long, value_name = "FINGERPRINT")]
    recipient_fingerprint: Option<String>,

    /// Input plaintext file path or `-` for stdin
    #[arg(long = "in", value_name = "FILE|-")]
    input: PathBuf,

    /// Output encrypted PQV4 envelope file path or `-` for stdout
    #[arg(long, value_name = "OUT_PQV|-")]
    out: PathBuf,

    /// Allow overwriting an existing `--out` file
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,

    /// Optional sender composite ML-DSA-65 + Ed25519 signing private key (sign.key)
    #[arg(long, value_name = "SIGN_KEY")]
    sign: Option<PathBuf>,

    /// Chunk size for STREAM AES-256-GCM records (4 KiB..=1 MiB; accepts k/KiB, m/MiB, or raw bytes)
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "64KiB",
        value_parser = envelope::parse_chunk_size
    )]
    chunk_size: usize,

    #[command(flatten)]
    unlock: UnlockPassphraseOpts,
}

#[derive(Args)]
#[command(
    group(
        ArgGroup::new("auth_mode")
            .required(true)
            .multiple(false)
            .args(["verify", "no_verify"])
    ),
    group(ArgGroup::new("passphrase_src").args(unlock_group_args()))
)]
struct DecryptArgs {
    /// Recipient's armored X-Wing private key (enc.key)
    #[arg(long, value_name = "ENC_KEY")]
    key: PathBuf,

    /// Input encrypted PQV4 envelope file path or `-` for stdin
    #[arg(long = "in", value_name = "FILE_PQV|-")]
    input: PathBuf,

    /// Output plaintext file path or `-` for stdout (verified before output)
    #[arg(long, value_name = "OUT_FILE|-")]
    out: PathBuf,

    /// Allow overwriting an existing `--out` file
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,

    /// Sender's composite signing public key (sign.pub); verified before committing plaintext
    #[arg(long, value_name = "SIGN_PUB")]
    verify: Option<PathBuf>,

    /// Expected 128-bit signer public key fingerprint (hex, ignoring hyphens/spaces; requires --verify)
    #[arg(long, value_name = "FINGERPRINT", requires = "verify")]
    verify_fingerprint: Option<String>,

    /// Explicitly skip sender signature verification (UNSAFE on untrusted inputs)
    #[arg(long, action = ArgAction::SetTrue)]
    no_verify: bool,

    #[command(flatten)]
    unlock: UnlockPassphraseOpts,
}

#[derive(Args)]
#[command(group(ArgGroup::new("passphrase_src").args(unlock_group_args())))]
struct SignArgs {
    /// Signer's composite signing private key (sign.key)
    #[arg(long, value_name = "SIGN_KEY")]
    key: PathBuf,

    /// Input file path or `-` for stdin
    #[arg(long = "in", value_name = "FILE|-")]
    input: PathBuf,

    /// Output detached PQS1 signature path or `-` for stdout (defaults to `<in>.pqsig`)
    #[arg(long, value_name = "OUT_PQSIG|-")]
    out: Option<PathBuf>,

    /// Allow overwriting an existing `--out` signature file
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,

    /// Optional authenticated UTF-8 trusted comment (<= 1,024 B, no control/bidi characters)
    #[arg(long, value_name = "TEXT")]
    comment: Option<String>,

    #[command(flatten)]
    unlock: UnlockPassphraseOpts,
}

#[derive(Args)]
struct VerifyArgs {
    /// Signer's composite signing public key (sign.pub)
    #[arg(long, value_name = "SIGN_PUB")]
    key: PathBuf,

    /// Input file path or `-` for stdin whose integrity and signature are verified
    #[arg(long = "in", value_name = "FILE|-")]
    input: PathBuf,

    /// Detached PQS1 signature file (defaults to `<in>.pqsig` for file inputs)
    #[arg(long, value_name = "FILE_PQSIG")]
    sig: Option<PathBuf>,

    /// Expected 128-bit signer public key fingerprint (hex, ignoring hyphens/spaces)
    #[arg(long, value_name = "FINGERPRINT")]
    verify_fingerprint: Option<String>,
}

#[derive(Args)]
struct InspectArgs {
    /// Path to a PQV4 envelope file or `-` for stdin (reads header only)
    #[arg(value_name = "FILE|-")]
    input: PathBuf,
}

#[derive(Args)]
#[command(group(ArgGroup::new("passphrase_src").args(unlock_group_args())))]
struct FingerprintArgs {
    /// Path to any PQK2 public or private key file (enc.pub, sign.pub, enc.key, sign.key)
    #[arg(long, value_name = "KEY_FILE")]
    key: PathBuf,

    #[command(flatten)]
    unlock: UnlockPassphraseOpts,
}

#[derive(Args)]
#[command(
    group(ArgGroup::new("old_passphrase_src").args(unlock_group_args())),
    group(ArgGroup::new("new_passphrase_src").args(new_passphrase_group_args()))
)]
struct PasswdArgs {
    /// Existing PQK2 private key file (enc.key or sign.key)
    #[arg(long, value_name = "KEY_FILE")]
    key: PathBuf,

    /// Optional destination path (defaults to replacing `--key` atomically in place)
    #[arg(long, value_name = "OUT_KEY")]
    out: Option<PathBuf>,

    /// Allow overwriting an existing `--out` key path
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,

    #[command(flatten)]
    unlock: UnlockPassphraseOpts,

    /// Read new passphrase from the named environment variable
    #[arg(long, value_name = "ENV_VAR")]
    new_passphrase_env: Option<String>,

    /// Read first line of new passphrase from a file path
    #[arg(long, value_name = "PATH")]
    new_passphrase_file: Option<PathBuf>,

    /// Read first line of new passphrase from an inherited Unix file descriptor (`/dev/fd/<FD>`)
    #[cfg(unix)]
    #[arg(long, value_name = "FD")]
    new_passphrase_fd: Option<i32>,

    /// Strip passphrase protection (writes UNENCRYPTED private key PEM)
    #[arg(long, action = ArgAction::SetTrue)]
    no_passphrase: bool,
}

fn unlock_group_args() -> &'static [&'static str] {
    #[cfg(unix)]
    {
        &["passphrase_env", "passphrase_file", "passphrase_fd"]
    }
    #[cfg(not(unix))]
    {
        &["passphrase_env", "passphrase_file"]
    }
}

fn new_passphrase_group_args() -> &'static [&'static str] {
    #[cfg(unix)]
    {
        &[
            "new_passphrase_env",
            "new_passphrase_file",
            "new_passphrase_fd",
            "no_passphrase",
        ]
    }
    #[cfg(not(unix))]
    {
        &["new_passphrase_env", "new_passphrase_file", "no_passphrase"]
    }
}

fn is_dash(path: &Path) -> bool {
    path == Path::new("-")
}

fn default_pqsig_path(input: &Path) -> PathBuf {
    let mut os = input.as_os_str().to_os_string();
    os.push(".pqsig");
    PathBuf::from(os)
}

fn ensure_writable_target_if_file(path: &Path, force: bool) -> Result<()> {
    if is_dash(path) {
        return Ok(());
    }
    ensure_can_write(path, force)
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_trailing_newlines(mut s: Zeroizing<String>) -> Zeroizing<String> {
    while s.ends_with(['\r', '\n']) {
        s.pop();
    }
    s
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

fn read_first_line_bounded<R: Read>(reader: R, source_desc: &str) -> Result<Zeroizing<String>> {
    let limit = MAX_PASSPHRASE_FILE_BYTES
        .checked_add(1)
        .ok_or_else(|| PqVaultError::PassphraseInput("limit overflow".into()))?;
    let mut raw = Zeroizing::new(Vec::new());
    reader.take(limit).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_PASSPHRASE_FILE_BYTES {
        return Err(PqVaultError::PassphraseInput(format!(
            "{source_desc} exceeds {MAX_PASSPHRASE_FILE_BYTES}-byte passphrase cap"
        )));
    }
    let mut s =
        Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| {
            PqVaultError::PassphraseInput(format!("{source_desc} is not valid UTF-8"))
        })?);
    if let Some(idx) = s.find('\n') {
        s.truncate(idx);
    }
    let trimmed = strip_trailing_newlines(s);
    if trimmed.is_empty() {
        return Err(PqVaultError::PassphraseInput(format!(
            "{source_desc} contains an empty passphrase"
        )));
    }
    Ok(trimmed)
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let file = File::open(path).map_err(|e| {
        PqVaultError::PassphraseInput(format!(
            "failed to open passphrase file `{}`: {e}",
            path.display()
        ))
    })?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(PqVaultError::PassphraseInput(format!(
                "passphrase file `{}` permissions {:04o} are too open; expected 0600 (run `chmod 600`)",
                path.display(),
                mode
            )));
        }
    }
    let meta_len = meta.len();
    if meta_len > MAX_PASSPHRASE_FILE_BYTES {
        return Err(PqVaultError::PassphraseInput(format!(
            "passphrase file `{}` exceeds {MAX_PASSPHRASE_FILE_BYTES}-byte cap",
            path.display()
        )));
    }
    read_first_line_bounded(file, &format!("passphrase file `{}`", path.display()))
}

#[cfg(unix)]
fn read_passphrase_fd(fd: i32) -> Result<Zeroizing<String>> {
    if fd < 0 {
        return Err(PqVaultError::PassphraseInput(format!(
            "invalid negative file descriptor {fd}"
        )));
    }
    let fd_path = format!("/dev/fd/{fd}");
    let file = File::open(&fd_path).map_err(|e| {
        PqVaultError::PassphraseInput(format!("failed to open `/dev/fd/{fd}`: {e}"))
    })?;
    read_first_line_bounded(file, &format!("file descriptor {fd}"))
}

fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::{BufRead, IsTerminal, Write};

    if std::io::stdin().is_terminal() {
        let raw = Zeroizing::new(rpassword::prompt_password(prompt).map_err(|e| {
            if e.kind() == std::io::ErrorKind::Interrupted {
                PqVaultError::PassphraseInput("passphrase prompt cancelled (Ctrl+C)".into())
            } else {
                PqVaultError::PassphraseInput(format!(
                    "{e}; use --passphrase-file or --passphrase-env in non-interactive sessions"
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
            "no passphrase available on non-interactive stdin (EOF); pass --passphrase-file, --passphrase-env, or --no-passphrase".into(),
        ));
    }
    Ok(strip_trailing_newlines(line))
}

fn prompt_new_passphrase(label: &str) -> Result<Zeroizing<String>> {
    let first = read_secret_line(&format!("Enter passphrase for {label}: "))?;
    if first.is_empty() {
        return Err(PqVaultError::PassphraseInput(
            "passphrase cannot be empty (pass --no-passphrase to skip encryption)".into(),
        ));
    }
    validate_new_passphrase(&first)?;
    let confirm = read_secret_line("Confirm passphrase: ")?;
    if *first != *confirm {
        return Err(PqVaultError::PassphraseInput(
            "passphrases did not match".into(),
        ));
    }
    Ok(first)
}

fn resolve_unlock_passphrase(
    opts: &UnlockPassphraseOpts,
    prompt_label: &str,
    stdin_consumed_by_payload: bool,
) -> Result<Zeroizing<String>> {
    if let Some(ref path) = opts.passphrase_file {
        return read_passphrase_file(path);
    }
    #[cfg(unix)]
    if let Some(fd) = opts.passphrase_fd {
        return read_passphrase_fd(fd);
    }
    if let Some(ref var_name) = opts.passphrase_env {
        return read_passphrase_env(var_name);
    }
    if stdin_consumed_by_payload {
        return Err(PqVaultError::PassphraseInput(
            "cannot prompt interactively for a passphrase when `--in -` reads data from stdin; supply --passphrase-file, --passphrase-fd (Unix), or --passphrase-env".into(),
        ));
    }
    read_secret_line(&format!("Enter passphrase for {prompt_label}: "))
}

fn resolve_single_new_passphrase_from_keygen_src(
    env_opt: Option<&str>,
    file_opt: Option<&Path>,
    prompt_label: &str,
) -> Result<Zeroizing<String>> {
    let pass = if let Some(path) = file_opt {
        read_passphrase_file(path)?
    } else if let Some(var_name) = env_opt {
        read_passphrase_env(var_name)?
    } else {
        prompt_new_passphrase(prompt_label)?
    };
    validate_new_passphrase(&pass)?;
    Ok(pass)
}

fn cmd_keygen(args: KeygenArgs) -> Result<()> {
    let enc_pub_path = args.out.join("enc.pub");
    let enc_key_path = args.out.join("enc.key");
    let sign_pub_path = args.out.join("sign.pub");
    let sign_key_path = args.out.join("sign.key");

    // Refuse overwrites up front before prompting or generating key material.
    for path in [&enc_pub_path, &enc_key_path, &sign_pub_path, &sign_key_path] {
        ensure_can_write(path, args.force)?;
    }

    let (enc_passphrase, sign_passphrase): (Option<Zeroizing<String>>, Option<Zeroizing<String>>) =
        if args.no_passphrase {
            (None, None)
        } else if args.enc_passphrase_env.is_some()
            || args.enc_passphrase_file.is_some()
            || args.sign_passphrase_env.is_some()
            || args.sign_passphrase_file.is_some()
        {
            let enc_p = resolve_single_new_passphrase_from_keygen_src(
                args.enc_passphrase_env.as_deref(),
                args.enc_passphrase_file.as_deref(),
                "encryption key (enc.key)",
            )?;
            let sign_p = resolve_single_new_passphrase_from_keygen_src(
                args.sign_passphrase_env.as_deref(),
                args.sign_passphrase_file.as_deref(),
                "signing key (sign.key)",
            )?;
            (Some(enc_p), Some(sign_p))
        } else if args.separate_passphrases {
            let enc_p = prompt_new_passphrase("encryption key (enc.key)")?;
            let sign_p = prompt_new_passphrase("signing key (sign.key)")?;
            (Some(enc_p), Some(sign_p))
        } else {
            #[cfg(unix)]
            let fd_opt = args.passphrase_fd;
            #[cfg(not(unix))]
            let fd_opt: Option<i32> = None;

            let shared = if let Some(ref path) = args.passphrase_file {
                read_passphrase_file(path)?
            } else if let Some(fd) = fd_opt {
                #[cfg(unix)]
                {
                    read_passphrase_fd(fd)?
                }
                #[cfg(not(unix))]
                {
                    let _ = fd;
                    return Err(PqVaultError::PassphraseInput(
                        "passphrase-fd is only supported on Unix".into(),
                    ));
                }
            } else if let Some(ref var_name) = args.passphrase_env {
                read_passphrase_env(var_name)?
            } else {
                prompt_new_passphrase("private keys (enc.key & sign.key)")?
            };
            validate_new_passphrase(&shared)?;
            (Some(shared.clone()), Some(shared))
        };

    let (enc_pk, enc_sk) = kem::generate_keypair()?;
    let (sign_pk, sign_sk) = sign::generate_keypair()?;

    let kdf = Argon2Params::default();
    let enc_pass_ref = enc_passphrase.as_deref().map(|s| s.as_str());
    let sign_pass_ref = sign_passphrase.as_deref().map(|s| s.as_str());

    keys::save_keypair_bundle(
        &args.out,
        (&enc_pk, &enc_sk),
        (&sign_pk, &sign_sk),
        (enc_pass_ref, sign_pass_ref),
        kdf,
        args.force,
    )?;

    let protection = if enc_pass_ref.is_some() {
        format!(
            "Argon2id (m={} KiB, t={}, p={}) + AES-256-GCM",
            kdf.m_cost, kdf.t_cost, kdf.p_cost
        )
    } else {
        "UNENCRYPTED (--no-passphrase)".to_string()
    };

    println!("Generated pqvault v4 keypairs in {}:", args.out.display());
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
        "  Signing private    : {} (Composite seed {} B, {protection})",
        sign_key_path.display(),
        sign::COMPOSITE_SIGN_SEED_LEN
    );
    Ok(())
}

fn cmd_encrypt(args: EncryptArgs) -> Result<()> {
    let expected_fp_bytes = match args.recipient_fingerprint {
        Some(ref raw_fp) => Some(parse_fingerprint_hex(raw_fp)?),
        None => None,
    };

    let out_is_stdout = is_dash(&args.out);
    let in_is_stdin = is_dash(&args.input);
    ensure_writable_target_if_file(&args.out, args.force)?;

    let recipient_pk = keys::load_encryption_public_key(&args.recipient)?;
    let actual_fp_str = recipient_pk.fingerprint();
    eprintln!("Recipient fingerprint: {actual_fp_str}");

    if let Some(expected_bytes) = expected_fp_bytes {
        let actual_bytes = recipient_pk.fingerprint_bytes();
        if !ct_eq_16(&expected_bytes, &actual_bytes) {
            return Err(PqVaultError::RecipientFingerprintMismatch {
                expected: format_fingerprint_hex(&expected_bytes),
                actual: actual_fp_str,
            });
        }
    }

    let signer_sk = match &args.sign {
        Some(path) => Some(keys::load_signing_private_key_with(path, || {
            resolve_unlock_passphrase(&args.unlock, &path.display().to_string(), in_is_stdin)
        })?),
        None => None,
    };

    let env_len = if in_is_stdin {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(args.chunk_size, stdin.lock());
        if out_is_stdout {
            let stdout = io::stdout();
            let mut writer = BufWriter::with_capacity(args.chunk_size, stdout.lock());
            let written = envelope::seal_stream_with_chunk_size(
                &recipient_pk,
                &mut reader,
                &mut writer,
                signer_sk.as_ref(),
                args.chunk_size,
            )?;
            io::Write::flush(&mut writer)?;
            written
        } else {
            envelope::seal_reader_to_file_with_chunk_size(
                &recipient_pk,
                &mut reader,
                &args.out,
                signer_sk.as_ref(),
                args.chunk_size,
                args.force,
            )?
        }
    } else if out_is_stdout {
        let in_file = File::open(&args.input)?;
        let mut reader = BufReader::with_capacity(args.chunk_size, in_file);
        let stdout = io::stdout();
        let mut writer = BufWriter::with_capacity(args.chunk_size, stdout.lock());
        let written = envelope::seal_stream_with_chunk_size(
            &recipient_pk,
            &mut reader,
            &mut writer,
            signer_sk.as_ref(),
            args.chunk_size,
        )?;
        io::Write::flush(&mut writer)?;
        written
    } else {
        let (_, written) = envelope::seal_file_with_chunk_size(
            &recipient_pk,
            &args.input,
            &args.out,
            signer_sk.as_ref(),
            args.chunk_size,
            args.force,
        )?;
        written
    };

    let sig_desc = if signer_sk.is_some() {
        "signed with id-MLDSA65-Ed25519-SHA512"
    } else {
        "unsigned"
    };
    if out_is_stdout {
        eprintln!("Encrypted -> stdout ({env_len} bytes PQV4, {sig_desc}).");
    } else {
        println!(
            "Encrypted -> {} ({env_len} bytes PQV4, {sig_desc}).",
            args.out.display()
        );
    }
    Ok(())
}

fn cmd_decrypt(args: DecryptArgs) -> Result<()> {
    let expected_signer_fp = match args.verify_fingerprint {
        Some(ref raw_fp) => Some(parse_fingerprint_hex(raw_fp)?),
        None => None,
    };

    let out_is_stdout = is_dash(&args.out);
    let in_is_stdin = is_dash(&args.input);
    ensure_writable_target_if_file(&args.out, args.force)?;

    let expected_signer = match &args.verify {
        Some(path) => Some(keys::load_signing_public_key(path)?),
        None => None,
    };

    if let (Some(expected_bytes), Some(sign_pk)) = (expected_signer_fp, expected_signer.as_ref()) {
        let actual_bytes = sign_pk.fingerprint_bytes();
        if !ct_eq_16(&expected_bytes, &actual_bytes) {
            return Err(PqVaultError::ExpectedSignerFingerprintMismatch {
                expected: format_fingerprint_hex(&expected_bytes),
                actual: sign_pk.fingerprint(),
            });
        }
    }

    let recipient_sk = keys::load_encryption_private_key_with(&args.key, || {
        resolve_unlock_passphrase(&args.unlock, &args.key.display().to_string(), in_is_stdin)
    })?;

    let (plain_len, sig_status) = if in_is_stdin {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(envelope::DEFAULT_CHUNK_SIZE, stdin.lock());
        if out_is_stdout {
            let stdout = io::stdout();
            let mut writer = stdout.lock();
            envelope::open_reader_to_writer_atomic(
                &recipient_sk,
                &mut reader,
                &mut writer,
                expected_signer.as_ref(),
            )?
        } else {
            envelope::open_reader_to_file_atomic(
                &recipient_sk,
                &mut reader,
                &args.out,
                expected_signer.as_ref(),
                args.force,
            )?
        }
    } else if out_is_stdout {
        let in_file = File::open(&args.input)?;
        let mut reader = BufReader::with_capacity(envelope::DEFAULT_CHUNK_SIZE, in_file);
        let stdout = io::stdout();
        let mut writer = stdout.lock();
        envelope::open_reader_to_writer_atomic(
            &recipient_sk,
            &mut reader,
            &mut writer,
            expected_signer.as_ref(),
        )?
    } else {
        envelope::open_file_atomic(
            &recipient_sk,
            &args.input,
            &args.out,
            expected_signer.as_ref(),
            args.force,
        )?
    };

    if sig_status == SignatureStatus::Verified
        && let Some(sign_pk) = expected_signer.as_ref()
    {
        eprintln!("Verified signer fingerprint: {}", sign_pk.fingerprint());
    }

    if sig_status == SignatureStatus::PresentUnverified {
        eprintln!(
            "Warning: envelope contains a composite ML-DSA-65 + Ed25519 signature, but --no-verify was passed; signature was NOT verified."
        );
    }

    let status_label = match sig_status {
        SignatureStatus::Verified => "signature verified (id-MLDSA65-Ed25519-SHA512)",
        SignatureStatus::PresentUnverified => "signature present (UNVERIFIED)",
        SignatureStatus::Unsigned => "unsigned",
    };

    if out_is_stdout {
        eprintln!("Decrypted {plain_len} bytes -> stdout ({status_label}).");
    } else {
        println!(
            "Decrypted {plain_len} bytes -> {} ({status_label}).",
            args.out.display()
        );
    }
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
    let in_is_stdin = is_dash(&args.input);
    let out_path = match args.out {
        Some(p) => p,
        None => {
            if in_is_stdin {
                return Err(PqVaultError::InvalidDetachedSignature(
                    "cannot derive default `<in>.pqsig` output path when `--in -` is used; pass `--out <OUT_PQSIG|->`".into(),
                ));
            }
            default_pqsig_path(&args.input)
        }
    };
    let out_is_stdout = is_dash(&out_path);
    ensure_writable_target_if_file(&out_path, args.force)?;

    if let Some(ref c) = args.comment {
        detached::validate_trusted_comment(c)?;
    }

    let sk = keys::load_signing_private_key_with(&args.key, || {
        resolve_unlock_passphrase(&args.unlock, &args.key.display().to_string(), in_is_stdin)
    })?;

    let (digest, armored_opt) = if in_is_stdin {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(64 * 1024, stdin.lock());
        if out_is_stdout {
            let (d, pem) =
                detached::sign_stream_with_digest(&sk, &mut reader, args.comment.as_deref())?;
            (d, Some(pem))
        } else {
            let d = detached::sign_reader_to_file(
                &sk,
                &mut reader,
                &out_path,
                args.comment.as_deref(),
                args.force,
            )?;
            (d, None)
        }
    } else if out_is_stdout {
        let file = File::open(&args.input)?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let (d, pem) =
            detached::sign_stream_with_digest(&sk, &mut reader, args.comment.as_deref())?;
        (d, Some(pem))
    } else {
        let d = detached::sign_file(
            &sk,
            &args.input,
            &out_path,
            args.comment.as_deref(),
            args.force,
        )?;
        (d, None)
    };

    let expanded = sign::expand_signing_key(&sk);
    if let Some(pem) = armored_opt {
        use std::io::Write;
        let stdout = io::stdout();
        let mut out = stdout.lock();
        out.write_all(pem.as_bytes())?;
        out.flush()?;
        eprintln!(
            "Signed {} -> stdout (PQS1, id-MLDSA65-Ed25519-SHA512).",
            args.input.display()
        );
        eprintln!("  Signer fingerprint : {}", expanded.pk.fingerprint());
        eprintln!("  File SHA3-256      : {}", format_hex_lower(&digest));
    } else {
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
    }
    Ok(())
}

fn cmd_verify(args: VerifyArgs) -> Result<()> {
    let expected_signer_fp = match args.verify_fingerprint {
        Some(ref raw_fp) => Some(parse_fingerprint_hex(raw_fp)?),
        None => None,
    };

    let in_is_stdin = is_dash(&args.input);
    let sig_path = match args.sig {
        Some(p) => p,
        None => {
            if in_is_stdin {
                return Err(PqVaultError::InvalidDetachedSignature(
                    "cannot derive default `<in>.pqsig` signature path when `--in -` is used; pass `--sig <FILE_PQSIG>`".into(),
                ));
            }
            default_pqsig_path(&args.input)
        }
    };

    let pk = keys::load_signing_public_key(&args.key)?;
    if let Some(expected_bytes) = expected_signer_fp {
        let actual_bytes = pk.fingerprint_bytes();
        if !ct_eq_16(&expected_bytes, &actual_bytes) {
            return Err(PqVaultError::ExpectedSignerFingerprintMismatch {
                expected: format_fingerprint_hex(&expected_bytes),
                actual: pk.fingerprint(),
            });
        }
    }

    let verified = if in_is_stdin {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(64 * 1024, stdin.lock());
        detached::verify_reader_against_file(&pk, &mut reader, &sig_path)?
    } else {
        detached::verify_file(&pk, &args.input, &sig_path)?
    };

    eprintln!(
        "Verified signer fingerprint: {}",
        verified.signer_fingerprint
    );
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

fn cmd_fingerprint(args: FingerprintArgs) -> Result<()> {
    let info = keys::inspect_key_file_with(&args.key, || {
        resolve_unlock_passphrase(&args.unlock, &args.key.display().to_string(), false)
    })?;
    println!("Key file    : {}", args.key.display());
    println!("Key role    : {}", info.role);
    if let Some(enc) = info.encrypted_at_rest {
        println!(
            "Protection  : {}",
            if enc {
                "Argon2id + AES-256-GCM"
            } else {
                "UNENCRYPTED"
            }
        );
    }
    println!("Fingerprint : {}", info.fingerprint);
    Ok(())
}

fn cmd_passwd(args: PasswdArgs) -> Result<()> {
    let (target_path, effective_force) = match &args.out {
        Some(out_path) => {
            ensure_can_write(out_path, args.force)?;
            (out_path.clone(), args.force)
        }
        None => (args.key.clone(), true),
    };

    let (material, _was_encrypted) = keys::load_any_private_key_with(&args.key, || {
        resolve_unlock_passphrase(&args.unlock, &args.key.display().to_string(), false)
    })?;

    let new_passphrase: Option<Zeroizing<String>> = if args.no_passphrase {
        None
    } else {
        #[cfg(unix)]
        let new_fd = args.new_passphrase_fd;
        #[cfg(not(unix))]
        let new_fd: Option<i32> = None;

        let p = if let Some(ref path) = args.new_passphrase_file {
            read_passphrase_file(path)?
        } else if let Some(fd) = new_fd {
            #[cfg(unix)]
            {
                read_passphrase_fd(fd)?
            }
            #[cfg(not(unix))]
            {
                let _ = fd;
                return Err(PqVaultError::PassphraseInput(
                    "new-passphrase-fd is only supported on Unix".into(),
                ));
            }
        } else if let Some(ref var_name) = args.new_passphrase_env {
            read_passphrase_env(var_name)?
        } else {
            prompt_new_passphrase(&format!("re-encrypting {}", target_path.display()))?
        };
        validate_new_passphrase(&p)?;
        Some(p)
    };

    let kdf = Argon2Params::default();
    let new_pass_ref = new_passphrase.as_deref().map(|s| s.as_str());
    match material {
        PrivateKeyMaterial::Encryption(ref enc_sk) => {
            keys::save_encryption_private_key(
                &target_path,
                enc_sk,
                new_pass_ref,
                kdf,
                effective_force,
            )?;
        }
        PrivateKeyMaterial::Signing(ref sign_sk) => {
            keys::save_signing_private_key(
                &target_path,
                sign_sk,
                new_pass_ref,
                kdf,
                effective_force,
            )?;
        }
    }

    if new_passphrase.is_some() {
        println!(
            "Updated passphrase on {} (Argon2id m={} KiB, t={}, p={}, fresh salt & nonce).",
            target_path.display(),
            kdf.m_cost,
            kdf.t_cost,
            kdf.p_cost
        );
    } else {
        println!(
            "Removed passphrase protection on {} (now stored UNENCRYPTED).",
            target_path.display()
        );
    }
    Ok(())
}

fn cmd_inspect(args: InspectArgs) -> Result<()> {
    let info = if is_dash(&args.input) {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        envelope::inspect_reader(&mut reader, None)?
    } else {
        envelope::inspect_file(&args.input)?
    };

    println!("File        : {}", args.input.display());
    println!(
        "Format      : {} (version 0x{:02x})",
        info.format, info.version
    );
    println!("Flags       : 0x{:02x}", info.flags);
    println!(
        "Signature   : {}",
        if info.signed {
            format!("present (PQVS composite trailer, {} B)", info.trailer_bytes)
        } else {
            "none (unsigned)".to_string()
        }
    );
    println!("Chunk size  : {} bytes", info.chunk_size);
    println!("KEM CT size : {} bytes (X-Wing)", info.kem_ct_bytes);
    println!("Header size : {} bytes", info.header_bytes);
    match info.total_file_bytes {
        Some(total) => println!("Total size  : {total} bytes"),
        None => println!("Total size  : (stdin stream)"),
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Keygen(args) => cmd_keygen(args),
        Commands::Encrypt(args) => cmd_encrypt(args),
        Commands::Decrypt(args) => cmd_decrypt(args),
        Commands::Sign(args) => cmd_sign(args),
        Commands::Verify(args) => cmd_verify(args),
        Commands::Fingerprint(args) => cmd_fingerprint(args),
        Commands::Passwd(args) => cmd_passwd(args),
        Commands::Inspect(args) => cmd_inspect(args),
        Commands::Bench => bench::run_benchmarks(),
    }
}

fn main() {
    #[cfg(unix)]
    {
        // Best-effort core-dump suppression so decrypted keys/plaintext never land in core files.
        let _ = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0);
    }

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let is_err = err.use_stderr();
            let _ = err.print();
            process::exit(if is_err { 1 } else { 0 });
        }
    };

    if let Err(err) = run(cli) {
        eprintln!("pqvault error: {err}");
        process::exit(err.exit_code());
    }
}
