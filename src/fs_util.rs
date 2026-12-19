//! Atomic, durable filesystem creation helpers with strict Unix `0600`
//! permissions from inode creation and overwrite refusal unless `--force`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::{PqVaultError, Result, fill_os_random};

/// Controls Unix file permissions enforced at file creation (`O_CREAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileAccess {
    /// Secret keys, decrypted plaintext, and all sensitive temporary files (`0o600` on Unix).
    Secret,
    /// Public keys, ciphertexts, and detached signatures (default process umask).
    Standard,
}

/// RAII guard that removes a temporary file unless disarmed after commit.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Verify `path` does not already exist (without following symlinks) unless `force` is true.
pub(crate) fn ensure_can_write(path: &Path, force: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(PqVaultError::Io(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("target path `{}` is a directory", path.display()),
                )));
            }
            if !force {
                return Err(PqVaultError::OverwriteRefused(path.to_path_buf()));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PqVaultError::Io(e)),
    }
}

fn create_new_open_options(access: FileAccess) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    if access == FileAccess::Secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = access;
    opts
}

/// Create a uniquely named temporary file in `dir` with `access` permissions from creation.
pub(crate) fn create_temp_in_dir(
    dir: &Path,
    access: FileAccess,
) -> Result<(File, TempFileGuard, PathBuf)> {
    fs::create_dir_all(dir)?;

    let pid = std::process::id();
    for _ in 0..32 {
        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd)?;
        let suffix = u64::from_le_bytes(rnd);
        let candidate = dir.join(format!(".pqvault.tmp.{pid}.{suffix:016x}"));
        match create_new_open_options(access).open(&candidate) {
            Ok(file) => return Ok((file, TempFileGuard::new(candidate.clone()), candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(PqVaultError::Io(e)),
        }
    }

    Err(PqVaultError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary file",
    )))
}

/// Create a uniquely named temporary file in the same directory as `target`.
pub(crate) fn create_temp_alongside(
    target: &Path,
    access: FileAccess,
) -> Result<(File, TempFileGuard, PathBuf)> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    create_temp_in_dir(parent, access)
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn is_best_effort_dir_sync_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported
            | io::ErrorKind::ReadOnlyFilesystem
    ) {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(9) {
        // EBADF on Unix/Linux/macOS/BSD when directory fds reject fsync on virtual/network mounts.
        return true;
    }
    false
}

#[cfg(unix)]
fn sync_parent_dir(target: &Path) -> Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match File::open(parent).and_then(|dir| dir.sync_all()) {
        Ok(()) => Ok(()),
        Err(err) if is_best_effort_dir_sync_error(&err) => Ok(()),
        Err(err) => Err(PqVaultError::Io(err)),
    }
}

/// Commit a synced, closed temporary file to `target`.
///
/// When `force == false`, uses atomic `hard_link` first so concurrent creation of `target`
/// cannot be silently clobbered (falling back cleanly only if the filesystem lacks hard links).
/// When `force == true`, atomically replaces `target` via `fs::rename`.
/// On Unix, fsyncs the parent directory after committing the directory entry update.
pub(crate) fn commit_temp_file(
    temp_path: &Path,
    target: &Path,
    guard: &mut TempFileGuard,
    force: bool,
) -> Result<()> {
    if !force {
        ensure_can_write(target, false)?;
        match fs::hard_link(temp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(temp_path);
                guard.disarm();
                #[cfg(unix)]
                sync_parent_dir(target)?;
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(PqVaultError::OverwriteRefused(target.to_path_buf()));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                ) =>
            {
                ensure_can_write(target, false)?;
            }
            Err(e) => return Err(PqVaultError::Io(e)),
        }
    }

    fs::rename(temp_path, target)?;
    guard.disarm();
    #[cfg(unix)]
    sync_parent_dir(target)?;
    Ok(())
}

/// Write `bytes` into a synced, closed temp file alongside `target` without committing yet.
pub(crate) fn prepare_temp_file(
    target: &Path,
    bytes: &[u8],
    access: FileAccess,
) -> Result<(TempFileGuard, PathBuf)> {
    let (mut file, guard, temp_path) = create_temp_alongside(target, access)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    Ok((guard, temp_path))
}

/// Atomically write `bytes` to `target`, syncing before close and enforcing `access` permissions.
pub(crate) fn write_atomic_bytes(
    target: &Path,
    bytes: &[u8],
    access: FileAccess,
    force: bool,
) -> Result<()> {
    ensure_can_write(target, force)?;
    let (mut guard, temp_path) = prepare_temp_file(target, bytes, access)?;
    commit_temp_file(&temp_path, target, &mut guard, force)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_sync_error_classification_is_best_effort_only_for_expected_fs_errors() {
        assert!(is_best_effort_dir_sync_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(is_best_effort_dir_sync_error(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        assert!(is_best_effort_dir_sync_error(&io::Error::from(
            io::ErrorKind::ReadOnlyFilesystem
        )));

        #[cfg(unix)]
        {
            assert!(is_best_effort_dir_sync_error(
                &io::Error::from_raw_os_error(9) // EBADF
            ));
            assert!(!is_best_effort_dir_sync_error(
                &io::Error::from_raw_os_error(5) // EIO
            ));
        }

        // Genuine unexpected I/O errors must propagate
        assert!(!is_best_effort_dir_sync_error(&io::Error::other(
            "simulated EIO"
        )));
        assert!(!is_best_effort_dir_sync_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }
}
