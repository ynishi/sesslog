//! The key file: where it is, who may read it, and how it is changed.
//!
//! The file holds the protected keyring (the crypto crate's key file). This
//! module knows nothing of its format; it decides the path, refuses a file
//! others can touch, and writes a new one so that a failure leaves the previous
//! file or none.
//!
//! # Flow
//!
//! ```text
//! read:      open (O_NOFOLLOW | O_NONBLOCK) ──> fstat ──> check_opened ──> bytes (at most 64 KiB)
//!
//! with_lock: create_new <file>.new (0600, then fchmod) ──(exists: Busy)
//!              │
//!              └─> f(&lock) ──Err(e)──────────────────────────────> abandon, Err(e)
//!                    │
//!                    └─Ok(Commit::New)     prepare ──> hard link to <file> (EEXIST: Exists)
//!                    └─Ok(Commit::Replace) prepare ──> rename over <file>
//!                          │                              │
//!                          │   before the link or rename: abandon, Err
//!                          └──────────────────────────────┴─ point of no return
//!                                  after it: remove <file>.new (link only), sync the directory;
//!                                  a failure is a warning of Committed, never an error
//! ```
//!
//! # Invariants
//!
//! - The path is decided by [`KeyFilePath::resolve`] alone, and a
//!   [`KeyFilePath`] is made by nothing else.
//! - [`check_opened`] is the only acceptance check of a key file: a regular
//!   file, no permission bit for the group or others, at most 64 KiB. The
//!   length is a bound on what is read into memory, not a check of the format.
//!   The file of an API key is read by the same function, [`read_owner_only`],
//!   with its own cap (4 KiB), so the two have one set of checks.
//! - A key file is opened with `O_NOFOLLOW | O_NONBLOCK`, so a symbolic link is
//!   refused and a FIFO cannot hold the command; the check is made on the open
//!   handle.
//! - The temporary file is made with `create_new` and mode `0o600`, then given
//!   `0o600` on its handle, so its mode does not depend on the umask and it is
//!   owner-only before its first byte. A missing parent directory is created
//!   with `0o700` by [`KeyFilePath::create_parent`], which `init` and `import`
//!   call before the lock; an existing one is left as it is, and `with_lock`
//!   creates none.
//! - [`KeyFilePath::with_lock`] alone takes a lock and ends it. Preparing,
//!   linking, renaming, finishing and abandoning are private, so no command can
//!   leave `<file>.new` behind by a missed path, and nothing is done in a
//!   destructor. No secret is read, and no person is asked anything, while the
//!   lock is held.
//! - A failure before the point of no return removes `<file>.new` and returns
//!   the error; when the removal fails too, the first error is returned
//!   unchanged.
//!
//! # Errors
//!
//! - `NoPlace`: no flag, no `SESSLOG_KEY_FILE`, and neither `XDG_CONFIG_HOME`
//!   (absolute) nor `HOME`. Name the file with `--key-file` or
//!   `SESSLOG_KEY_FILE`.
//! - `Exists`: `init` or `import` found a key file. Nothing replaces one, since
//!   a replaced keyring loses every entry it sealed; remove the file by hand
//!   if that is meant.
//! - `NotFound`: there is no key file at the path.
//! - `NotRegular`, `Symlink`: the path is not a regular file, or is a symbolic
//!   link or a loop of links.
//! - `Loose`: the group or others can read or write the file; `chmod 600` it.
//! - `TooLarge`: more than 64 KiB, so not a key file.
//! - `Busy`: `<file>.new` exists. Another key command is running, or one was
//!   stopped; remove `<file>.new` when no other key command is running.
//! - `NoHardLinks`: the file system gave no hard link, which `init` and `import`
//!   need to refuse an existing key file without a race.
//! - `UnsupportedPlatform`: the key commands run on Unix only, because the mode
//!   cannot be checked elsewhere.
//! - `Io`: another failure of the file system, with its cause.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// The most a key file may hold: a bound on memory, not a check of the format.
const MAX_KEY_FILE_LEN: u64 = 64 * 1024;

/// Why a key file could not be found, read or written.
#[derive(Debug, thiserror::Error)]
pub(crate) enum KeyFileError {
    #[error(
        "no place for the key file: pass --key-file, or set SESSLOG_KEY_FILE, XDG_CONFIG_HOME or HOME"
    )]
    NoPlace,
    #[error(
        "a key file exists at {}; nothing replaces it, remove it by hand if that is meant",
        .0.display()
    )]
    Exists(PathBuf),
    #[error("no key file at {}", .0.display())]
    NotFound(PathBuf),
    #[error("{} is not a regular file", .0.display())]
    NotRegular(PathBuf),
    #[error("{} is a symbolic link or a loop of links", .0.display())]
    Symlink(PathBuf),
    #[error(
        "{} can be read or written by others (mode {mode:04o}); run chmod 600 on it",
        .path.display()
    )]
    Loose { path: PathBuf, mode: u32 },
    #[error("{} is larger than this file can be", .0.display())]
    TooLarge(PathBuf),
    #[error(
        "{} exists: another key command is running, or one was stopped; remove it if no other key command is running",
        .0.display()
    )]
    Busy(PathBuf),
    #[error(
        "{}: the file system may not support hard links, or did not permit one",
        .0.display()
    )]
    NoHardLinks(PathBuf),
    #[error("the key commands run on Unix only")]
    UnsupportedPlatform,
    #[error("could not use {}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_at(path: &Path, source: io::Error) -> KeyFileError {
    KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The only acceptance check of a file read like a key file, from its open
/// handle's metadata: `cap` is the most bytes it may hold.
///
/// `path` only names the file in the refusal.
pub(crate) fn check_opened(
    path: &Path,
    is_regular: bool,
    mode: u32,
    len: u64,
    cap: u64,
) -> Result<(), KeyFileError> {
    if !is_regular {
        return Err(KeyFileError::NotRegular(path.to_path_buf()));
    }
    if mode & 0o077 != 0 {
        return Err(KeyFileError::Loose {
            path: path.to_path_buf(),
            mode: mode & 0o777,
        });
    }
    if len > cap {
        return Err(KeyFileError::TooLarge(path.to_path_buf()));
    }
    Ok(())
}

/// The bytes of an owner-only file of at most `cap` bytes: the reading of the
/// key file, which the file of an API key shares. The same checks run on the
/// open handle (a regular file, no symbolic link, no permission bit for the
/// group or others, at most `cap`).
pub(crate) fn read_owner_only(path: &Path, cap: u64) -> Result<Vec<u8>, KeyFileError> {
    read_checked(path, cap)
}

/// The path of the key file, made by [`KeyFilePath::resolve`] and nothing else.
#[derive(Debug, Clone)]
pub(crate) struct KeyFilePath(PathBuf);

/// What a function given to [`KeyFilePath::with_lock`] asks to be written.
///
/// The bytes are the protected (encrypted) keyring, not a secret.
pub(crate) enum Commit {
    /// Put the bytes at the key file's path when no key file is there.
    New(Vec<u8>),
    /// Put the bytes over the key file.
    Replace(Vec<u8>),
}

/// The key file holds the new keyring. `warnings` are failures after that
/// point, which the command reports and does not turn into an error.
#[must_use]
pub(crate) struct Committed {
    pub(crate) warnings: Vec<PostCommit>,
}

/// A failure after the point of no return.
pub(crate) enum PostCommit {
    /// The key file was written, and removing `<file>.new` failed.
    TempLeft(PathBuf),
    /// The key file was written, and syncing its directory failed.
    DirNotSynced(PathBuf),
}

impl fmt::Display for PostCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TempLeft(path) => write!(
                f,
                "the key file is written, but {} could not be removed; remove it by hand",
                path.display()
            ),
            Self::DirNotSynced(dir) => write!(
                f,
                "the key file is written, but the directory {} could not be synced; it may not survive a crash",
                dir.display()
            ),
        }
    }
}

/// How the new key file was put in place.
enum Placed {
    Linked,
    Renamed,
}

impl KeyFilePath {
    /// The path, decided here and nowhere else: the flag; else
    /// `SESSLOG_KEY_FILE` when not empty; else `$XDG_CONFIG_HOME/sesslog/keyring`
    /// when that is an absolute path; else `$HOME/.config/sesslog/keyring`.
    pub(crate) fn resolve(
        flag: Option<PathBuf>,
        var: Option<OsString>,
        xdg_config_home: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<Self, KeyFileError> {
        if let Some(path) = flag {
            return Ok(Self(path));
        }
        if let Some(var) = var.filter(|var| !var.is_empty()) {
            return Ok(Self(PathBuf::from(var)));
        }
        if let Some(xdg) = xdg_config_home.map(PathBuf::from)
            && xdg.is_absolute()
        {
            return Ok(Self(xdg.join("sesslog").join("keyring")));
        }
        if let Some(home) = home.filter(|home| !home.is_empty()) {
            return Ok(Self(
                PathBuf::from(home)
                    .join(".config")
                    .join("sesslog")
                    .join("keyring"),
            ));
        }
        Err(KeyFileError::NoPlace)
    }

    /// The path, to name it in a message.
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }

    /// Whether anything is at the path. Guidance only: the hard link of
    /// [`Commit::New`] is what decides.
    pub(crate) fn exists(&self) -> bool {
        fs::symlink_metadata(&self.0).is_ok()
    }

    /// Creates the missing parent directories (`0o700`). `init` and `import`
    /// call it before `with_lock`; no other command creates a directory.
    pub(crate) fn create_parent(&self) -> Result<(), KeyFileError> {
        match self.0.parent() {
            Some(dir) => sys::create_parent(dir),
            None => Ok(()),
        }
    }

    /// The key file's bytes, without a lock.
    pub(crate) fn read(&self) -> Result<Vec<u8>, KeyFileError> {
        read_checked(&self.0, MAX_KEY_FILE_LEN)
    }

    /// Takes the lock, runs `f`, and ends the lock; the one place that does.
    ///
    /// The lock is `<file>.new`, made with `create_new` beside the key file.
    /// On `Ok` of `f` the bytes are put in place by a hard link that fails when
    /// a key file exists (`Commit::New`) or by a rename (`Commit::Replace`).
    /// On `Err`, or a failure before the link or rename succeeded, the
    /// temporary file is removed and the error returned; when that removal
    /// fails too, the first error is returned unchanged, and the next key
    /// command's `Busy` names `<file>.new`. After the link or rename a failure
    /// is a warning in the returned [`Committed`], never an error.
    pub(crate) fn with_lock<E: From<KeyFileError>>(
        &self,
        f: impl FnOnce(&KeyFileLock) -> Result<Commit, E>,
    ) -> Result<Committed, E> {
        let lock = self.acquire().map_err(E::from)?;
        let commit = match f(&lock) {
            Ok(commit) => commit,
            Err(error) => {
                let _ = lock.abandon();
                return Err(error);
            }
        };
        match lock.place(commit) {
            Ok(placed) => Ok(lock.finish(placed)),
            Err(error) => {
                let _ = lock.abandon();
                Err(E::from(error))
            }
        }
    }

    fn acquire(&self) -> Result<KeyFileLock, KeyFileError> {
        let mut tmp_name = self.0.clone().into_os_string();
        tmp_name.push(".new");
        let tmp_path = PathBuf::from(tmp_name);
        let tmp = sys::create_tmp(&tmp_path)?;
        Ok(KeyFileLock {
            path: self.clone(),
            tmp,
            tmp_path,
        })
    }
}

/// The lock on the key file, held by the function given to
/// [`KeyFilePath::with_lock`]. It has no destructor: `with_lock` ends it.
pub(crate) struct KeyFileLock {
    path: KeyFilePath,
    tmp: File,
    tmp_path: PathBuf,
}

impl KeyFileLock {
    /// The key file's bytes, read under the lock.
    pub(crate) fn read(&self) -> Result<Vec<u8>, KeyFileError> {
        read_checked(&self.path.0, MAX_KEY_FILE_LEN)
    }

    /// Writes and syncs the temporary file, then puts it in place.
    fn place(&self, commit: Commit) -> Result<Placed, KeyFileError> {
        match commit {
            Commit::New(bytes) => {
                self.prepare(&bytes)?;
                self.link_into_place()
            }
            Commit::Replace(bytes) => {
                self.prepare(&bytes)?;
                self.rename_into_place()
            }
        }
    }

    /// Before the point of no return: write and sync the temporary file.
    fn prepare(&self, bytes: &[u8]) -> Result<(), KeyFileError> {
        let mut tmp = &self.tmp;
        tmp.write_all(bytes)
            .and_then(|()| self.tmp.sync_all())
            .map_err(|source| io_at(&self.tmp_path, source))
    }

    /// The point of no return of `Commit::New`: a hard link that fails when a
    /// key file exists.
    fn link_into_place(&self) -> Result<Placed, KeyFileError> {
        sys::hard_link(&self.tmp_path, &self.path.0)?;
        Ok(Placed::Linked)
    }

    /// The point of no return of `Commit::Replace`: a rename over the key file.
    fn rename_into_place(&self) -> Result<Placed, KeyFileError> {
        fs::rename(&self.tmp_path, &self.path.0).map_err(|source| io_at(&self.path.0, source))?;
        Ok(Placed::Renamed)
    }

    /// After the point of no return: a link leaves `<file>.new`, which is
    /// removed; a rename consumed it. Then the directory is synced. A failure
    /// is a warning.
    fn finish(&self, placed: Placed) -> Committed {
        let mut warnings = Vec::new();
        if matches!(placed, Placed::Linked) && fs::remove_file(&self.tmp_path).is_err() {
            warnings.push(PostCommit::TempLeft(self.tmp_path.clone()));
        }
        let dir = self
            .path
            .0
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if sys::sync_dir(dir).is_err() {
            warnings.push(PostCommit::DirNotSynced(dir.to_path_buf()));
        }
        Committed { warnings }
    }

    /// Removes the temporary file; one that is already gone counts as removed.
    fn abandon(self) -> Result<(), KeyFileError> {
        match fs::remove_file(&self.tmp_path) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(io_at(&self.tmp_path, source)),
        }
    }
}

/// Opens the key file for reading and checks the handle.
fn open_checked(path: &Path, cap: u64) -> Result<File, KeyFileError> {
    let file = sys::open_read(path)?;
    let meta = file.metadata().map_err(|source| io_at(path, source))?;
    check_opened(path, meta.is_file(), sys::mode_of(&meta), meta.len(), cap)?;
    Ok(file)
}

fn read_checked(path: &Path, cap: u64) -> Result<Vec<u8>, KeyFileError> {
    let file = open_checked(path, cap)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| io_at(path, source))?;
    if bytes.len() as u64 > cap {
        return Err(KeyFileError::TooLarge(path.to_path_buf()));
    }
    Ok(bytes)
}

#[cfg(unix)]
mod sys {
    use super::{KeyFileError, io_at};
    use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    /// An error of opening, as the module's error.
    pub(super) fn open_error(path: &Path, error: io::Error) -> KeyFileError {
        if error.kind() == io::ErrorKind::NotFound {
            return KeyFileError::NotFound(path.to_path_buf());
        }
        // O_NOFOLLOW on a symbolic link: ELOOP on Linux and macOS, EMLINK on FreeBSD.
        match error.raw_os_error() {
            Some(code) if code == libc::ELOOP || code == libc::EMLINK => {
                KeyFileError::Symlink(path.to_path_buf())
            }
            _ => io_at(path, error),
        }
    }

    /// An error of `link(2)`, as the module's error. `path` is the key file.
    pub(super) fn link_error(path: &Path, error: io::Error) -> KeyFileError {
        if error.kind() == io::ErrorKind::AlreadyExists {
            return KeyFileError::Exists(path.to_path_buf());
        }
        // EPERM: Linux, a file system without hard links (vfat). ENOTSUP and
        // EOPNOTSUPP (the same value on some systems): macOS and others.
        match error.raw_os_error() {
            Some(code)
                if code == libc::EPERM || code == libc::ENOTSUP || code == libc::EOPNOTSUPP =>
            {
                KeyFileError::NoHardLinks(path.to_path_buf())
            }
            _ => io_at(path, error),
        }
    }

    pub(super) fn open_read(path: &Path) -> Result<File, KeyFileError> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| open_error(path, error))
    }

    pub(super) fn mode_of(meta: &fs::Metadata) -> u32 {
        meta.mode()
    }

    /// Creates the directory and its missing parents with `0o700`; one that
    /// exists is left as it is.
    pub(super) fn create_parent(dir: &Path) -> Result<(), KeyFileError> {
        if dir.as_os_str().is_empty() {
            return Ok(());
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|error| io_at(dir, error))
    }

    /// Creates the temporary file, owner-only before its first byte whatever
    /// the umask: `create_new` with `0o600`, then `fchmod` on the handle.
    pub(super) fn create_tmp(path: &Path) -> Result<File, KeyFileError> {
        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(KeyFileError::Busy(path.to_path_buf()));
            }
            Err(error) => return Err(io_at(path, error)),
        };
        if let Err(error) = file.set_permissions(Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(path);
            return Err(io_at(path, error));
        }
        Ok(file)
    }

    /// Links `tmp` at `dest`; fails when `dest` exists.
    pub(super) fn hard_link(tmp: &Path, dest: &Path) -> Result<(), KeyFileError> {
        fs::hard_link(tmp, dest).map_err(|error| link_error(dest, error))
    }

    pub(super) fn sync_dir(dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }
}

#[cfg(not(unix))]
mod sys {
    use super::KeyFileError;
    use std::fs::{File, Metadata};
    use std::io;
    use std::path::Path;

    pub(super) fn open_read(_path: &Path) -> Result<File, KeyFileError> {
        Err(KeyFileError::UnsupportedPlatform)
    }

    pub(super) fn mode_of(_meta: &Metadata) -> u32 {
        0
    }

    pub(super) fn create_parent(_dir: &Path) -> Result<(), KeyFileError> {
        Err(KeyFileError::UnsupportedPlatform)
    }

    pub(super) fn create_tmp(_path: &Path) -> Result<File, KeyFileError> {
        Err(KeyFileError::UnsupportedPlatform)
    }

    pub(super) fn hard_link(_tmp: &Path, _dest: &Path) -> Result<(), KeyFileError> {
        Err(KeyFileError::UnsupportedPlatform)
    }

    pub(super) fn sync_dir(_dir: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> OsString {
        OsString::from(text)
    }

    fn resolved(
        flag: Option<&str>,
        var: Option<&str>,
        xdg: Option<&str>,
        home: Option<&str>,
    ) -> Result<PathBuf, KeyFileError> {
        KeyFilePath::resolve(
            flag.map(PathBuf::from),
            var.map(os),
            xdg.map(os),
            home.map(os),
        )
        .map(|path| path.0)
    }

    #[test]
    fn the_flag_wins_over_everything() {
        let path = resolved(Some("/flag"), Some("/var"), Some("/xdg"), Some("/user"));
        assert_eq!(path.unwrap(), PathBuf::from("/flag"));
    }

    #[test]
    fn the_variable_wins_over_xdg_and_home() {
        let path = resolved(None, Some("/var"), Some("/xdg"), Some("/user"));
        assert_eq!(path.unwrap(), PathBuf::from("/var"));
    }

    #[test]
    fn an_empty_variable_is_unset() {
        let path = resolved(None, Some(""), Some("/xdg"), Some("/user"));
        assert_eq!(path.unwrap(), PathBuf::from("/xdg/sesslog/keyring"));
    }

    #[test]
    fn an_absolute_xdg_directory_wins_over_home() {
        let path = resolved(None, None, Some("/xdg"), Some("/user"));
        assert_eq!(path.unwrap(), PathBuf::from("/xdg/sesslog/keyring"));
    }

    #[test]
    fn a_relative_or_empty_xdg_directory_is_ignored() {
        for xdg in ["xdg", "./xdg", ""] {
            let path = resolved(None, None, Some(xdg), Some("/user"));
            assert_eq!(
                path.unwrap(),
                PathBuf::from("/user/.config/sesslog/keyring"),
                "{xdg:?}"
            );
        }
    }

    #[test]
    fn home_is_the_last_resort() {
        let path = resolved(None, None, None, Some("/user"));
        assert_eq!(
            path.unwrap(),
            PathBuf::from("/user/.config/sesslog/keyring")
        );
    }

    #[test]
    fn nothing_to_go_on_asks_for_the_variable() {
        for home in [None, Some("")] {
            assert!(matches!(
                resolved(None, None, None, home),
                Err(KeyFileError::NoPlace)
            ));
        }
        assert!(matches!(
            resolved(None, Some(""), Some("rel"), None),
            Err(KeyFileError::NoPlace)
        ));
    }

    #[test]
    fn every_combination_follows_the_order() {
        let flags = [None, Some("/flag")];
        let vars = [None, Some(""), Some("/var")];
        let xdgs = [None, Some(""), Some("rel"), Some("/xdg")];
        let homes = [None, Some("/user")];
        for flag in flags {
            for var in vars {
                for xdg in xdgs {
                    for home in homes {
                        let expected = if let Some(flag) = flag {
                            Some(PathBuf::from(flag))
                        } else if let Some(var) = var.filter(|var| !var.is_empty()) {
                            Some(PathBuf::from(var))
                        } else if xdg.is_some_and(|xdg| xdg.starts_with('/')) {
                            Some(PathBuf::from("/xdg/sesslog/keyring"))
                        } else {
                            home.map(|_| PathBuf::from("/user/.config/sesslog/keyring"))
                        };
                        let got = resolved(flag, var, xdg, home).ok();
                        assert_eq!(got, expected, "{flag:?} {var:?} {xdg:?} {home:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_file_that_is_not_regular_is_refused() {
        let path = Path::new("/k");
        assert!(matches!(
            check_opened(path, false, 0o600, 10, MAX_KEY_FILE_LEN),
            Err(KeyFileError::NotRegular(_))
        ));
    }

    #[test]
    fn every_permission_bit_of_the_group_and_others_is_refused() {
        let path = Path::new("/k");
        for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
            let mode = 0o600 | bit;
            assert!(
                matches!(
                    check_opened(path, true, mode, 10, MAX_KEY_FILE_LEN),
                    Err(KeyFileError::Loose { mode: shown, .. }) if shown == mode
                ),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn an_owner_only_regular_file_is_accepted() {
        let path = Path::new("/k");
        for mode in [0o600, 0o400, 0o700, 0o100_600] {
            assert!(
                check_opened(path, true, mode, 10, MAX_KEY_FILE_LEN).is_ok(),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn the_length_is_bounded_at_64_kib() {
        let path = Path::new("/k");
        let cap = MAX_KEY_FILE_LEN;
        assert!(check_opened(path, true, 0o600, 0, cap).is_ok());
        assert!(check_opened(path, true, 0o600, MAX_KEY_FILE_LEN, cap).is_ok());
        assert!(matches!(
            check_opened(path, true, 0o600, MAX_KEY_FILE_LEN + 1, cap),
            Err(KeyFileError::TooLarge(_))
        ));
    }

    #[test]
    fn a_file_read_with_another_cap_is_bounded_by_that_cap() {
        let path = Path::new("/k");
        assert!(check_opened(path, true, 0o600, 4096, 4096).is_ok());
        assert!(matches!(
            check_opened(path, true, 0o600, 4097, 4096),
            Err(KeyFileError::TooLarge(_))
        ));
        // The checks of the mode and the type are the same whatever the cap.
        assert!(matches!(
            check_opened(path, true, 0o644, 1, 4096),
            Err(KeyFileError::Loose { .. })
        ));
    }

    #[cfg(unix)]
    mod errno {
        use super::*;

        fn os_error(code: i32) -> io::Error {
            io::Error::from_raw_os_error(code)
        }

        #[test]
        fn opening_a_missing_file_is_not_found() {
            let error = sys::open_error(Path::new("/k"), os_error(libc::ENOENT));
            assert!(matches!(error, KeyFileError::NotFound(_)));
        }

        #[test]
        fn opening_a_symbolic_link_is_a_symlink_on_every_system() {
            for code in [libc::ELOOP, libc::EMLINK] {
                let error = sys::open_error(Path::new("/k"), os_error(code));
                assert!(matches!(error, KeyFileError::Symlink(_)), "{code}");
            }
        }

        #[test]
        fn another_error_of_opening_is_io() {
            let error = sys::open_error(Path::new("/k"), os_error(libc::EACCES));
            assert!(matches!(error, KeyFileError::Io { .. }));
        }

        #[test]
        fn linking_over_a_key_file_is_exists() {
            let error = sys::link_error(Path::new("/k"), os_error(libc::EEXIST));
            assert!(matches!(error, KeyFileError::Exists(_)));
        }

        #[test]
        fn a_file_system_without_hard_links_is_no_hard_links() {
            for code in [libc::EPERM, libc::ENOTSUP, libc::EOPNOTSUPP] {
                let error = sys::link_error(Path::new("/k"), os_error(code));
                assert!(matches!(error, KeyFileError::NoHardLinks(_)), "{code}");
            }
        }

        #[test]
        fn another_error_of_linking_is_io() {
            let error = sys::link_error(Path::new("/k"), os_error(libc::EIO));
            assert!(matches!(error, KeyFileError::Io { .. }));
        }
    }
}
