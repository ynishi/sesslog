//! A file only its owner can read: the file of an API key.
//!
//! An API key is a bearer secret, so the file that holds it is read with checks
//! on the open handle: a regular file, no symbolic link, no permission bit for
//! the group or others, and no more than a given number of bytes. The checks
//! are made on the handle that is read, not on a path looked at before, so a
//! file swapped between the look and the read is the file that is checked.
//!
//! # Flow
//!
//! ```text
//! read_owner_only(path, cap)
//!   open(O_NOFOLLOW | O_NONBLOCK) ──(missing)──> NotFound
//!        │                        ──(a link)───> Symlink
//!        ▼
//!   metadata of the handle ──> check_opened ──(not a regular file)──> NotRegular
//!        │                                  ──(group or others bit)─> Loose
//!        │                                  ──(longer than cap)─────> TooLarge
//!        ▼
//!   read at most cap + 1 bytes ──(more than cap)──> TooLarge
//! ```
//!
//! # Invariants
//!
//! - `O_NONBLOCK` keeps the open of a named pipe from waiting for a writer; the
//!   handle is then refused as not a regular file.
//! - The read is bounded at `cap` bytes whatever the file's reported length is.
//! - The commands that read a file this way run on Unix only: the mode cannot
//!   be checked elsewhere, and off Unix every open is
//!   [`OwnerFileError::UnsupportedPlatform`].
//!
//! # Errors
//!
//! - `NotFound`: no file at the path.
//! - `NotRegular`: the path is a directory, a pipe or a device.
//! - `Symlink`: the path is a symbolic link or a loop of links; name the file
//!   itself.
//! - `Loose`: the group or others can read or write the file (the mode is in
//!   the message); `chmod 600` it.
//! - `TooLarge`: the file is longer than the command allows.
//! - `UnsupportedPlatform`: the command runs on Unix only.
//! - `Io`: another failure of the file system, with its cause.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Why a file could not be read as an owner-only file.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OwnerFileError {
    #[error("no file at {}", .0.display())]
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
    #[error("the commands run on Unix only")]
    UnsupportedPlatform,
    #[error("could not use {}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_at(path: &Path, source: io::Error) -> OwnerFileError {
    OwnerFileError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The acceptance check of a file, from its open handle's metadata: `cap` is
/// the most bytes it may hold.
///
/// `path` only names the file in the refusal.
pub(crate) fn check_opened(
    path: &Path,
    is_regular: bool,
    mode: u32,
    len: u64,
    cap: u64,
) -> Result<(), OwnerFileError> {
    if !is_regular {
        return Err(OwnerFileError::NotRegular(path.to_path_buf()));
    }
    if mode & 0o077 != 0 {
        return Err(OwnerFileError::Loose {
            path: path.to_path_buf(),
            mode: mode & 0o777,
        });
    }
    if len > cap {
        return Err(OwnerFileError::TooLarge(path.to_path_buf()));
    }
    Ok(())
}

/// The bytes of an owner-only file of at most `cap` bytes. The checks run on the
/// open handle (a regular file, no symbolic link, no permission bit for the
/// group or others, at most `cap`).
pub(crate) fn read_owner_only(path: &Path, cap: u64) -> Result<Vec<u8>, OwnerFileError> {
    let file = sys::open_read(path)?;
    let meta = file.metadata().map_err(|source| io_at(path, source))?;
    check_opened(path, meta.is_file(), sys::mode_of(&meta), meta.len(), cap)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| io_at(path, source))?;
    if bytes.len() as u64 > cap {
        return Err(OwnerFileError::TooLarge(path.to_path_buf()));
    }
    Ok(bytes)
}

#[cfg(unix)]
mod sys {
    use super::{OwnerFileError, io_at};
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    /// An error of opening, as the module's error.
    pub(super) fn open_error(path: &Path, error: io::Error) -> OwnerFileError {
        if error.kind() == io::ErrorKind::NotFound {
            return OwnerFileError::NotFound(path.to_path_buf());
        }
        // O_NOFOLLOW on a symbolic link: ELOOP on Linux and macOS, EMLINK on FreeBSD.
        match error.raw_os_error() {
            Some(code) if code == libc::ELOOP || code == libc::EMLINK => {
                OwnerFileError::Symlink(path.to_path_buf())
            }
            _ => io_at(path, error),
        }
    }

    pub(super) fn open_read(path: &Path) -> Result<File, OwnerFileError> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| open_error(path, error))
    }

    pub(super) fn mode_of(meta: &Metadata) -> u32 {
        meta.mode()
    }
}

#[cfg(not(unix))]
mod sys {
    use super::OwnerFileError;
    use std::fs::{File, Metadata};
    use std::path::Path;

    pub(super) fn open_read(_path: &Path) -> Result<File, OwnerFileError> {
        Err(OwnerFileError::UnsupportedPlatform)
    }

    pub(super) fn mode_of(_meta: &Metadata) -> u32 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: u64 = 4096;

    #[test]
    fn a_file_that_is_not_regular_is_refused() {
        let path = Path::new("/k");
        assert!(matches!(
            check_opened(path, false, 0o600, 10, CAP),
            Err(OwnerFileError::NotRegular(_))
        ));
    }

    #[test]
    fn every_permission_bit_of_the_group_and_others_is_refused() {
        let path = Path::new("/k");
        for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
            let mode = 0o600 | bit;
            assert!(
                matches!(
                    check_opened(path, true, mode, 10, CAP),
                    Err(OwnerFileError::Loose { mode: shown, .. }) if shown == mode
                ),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn an_owner_only_regular_file_is_accepted() {
        let path = Path::new("/k");
        for mode in [0o600, 0o400, 0o700, 0o100_600] {
            assert!(check_opened(path, true, mode, 10, CAP).is_ok(), "{mode:o}");
        }
    }

    #[test]
    fn the_length_is_bounded_at_the_cap() {
        let path = Path::new("/k");
        assert!(check_opened(path, true, 0o600, 0, CAP).is_ok());
        assert!(check_opened(path, true, 0o600, CAP, CAP).is_ok());
        assert!(matches!(
            check_opened(path, true, 0o600, CAP + 1, CAP),
            Err(OwnerFileError::TooLarge(_))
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
            assert!(matches!(error, OwnerFileError::NotFound(_)));
        }

        #[test]
        fn opening_a_symbolic_link_is_a_symlink_on_every_system() {
            for code in [libc::ELOOP, libc::EMLINK] {
                let error = sys::open_error(Path::new("/k"), os_error(code));
                assert!(matches!(error, OwnerFileError::Symlink(_)), "{code}");
            }
        }

        #[test]
        fn another_error_of_opening_is_io() {
            let error = sys::open_error(Path::new("/k"), os_error(libc::EACCES));
            assert!(matches!(error, OwnerFileError::Io { .. }));
        }
    }
}
