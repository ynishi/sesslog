//! The one error type of the keyring, and the names of the parts it points at.
//!
//! Every failure of creating, extending, protecting, exporting or reading a
//! keyring is a [`KeyringError`]. No variant carries a secret byte, a
//! passphrase or any text of a recovery string, and the errors of the
//! dependencies are mapped to a variant without keeping their source: a
//! decoding error of the encoding library can quote a character of the string
//! it refused, and an error is allowed to reach a log.
//!
//! # Flow
//!
//! ```text
//! dependency error (argon2, aead, bech32, random source)
//!        |  mapped, source dropped
//!        v
//! KeyringError { variant, name of the part } --> caller (report, exit code)
//! ```
//!
//! # Invariants
//!
//! - A variant names what failed, with a [`KdfParam`], a [`VersionField`] or a
//!   [`KeyringPart`], and never what the value was.
//! - A wrong passphrase and a damaged protected file are one variant,
//!   [`KeyringError::Unlock`], because the authenticated encryption cannot tell
//!   them apart and a second variant would hand an attacker an oracle.
//! - The enum is `non_exhaustive`: match the variants you handle and keep a
//!   catch-all.
//!
//! # Errors
//!
//! - [`KeyringError::Random`]: the [`RandomSource`](crate::RandomSource)
//!   failed. Nothing was created. Retry; if it keeps failing the source of
//!   randomness of the machine is broken and no key may be made on it.
//! - [`KeyringError::EmptyPassphrase`]: a passphrase of no characters was
//!   given to [`Passphrase::new`](crate::Passphrase::new). Ask for a passphrase
//!   again.
//! - [`KeyringError::KdfParams`]: a cost of the key derivation is outside the
//!   bounds of [`KdfParams`](crate::KdfParams), on writing, or in the header of
//!   a file that is read, or the machine cannot allocate the memory cost. On
//!   writing, choose costs within the bounds. On reading, the file is damaged
//!   or was not made by this crate; the memory cost of a file may also exceed
//!   what the machine can give, in which case read it on a larger one.
//! - [`KeyringError::UnsupportedVersion`]: a version byte is one this reader
//!   does not know, and `which` says whether it is the file format, the key
//!   derivation identifier or the body. The data was written by a newer
//!   writer; read it with a newer reader.
//! - [`KeyringError::Malformed`]: the bytes or text do not have the form of a
//!   keyring, and `what` says which part: the magic of a file, a length (too
//!   short, or a header or body that stops early), the list of generations
//!   (none), bytes after the body, the text of a recovery string (not Bech32m,
//!   or a broken checksum) or its prefix. The input is damaged or is not a
//!   keyring; take it again from its source.
//! - [`KeyringError::Unlock`]: the passphrase is wrong, or the protected file
//!   was changed in a way its header still reads (a cost within bounds, the
//!   salt, the nonce), or its ciphertext or tag was changed, or bytes were
//!   added, or it was cut short after the header. A change the header shows
//!   (magic, versions, costs out of bounds) and an end inside the header are
//!   reported as their own errors. Check the passphrase first, then restore the
//!   file from a copy.
//! - [`KeyringError::UnknownGeneration`]: the keyring holds no key of the
//!   generation asked for, which is the case for an envelope sealed under a
//!   generation this keyring does not have. Open it with the keyring that has
//!   it.
//! - [`KeyringError::TooManyGenerations`]: the keyring already holds
//!   [`MAX_GENERATIONS`] generations, or a body claims more. See
//!   [`MAX_GENERATIONS`] for the limit and the way out.
//! - [`KeyringError::Primitive`]: an audited primitive refused its input. This
//!   should not happen with the lengths this crate uses; report it.

use std::fmt;

use sesslog_core::domain::KeyGeneration;

use crate::keyring::MAX_GENERATIONS;

/// Which cost of the key derivation was out of bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfParam {
    /// The memory cost.
    Memory,
    /// The number of passes.
    Time,
    /// The number of lanes.
    Parallelism,
}

impl fmt::Display for KdfParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Memory => "memory cost",
            Self::Time => "time cost",
            Self::Parallelism => "parallelism",
        })
    }
}

/// Which version byte was not the one this reader supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VersionField {
    /// The format version of the protected file.
    Format,
    /// The identifier of the key derivation in the protected file.
    Kdf,
    /// The version of the body, which the file and the recovery string carry.
    Body,
}

impl fmt::Display for VersionField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "file format",
            Self::Kdf => "key derivation",
            Self::Body => "body",
        })
    }
}

/// Which part of a keyring's bytes or text was malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyringPart {
    /// The magic bytes at the start of a protected file.
    Magic,
    /// A length: the input stops before the part it should hold ends.
    Length,
    /// The list of generations: it holds none.
    Generations,
    /// Bytes after the end of the body.
    TrailingBytes,
    /// The text of a recovery string: not Bech32m, or a broken checksum.
    RecoveryText,
    /// The prefix of a recovery string.
    RecoveryPrefix,
}

impl fmt::Display for KeyringPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Magic => "magic",
            Self::Length => "length",
            Self::Generations => "list of generations",
            Self::TrailingBytes => "trailing bytes",
            Self::RecoveryText => "recovery text",
            Self::RecoveryPrefix => "recovery prefix",
        })
    }
}

/// A keyring could not be made, extended, written or read.
///
/// The module doc of [`error`](crate::error) says what each variant means and
/// how to fix it. No variant holds a secret, a passphrase or recovery text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyringError {
    /// The random source failed.
    #[error("the random source failed")]
    Random,
    /// The passphrase has no characters.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// A cost of the key derivation is out of bounds or cannot be met.
    #[error("key derivation {which} is out of bounds")]
    KdfParams {
        /// The cost.
        which: KdfParam,
    },
    /// A version byte is not supported.
    #[error("unsupported {which} version {found}")]
    UnsupportedVersion {
        /// The field the byte was read from.
        which: VersionField,
        /// The byte that was read.
        found: u8,
    },
    /// The input does not have the form of a keyring.
    #[error("malformed keyring: {what}")]
    Malformed {
        /// The part that is malformed.
        what: KeyringPart,
    },
    /// The passphrase is wrong or the protected file is damaged.
    #[error("the keyring could not be unlocked: wrong passphrase or damaged file")]
    Unlock,
    /// The keyring holds no key of this generation.
    #[error("the keyring holds no key of generation {0}")]
    UnknownGeneration(KeyGeneration),
    /// The keyring holds, or would hold, more generations than it may.
    #[error("a keyring holds at most {max} generations", max = MAX_GENERATIONS)]
    TooManyGenerations,
    /// An audited primitive refused its input.
    #[error("a cryptographic primitive refused its input")]
    Primitive,
}

/// The one place a version byte is checked: `found` must be `supported`.
pub(crate) fn check_version(
    which: VersionField,
    found: u8,
    supported: u8,
) -> Result<(), KeyringError> {
    if found == supported {
        Ok(())
    } else {
        Err(KeyringError::UnsupportedVersion { which, found })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn every_error() -> Vec<KeyringError> {
        let generation = KeyGeneration::new(NonZeroU32::MIN);
        let mut all = vec![
            KeyringError::Random,
            KeyringError::EmptyPassphrase,
            KeyringError::Unlock,
            KeyringError::UnknownGeneration(generation),
            KeyringError::TooManyGenerations,
            KeyringError::Primitive,
        ];
        for which in [KdfParam::Memory, KdfParam::Time, KdfParam::Parallelism] {
            all.push(KeyringError::KdfParams { which });
        }
        for which in [VersionField::Format, VersionField::Kdf, VersionField::Body] {
            all.push(KeyringError::UnsupportedVersion { which, found: 9 });
        }
        for what in [
            KeyringPart::Magic,
            KeyringPart::Length,
            KeyringPart::Generations,
            KeyringPart::TrailingBytes,
            KeyringPart::RecoveryText,
            KeyringPart::RecoveryPrefix,
        ] {
            all.push(KeyringError::Malformed { what });
        }
        all
    }

    #[test]
    fn version_check_names_its_field_and_the_byte() {
        assert_eq!(check_version(VersionField::Body, 1, 1), Ok(()));
        for which in [VersionField::Format, VersionField::Kdf, VersionField::Body] {
            assert_eq!(
                check_version(which, 2, 1),
                Err(KeyringError::UnsupportedVersion { which, found: 2 })
            );
        }
    }

    #[test]
    fn messages_are_written_out() {
        assert_eq!(
            KeyringError::UnsupportedVersion {
                which: VersionField::Kdf,
                found: 7,
            }
            .to_string(),
            "unsupported key derivation version 7"
        );
        assert_eq!(
            KeyringError::Malformed {
                what: KeyringPart::RecoveryPrefix,
            }
            .to_string(),
            "malformed keyring: recovery prefix"
        );
        assert_eq!(
            KeyringError::TooManyGenerations.to_string(),
            format!("a keyring holds at most {MAX_GENERATIONS} generations")
        );
        assert_eq!(
            KeyringError::UnknownGeneration(KeyGeneration::new(NonZeroU32::MIN)).to_string(),
            "the keyring holds no key of generation k1"
        );
    }

    #[test]
    fn every_error_has_a_distinct_message() {
        let mut messages: Vec<String> = every_error().iter().map(ToString::to_string).collect();
        let total = messages.len();
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), total);
    }
}
