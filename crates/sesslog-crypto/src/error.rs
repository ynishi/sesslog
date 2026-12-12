//! The error types of the keyring and of sealing, and the names of the parts
//! they point at.
//!
//! Every failure of creating, extending, protecting, exporting or reading a
//! keyring is a [`KeyringError`]. Every failure of sealing or opening an entry
//! is an [`EnvelopeError`]. No variant of either carries a secret byte, a
//! passphrase, any text of a recovery string, a value of an entry's header or
//! its raw bytes, and the errors of the dependencies are mapped to a variant
//! without keeping their source: a decoding error of the encoding library can
//! quote a character of the string it refused, and an error is allowed to reach
//! a log.
//!
//! # Flow
//!
//! ```text
//! dependency error (argon2, aead, bech32, zstd, serde_json, random source)
//!        |  mapped, source dropped
//!        v
//! KeyringError   { variant, name of the part } --> caller (report, exit code)
//! EnvelopeError  { variant, name of the part } --> caller
//!
//! KeyringError from the keyring, inside sealing or opening
//!        |  UnknownGeneration stays, anything else becomes Primitive
//!        v
//! EnvelopeError
//! ```
//!
//! # Invariants
//!
//! - A variant names what failed, with a [`KdfParam`], a [`VersionField`], a
//!   [`KeyringPart`], an [`EntryField`], a [`PayloadPart`] or an
//!   [`EnvelopeField`], and never what the value was. The one value an error
//!   holds is the generation label of [`EnvelopeError::UnknownGeneration`] and
//!   [`KeyringError::UnknownGeneration`], which is public: it is written in
//!   the envelope.
//! - Any failure of the authenticated decryption is one variant,
//!   [`EnvelopeError::Open`], whatever was changed, so opening gives no
//!   oracle. Only what happens after an authentic open, the checks of the
//!   content against the fields of the envelope, names a field.
//! - A wrong passphrase and a damaged protected file are one variant,
//!   [`KeyringError::Unlock`], because the authenticated encryption cannot tell
//!   them apart and a second variant would hand an attacker an oracle.
//! - The enum is `non_exhaustive`: match the variants you handle and keep a
//!   catch-all.
//!
//! # Errors
//!
//! ## `KeyringError`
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
//!
//! ## `EnvelopeError`
//!
//! - [`EnvelopeError::Random`]: the [`RandomSource`](crate::RandomSource)
//!   failed while the nonce was drawn. Nothing was sealed. Retry; a source that
//!   keeps failing is broken.
//! - [`EnvelopeError::Primitive`]: an audited primitive or the compressor
//!   refused its input, or a derivation failed for a reason other than an
//!   unknown generation. This should not happen with the lengths this crate
//!   uses; report it.
//! - [`EnvelopeError::UnknownGeneration`]: the keyring holds no key of the
//!   generation the envelope was sealed under. Open it with the keyring that
//!   has it.
//! - [`EnvelopeError::InvalidIdentifier`]: a raw session, stream or slot
//!   identifier (or a parent session identifier) is empty or holds a zero
//!   byte, and `what` says which. The identifiers are joined with zero bytes
//!   to make the entry identifier, so such a value would make that input
//!   ambiguous. Give the identifier a value the harness actually wrote, or
//!   skip the entry.
//! - [`EnvelopeError::TooLarge`]: on sealing, the raw bytes are longer than a
//!   raw size can say (`Raw`), or the header's text is longer than the header
//!   limit (`Header`; the crate doc's "Flow" gives it). Split or skip the
//!   entry, or shorten the host, profile or workspace hint.
//! - [`EnvelopeError::Open`]: the envelope did not open. The keyring is of
//!   another vault, or it lacks the right key, or a field the associated data
//!   binds, the nonce or the ciphertext was changed, or the envelope was moved
//!   to another row. The cause cannot be told apart, by design; check the
//!   keyring first, then restore the row from a copy.
//! - [`EnvelopeError::Malformed`]: the envelope opened, and its content is not
//!   a payload this crate wrote. `what` says where: the length prefix is cut
//!   short or runs past the end or past the header limit (`Length`), the header
//!   is not the JSON of the format or holds a value out of its range
//!   (`Header`), the version is not 1 (`Version`), or the compressed data is not
//!   valid zstd or would decompress to more than the raw size says
//!   (`Compressed`). The writer was not this crate, or a store changed the raw
//!   size of the envelope to a smaller number; take the row again.
//! - [`EnvelopeError::Mismatch`]: the envelope opened, and its content
//!   disagrees with the field `what` that the envelope shows. The associated
//!   data does not hold that field, or it is computed from the content: a
//!   store changed it, or a writer holding the keys wrote inconsistent fields.
//!   Treat the row as damaged.

use std::fmt;

use sesslog_core::domain::KeyGeneration;

use crate::keyring::MAX_GENERATIONS;
use crate::random::RandomError;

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

/// Which identifier of an entry was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryField {
    /// The raw session identifier.
    Session,
    /// The raw stream identifier.
    Stream,
    /// The raw identifier of the parent session.
    ParentSession,
    /// The raw slot identifier.
    Slot,
}

impl fmt::Display for EntryField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Session => "session identifier",
            Self::Stream => "stream identifier",
            Self::ParentSession => "parent session identifier",
            Self::Slot => "slot identifier",
        })
    }
}

/// Which part of an inner payload an error points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PayloadPart {
    /// The raw bytes of the entry.
    Raw,
    /// The header: the JSON text that carries what the store must not see.
    Header,
    /// The length prefix of the header.
    Length,
    /// The version field of the header.
    Version,
    /// The compressed data.
    Compressed,
}

impl fmt::Display for PayloadPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Raw => "raw bytes",
            Self::Header => "header",
            Self::Length => "header length",
            Self::Version => "header version",
            Self::Compressed => "compressed data",
        })
    }
}

/// Which field of an envelope the content of an opened envelope disagreed
/// with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnvelopeField {
    /// The source.
    Source,
    /// The raw size.
    RawSize,
    /// The entry identifier.
    EntryId,
    /// The session key.
    SessionKey,
    /// The stream key.
    StreamKey,
    /// The slot key.
    SlotKey,
    /// The source version.
    SourceVersion,
    /// The event time.
    EventTime,
    /// The time the entry was observed.
    ObservedAt,
}

impl fmt::Display for EnvelopeField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Source => "source",
            Self::RawSize => "raw size",
            Self::EntryId => "entry identifier",
            Self::SessionKey => "session key",
            Self::StreamKey => "stream key",
            Self::SlotKey => "slot key",
            Self::SourceVersion => "source version",
            Self::EventTime => "event time",
            Self::ObservedAt => "observed time",
        })
    }
}

/// An entry could not be sealed, or an envelope could not be opened.
///
/// The module doc of [`error`](crate::error) says what each variant means and
/// how to fix it. No variant holds key material, plaintext or the identifier
/// of an entry; [`EnvelopeError::UnknownGeneration`] holds the public
/// generation label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// The random source failed.
    #[error("the random source failed")]
    Random,
    /// An audited primitive or the compressor refused its input.
    #[error("a cryptographic primitive refused its input")]
    Primitive,
    /// The keyring holds no key of the generation the envelope names.
    #[error("the keyring holds no key of generation {0}")]
    UnknownGeneration(KeyGeneration),
    /// An identifier of the entry is empty or holds a zero byte.
    #[error("the {what} is empty or holds a zero byte")]
    InvalidIdentifier {
        /// The identifier.
        what: EntryField,
    },
    /// A part of the entry is larger than the format allows.
    #[error("the {what} is too large")]
    TooLarge {
        /// The part.
        what: PayloadPart,
    },
    /// The envelope did not open.
    #[error("the envelope could not be opened: wrong keyring, or the envelope was changed")]
    Open,
    /// The envelope opened and its content is not a payload of this format.
    #[error("malformed payload: {what}")]
    Malformed {
        /// The part that is malformed.
        what: PayloadPart,
    },
    /// The envelope opened and its content disagrees with a field it shows.
    #[error("the content disagrees with the envelope: {what}")]
    Mismatch {
        /// The field.
        what: EnvelopeField,
    },
}

impl From<RandomError> for EnvelopeError {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

/// The one mapping of a keyring's error into sealing and opening: an unknown
/// generation stays one, and anything else becomes [`EnvelopeError::Primitive`].
pub(crate) fn keyring_error(error: KeyringError) -> EnvelopeError {
    match error {
        KeyringError::UnknownGeneration(generation) => EnvelopeError::UnknownGeneration(generation),
        _ => EnvelopeError::Primitive,
    }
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

    fn every_envelope_error() -> Vec<EnvelopeError> {
        let mut all = vec![
            EnvelopeError::Random,
            EnvelopeError::Primitive,
            EnvelopeError::UnknownGeneration(KeyGeneration::new(NonZeroU32::MIN)),
            EnvelopeError::Open,
        ];
        for what in [
            EntryField::Session,
            EntryField::Stream,
            EntryField::ParentSession,
            EntryField::Slot,
        ] {
            all.push(EnvelopeError::InvalidIdentifier { what });
        }
        for what in [
            PayloadPart::Raw,
            PayloadPart::Header,
            PayloadPart::Length,
            PayloadPart::Version,
            PayloadPart::Compressed,
        ] {
            all.push(EnvelopeError::TooLarge { what });
            all.push(EnvelopeError::Malformed { what });
        }
        for what in [
            EnvelopeField::Source,
            EnvelopeField::RawSize,
            EnvelopeField::EntryId,
            EnvelopeField::SessionKey,
            EnvelopeField::StreamKey,
            EnvelopeField::SlotKey,
            EnvelopeField::SourceVersion,
            EnvelopeField::EventTime,
            EnvelopeField::ObservedAt,
        ] {
            all.push(EnvelopeError::Mismatch { what });
        }
        all
    }

    #[test]
    fn every_envelope_error_has_a_distinct_message() {
        let mut messages: Vec<String> = every_envelope_error()
            .iter()
            .map(ToString::to_string)
            .collect();
        let total = messages.len();
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), total);
    }

    #[test]
    fn envelope_messages_are_written_out() {
        assert_eq!(
            EnvelopeError::InvalidIdentifier {
                what: EntryField::ParentSession,
            }
            .to_string(),
            "the parent session identifier is empty or holds a zero byte"
        );
        assert_eq!(
            EnvelopeError::Mismatch {
                what: EnvelopeField::ObservedAt,
            }
            .to_string(),
            "the content disagrees with the envelope: observed time"
        );
        assert_eq!(
            EnvelopeError::UnknownGeneration(KeyGeneration::new(NonZeroU32::MIN)).to_string(),
            "the keyring holds no key of generation k1"
        );
    }

    #[test]
    fn debug_of_an_envelope_error_carries_names_and_no_value() {
        assert_eq!(format!("{:?}", EnvelopeError::Open), "Open");
        assert_eq!(
            format!(
                "{:?}",
                EnvelopeError::Malformed {
                    what: PayloadPart::Compressed,
                }
            ),
            "Malformed { what: Compressed }"
        );
        assert_eq!(
            format!(
                "{:?}",
                EnvelopeError::Mismatch {
                    what: EnvelopeField::EntryId,
                }
            ),
            "Mismatch { what: EntryId }"
        );
        assert_eq!(
            format!(
                "{:?}",
                EnvelopeError::UnknownGeneration(KeyGeneration::new(NonZeroU32::MIN))
            ),
            "UnknownGeneration(KeyGeneration(1))"
        );
    }

    #[test]
    fn a_random_error_maps_to_the_random_variant() {
        assert_eq!(EnvelopeError::from(RandomError), EnvelopeError::Random);
    }

    #[test]
    fn a_keyring_error_keeps_an_unknown_generation_and_makes_the_rest_primitive() {
        let generation = KeyGeneration::new(NonZeroU32::MIN);
        assert_eq!(
            keyring_error(KeyringError::UnknownGeneration(generation)),
            EnvelopeError::UnknownGeneration(generation)
        );
        for other in [
            KeyringError::Random,
            KeyringError::Primitive,
            KeyringError::TooManyGenerations,
            KeyringError::Unlock,
        ] {
            assert_eq!(keyring_error(other), EnvelopeError::Primitive);
        }
    }
}
