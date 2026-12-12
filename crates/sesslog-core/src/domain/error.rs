//! The one error type of the domain, and the names of the values it checks.

use std::fmt;

/// Which kind of value a check was made on.
///
/// A caller that turns an error into a report (a server naming the field of a
/// bad request, a decoder naming the part of a record) matches on this enum
/// and not on message text, so a reworded message breaks no one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueKind {
    /// An entry identifier.
    EntryId,
    /// A session key.
    SessionKey,
    /// A stream key.
    StreamKey,
    /// A slot key.
    SlotKey,
    /// An AEAD nonce.
    Nonce,
    /// A vault identifier.
    VaultId,
    /// A source (the harness an entry came from).
    Source,
    /// A source version.
    SourceVersion,
    /// A schema version of the envelope.
    SchemaVersion,
    /// A codec.
    Codec,
    /// A cipher.
    Cipher,
    /// A key generation.
    KeyGeneration,
    /// A timestamp.
    Timestamp,
    /// An ingest sequence.
    IngestSeq,
    /// A raw size.
    RawSize,
}

impl ValueKind {
    /// The name of the kind, which is the name of its type.
    const fn name(self) -> &'static str {
        match self {
            Self::EntryId => "EntryId",
            Self::SessionKey => "SessionKey",
            Self::StreamKey => "StreamKey",
            Self::SlotKey => "SlotKey",
            Self::Nonce => "Nonce",
            Self::VaultId => "VaultId",
            Self::Source => "Source",
            Self::SourceVersion => "SourceVersion",
            Self::SchemaVersion => "SchemaVersion",
            Self::Codec => "Codec",
            Self::Cipher => "Cipher",
            Self::KeyGeneration => "KeyGeneration",
            Self::Timestamp => "Timestamp",
            Self::IngestSeq => "IngestSeq",
            Self::RawSize => "RawSize",
        }
    }
}

impl fmt::Display for ValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A value was refused by the check of its type.
///
/// One enum for the whole domain, so a caller handles a failed check in one
/// place; each variant names the check and `what` names the kind of value. The
/// module doc of [`domain`](crate::domain) says what each variant means and how
/// to fix it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    /// A fixed-length value was given the wrong number of bytes.
    #[error("{what} must be {expected} bytes, got {actual}")]
    Length {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The length the kind has.
        expected: usize,
        /// The length that was given.
        actual: usize,
    },
    /// A number names no schema version, codec or cipher.
    ///
    /// A negative number or one above `u16::MAX` is an unknown number like any
    /// other, so the reader of a stored or sent integer passes it as it is.
    #[error("{what} has no code {code}")]
    UnknownCode {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The number that was given.
        code: i64,
    },
    /// A name is not in a closed set of names.
    #[error("{what} has no name {name:?}")]
    UnknownName {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The text that was given.
        name: String,
    },
    /// A text does not have the form its kind is written in.
    #[error("{what} is malformed: {input:?}")]
    Malformed {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The text that was given.
        input: String,
    },
    /// A value that must have content was empty.
    #[error("{what} must not be empty")]
    Empty {
        /// The kind of value that was being built.
        what: ValueKind,
    },
    /// A signed number lies outside the range of its kind.
    #[error("{what} is out of range: {value}")]
    OutOfRange {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The number that was given.
        value: i64,
    },
    /// A non-negative number is above the largest its kind holds.
    ///
    /// It carries a `u64` so that a length is reported as it was and is not
    /// squeezed into an `i64` first.
    #[error("{what} is too large: {value}")]
    TooLarge {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The number that was given.
        value: u64,
    },
}
