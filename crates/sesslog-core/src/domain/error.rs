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
    /// A vault identifier.
    VaultId,
    /// A source (the harness an entry came from).
    Source,
    /// A source version.
    SourceVersion,
    /// A schema version of the entry.
    SchemaVersion,
    /// A host (the machine an entry was read on).
    Host,
    /// A profile (the account or profile on the harness).
    Profile,
    /// A session identifier.
    SessionId,
    /// A stream identifier.
    StreamId,
    /// A slot identifier.
    SlotId,
    /// A workspace hint.
    WorkspaceHint,
    /// The text of a search.
    SearchText,
    /// The name of a tag.
    TagName,
    /// The value of a tag.
    TagValue,
    /// A tag written `name=value`.
    Tag,
    /// The rules that derived a tag, written `<source>/<version>`.
    Rules,
    /// The facts a session's tags are folded from, as a store keeps them.
    SessionFacts,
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
            Self::VaultId => "VaultId",
            Self::Source => "Source",
            Self::SourceVersion => "SourceVersion",
            Self::SchemaVersion => "SchemaVersion",
            Self::Host => "Host",
            Self::Profile => "Profile",
            Self::SessionId => "SessionId",
            Self::StreamId => "StreamId",
            Self::SlotId => "SlotId",
            Self::WorkspaceHint => "WorkspaceHint",
            Self::SearchText => "SearchText",
            Self::TagName => "TagName",
            Self::TagValue => "TagValue",
            Self::Tag => "Tag",
            Self::Rules => "Rules",
            Self::SessionFacts => "SessionFacts",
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
    /// A number names no schema version.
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
    /// A text is longer than its kind allows.
    #[error("{what} is {len} bytes, more than the {max} it may have")]
    TooLong {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The length of the text that was given, in bytes.
        len: usize,
        /// The most bytes the kind holds.
        max: usize,
    },
    /// A text holds a NUL character, which its kind does not allow.
    ///
    /// It carries the byte offset of the first one and not the text, which may
    /// be long.
    #[error("{what} holds a NUL character at byte {offset}")]
    ContainsNul {
        /// The kind of value that was being built.
        what: ValueKind,
        /// The byte offset of the first NUL character.
        offset: usize,
    },
    /// A value that must agree with other content does not: an entry
    /// identifier that is not the identifier of the content it names.
    #[error("{what} does not agree with the content it names")]
    Mismatch {
        /// The kind of value that disagrees.
        what: ValueKind,
    },
}
