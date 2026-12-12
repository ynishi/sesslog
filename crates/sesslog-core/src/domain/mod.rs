//! The envelope, the identifiers and the cursors, in the project's own words.
//!
//! Pure: nothing here touches the file system, a process, the environment, the
//! network, the clock or a random source. A value that comes from outside
//! (an identifier computed under a key, the time an entry was observed) is
//! passed in by the caller.
//! A value with rules is a type, not a `String` or a byte vector: an enum for a
//! closed set, a newtype that checks its input for anything else.
//!
//! # Flow
//!
//! A value from outside becomes a checked type at one constructor, and the
//! checked types are put together without further checks. The fields of an
//! envelope are listed on [`EnvelopeParts`].
//!
//! ```text
//! bytes, text, integer --> constructor --------> checked type
//! (record, request,        TryFrom, FromStr,     (EntryId, Source,
//!  harness, caller)        from_code, new        Timestamp, ...)
//!                               |                     |
//!                               | refuses             v
//!                               v              EnvelopeParts
//!                          DomainError           |       ^
//!                                       new      v       | into_parts
//!                                             Envelope --+
//!
//! last entry a scan returned --> SessionCursor::new --> SessionCursor
//!                                RangeCursor::new   --> RangeCursor
//! ```
//!
//! # Invariants
//!
//! - An identifier has a fixed length, and its type checks it: an entry
//!   identifier is 32 bytes; a session, stream or slot key is 16; a nonce is 24;
//!   a vault identifier is 16.
//! - A closed set is an enum: source, schema version, codec and cipher. An
//!   unknown name or number is refused.
//! - A number with a range is checked by its type: a timestamp (the years that
//!   RFC 3339 writes with four digits), an ingest sequence (at least 1), a raw
//!   size (fits a signed 32-bit integer) and a key generation (at least 1).
//! - A value that breaks a rule cannot be built. A constructor returns an
//!   error, and no public field bypasses a rule.
//! - The sealed payload of an envelope is opaque. Nothing here parses it,
//!   changes it or needs a key.
//! - An envelope is never altered after it is built: see [`Envelope`].
//! - A cursor is a value of its own type. A session cursor and a range cursor
//!   cannot be passed for each other.
//!
//! # Errors
//!
//! Every failed check is a [`DomainError`], and its `what` is a [`ValueKind`],
//! so a caller reports which value failed without reading a message. The enum
//! is `non_exhaustive`: match the variants you handle and keep a catch-all.
//!
//! - [`DomainError::Length`]: a byte slice does not have the length its
//!   identifier has. The value came from the wrong place or was cut or padded;
//!   check what the bytes are and that they arrived whole.
//! - [`DomainError::UnknownCode`]: a number is not the code of any schema
//!   version, codec or cipher. The record was written by a newer writer or is
//!   damaged; read it with a newer reader or repair the record.
//! - [`DomainError::UnknownName`]: a text is not the name of a source. The
//!   match is exact, case included; write the canonical name given by
//!   [`Source::as_str`].
//! - [`DomainError::Malformed`]: a text is not in the form its kind is written
//!   in: a key generation label (`k1`, with no leading zero and no sign) or a
//!   vault identifier (a hyphenated UUID). Write the one form.
//! - [`DomainError::Empty`]: a source version read from a stored or sent
//!   record is empty. Such a record is broken; "no version" is an absent field.
//!   A collector that reads an empty version from a harness takes it as none
//!   with [`SourceVersion::from_harness`].
//! - [`DomainError::OutOfRange`]: a signed number is outside the range of its
//!   kind: a timestamp outside [`Timestamp::MIN`]..=[`Timestamp::MAX`], an
//!   ingest sequence below 1. For these two, check the unit (microseconds) and
//!   the sign of what was read. A raw size takes this variant too, below.
//! - [`DomainError::TooLarge`]: a raw entry whose length (`usize`) is above
//!   `i32::MAX`. It carries the length as it was. The sealing side splits the
//!   entry or does not send it.
//!
//! The two refusals of a raw size sit side by side because the entry decides
//! which one comes: a length (`usize`) above the range is `TooLarge`, and a
//! stored or sent integer (`i64`) that is negative or above `i32::MAX` is
//! `OutOfRange`. A caller that does not care which entry it came through
//! matches both in one arm:
//!
//! ```text
//! OutOfRange { what: ValueKind::RawSize, .. }
//!     | TooLarge { what: ValueKind::RawSize, .. }
//! ```
//!
//! The fix differs by side. On the reading side the record is corrupt or was
//! written by something that does not keep this rule, so the record is refused
//! and reported, not repaired. On the sealing side see `TooLarge` above.

mod cursor;
mod envelope;
mod error;
mod ids;
mod seal;
mod sequence;
mod source;
mod time;

pub use cursor::{RangeCursor, SessionCursor};
pub use envelope::{Ciphertext, Envelope, EnvelopeParts};
pub use error::{DomainError, ValueKind};
pub use ids::{EntryId, Nonce, SessionKey, SlotKey, StreamKey, VaultId};
pub use seal::{Cipher, Codec, KeyGeneration, SchemaVersion};
pub use sequence::{IngestSeq, RawSize, Sequence};
pub use source::{Source, SourceVersion};
pub use time::Timestamp;
