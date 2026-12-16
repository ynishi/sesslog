//! The entry, its labels and the cursors, in the project's own words.
//!
//! Pure: nothing here touches the file system, a process, the environment, the
//! network, the clock or a random source. A value that comes from outside (the
//! time an entry was observed) is passed in by the caller.
//! A value with rules is a type, not a `String` or a byte vector: an enum for a
//! closed set, a newtype that checks its input for anything else.
//!
//! # Flow
//!
//! A value from outside becomes a checked type at one constructor, and the
//! checked types are put together without further checks. The fields of an
//! entry are listed on [`EntryParts`]; the entry identifier is not one of them,
//! it is computed from them by [`EntryId::of`].
//!
//! ```text
//! bytes, text, integer --> constructor --------> checked type
//! (record, request,        TryFrom, FromStr,     (Host, SessionId, Raw, Source,
//!  harness, caller)        from_code, new        Timestamp, ...)
//!                               |                     |
//!                               | refuses             v
//!                               v              EntryParts
//!                          DomainError           |       ^
//!                                       new      v       | into_parts
//!                                             Entry ----+
//!                                               |
//!                                               +--> EntryId::of(source, session,
//!                                                        stream, slot, raw)
//!
//! last entry a scan returned --> SessionCursor::new --> SessionCursor
//!                                RangeCursor::new   --> RangeCursor
//! last entry a search returned -> SearchCursor::new --> SearchCursor
//!                                 TimeCursor::new   --> TimeCursor    (a search by time)
//!
//! text "name=value" --> Tag::from_str --> Tag ──> Tags (one origin) / TagFilter (a search)
//! rules of a harness (infra::derive) --> Derived { tags, clues }
//!                                          │ clues placed at a Position
//!                                          ▼
//!                                    SessionFacts::add / merge ──> SessionFacts::tags
//! ```
//!
//! Tags are not part of an entry: they are kept beside it, and the module doc
//! of `tag` ([`Tags`]) says what they are and which function makes each
//! judgement; the doc of [`SessionFacts`] says how a session's tags are folded.
//!
//! # Invariants
//!
//! - A text label (host, profile, session, stream, slot, workspace hint) is not
//!   empty, holds no NUL character and is at most 512 bytes (the workspace hint
//!   4096). The session, the stream and the slot are joined by a NUL byte in the
//!   entry identifier, which is why none of them may hold one.
//! - An identifier has a fixed length, and its type checks it: an entry
//!   identifier is 32 bytes and a vault identifier is 16.
//! - The entry identifier is the SHA-256 of the source, the session, the
//!   stream, the slot and the raw bytes, and of nothing else. [`Entry::new`]
//!   computes it, so an entry whose identifier disagrees with its content
//!   cannot exist.
//! - A closed set is an enum: source and schema version. An unknown name or
//!   number is refused.
//! - A number with a range is checked by its type: a timestamp (the years that
//!   RFC 3339 writes with four digits), an ingest sequence (at least 1) and a
//!   raw size (fits a signed 32-bit integer).
//! - A value that breaks a rule cannot be built. A constructor returns an
//!   error, and no public field bypasses a rule.
//! - The raw bytes of an entry are kept as the harness wrote them. Nothing here
//!   parses, trims or re-encodes them.
//! - An entry is never altered after it is built: see [`Entry`].
//! - A cursor is a value of its own type. A session cursor, a range cursor and a
//!   search cursor cannot be passed for each other.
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
//!   version. The record was written by a newer writer or is damaged; read it
//!   with a newer reader or repair the record.
//! - [`DomainError::UnknownName`]: a text is not the name of a source. The
//!   match is exact, case included; write the canonical name given by
//!   [`Source::as_str`].
//! - [`DomainError::Malformed`]: a text is not in the form its kind is written
//!   in: a vault identifier (a hyphenated UUID), a tag name (lower case letters,
//!   digits, `-`, `_`, `.`, from a letter), a tag (`name=value`) or the rules
//!   of a tag (`<source>/<version>`). Write the one form. A store that reads
//!   back tags or the facts of a session ([`ValueKind::SessionFacts`]) that are
//!   not in the form it wrote reports this too: what it holds is damaged.
//! - [`DomainError::Empty`]: a label, a search text, a tag name or value, or a
//!   stored source version is empty. "No value" is an absent field, an `Option`, never an empty text.
//!   A collector that reads an empty version from a harness takes it as none
//!   with [`SourceVersion::from_harness`].
//! - [`DomainError::TooLong`]: a label or a source version is longer than its
//!   kind allows, counted in bytes. It carries the length and the limit. Cut
//!   the text, or send a shorter one. A collector that reads a session, a stream
//!   or a slot from a harness uses `from_harness` of that type, which labels a
//!   long text by its hash instead of refusing it.
//! - [`DomainError::ContainsNul`]: a label, a source version or a search text
//!   holds a NUL character, at the byte offset it carries. Remove it where the
//!   text is read.
//! - [`DomainError::Mismatch`]: a value that must agree with other content does
//!   not. A stored entry identifier that is not the identifier of the entry it
//!   was stored with is this; the store is damaged.
//! - [`DomainError::OutOfRange`]: a signed number is outside the range of its
//!   kind: a timestamp outside [`Timestamp::MIN`]..=[`Timestamp::MAX`], an
//!   ingest sequence below 1. For these two, check the unit (microseconds) and
//!   the sign of what was read. A raw size takes this variant too, below.
//! - [`DomainError::TooLarge`]: a raw entry whose length (`usize`) is above
//!   `i32::MAX`. It carries the length as it was. The collector splits the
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
//! and reported, not repaired. On the sending side see `TooLarge` above.

mod cursor;
mod entry;
mod error;
mod ids;
mod raw;
mod schema;
mod sequence;
mod session;
mod source;
mod tag;
mod text;
mod time;

pub use cursor::{RangeCursor, SearchCursor, SessionCursor, TimeCursor};
pub use entry::{Entry, EntryParts};
pub use error::{DomainError, ValueKind};
pub use ids::{EntryId, VaultId};
pub use raw::Raw;
pub use schema::SchemaVersion;
pub use sequence::{IngestSeq, RawSize, Sequence};
pub use session::{
    Derived, Placed, Position, SessionClues, SessionFacts, SessionFactsParts, StreamKind,
    TitleClue, TitleSource,
};
pub use source::{Source, SourceVersion};
pub use tag::{
    Driver, Layer, Rules, Speaker, Tag, TagFilter, TagName, TagOrigin, TagValue, Tags, failed_value,
};
pub use text::{Host, LABEL_MAX_LEN, Profile, SessionId, SlotId, StreamId, WorkspaceHint};
pub use time::Timestamp;

pub(crate) use text::check_label;
