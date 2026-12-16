//! The canonical stream format, `sesslog-stream-v1`: entries as JSON Lines in a
//! request, a response or an export file.
//!
//! Entries cross three boundaries: a request body, a response body and a file
//! of exported entries. One format serves all three, so an export of one store
//! can be imported into another and the two sides of a request agree without
//! each choosing an encoding. A [`StreamWriter`] writes it and a
//! [`StreamReader`] reads it. An entry is carried as it is, in plain form: the
//! fields that say where it came from, and the raw bytes as the harness wrote
//! them.
//!
//! The format is a boundary of the core. Its serde types and the mappers to the
//! domain are private to this module, and the domain derives no serde:
//! `arch-lint.toml` keeps `serde`, `serde_json` and `base64` out of `domain`
//! and `app`.
//!
//! # Format
//!
//! The stream is UTF-8 text. Every line ends with `\n`, the last one too; there
//! is no byte order mark, no blank line and no `\r`. A line is one JSON object.
//! A stream is a header, records, and a footer:
//!
//! ```text
//! {"sesslog_stream":1,"vault_id":"<uuid>"}
//! {"entry_id":"...", ...}
//! {"entry_id":"...", ...}
//! {"sesslog_stream_end":1,"count":2}
//! ```
//!
//! **The header** is line 1. `sesslog_stream` is the version of the format,
//! apart from the version of the crate: [`STREAM_VERSION`]. A reader refuses any
//! other number. `vault_id` is written in the domain's one text for a vault, the
//! lower-case hyphenated UUID, and read as
//! [`VaultId::from_str`](crate::domain::VaultId) reads it.
//!
//! **A record** carries every field of an [`Entry`](crate::domain::Entry) and,
//! when a store has numbered it, its ingest sequence and time of ingest. The
//! writer writes the keys in this order:
//!
//! | key | holds | written as |
//! |---|---|---|
//! | `entry_id` | the entry identifier, 32 bytes | base64url |
//! | `schema_ver` | the schema version's code | JSON integer |
//! | `source` | the harness | its canonical name, e.g. `claude-code` |
//! | `source_version` | the version the harness wrote | text, or `null` |
//! | `host` | the machine the entry was read on | text |
//! | `profile` | the account or profile on the harness | text, or `null` |
//! | `session` | what the harness calls the session | text |
//! | `parent_session` | the session this one started from | text, or `null` |
//! | `stream` | the stream within the session | text |
//! | `slot` | the slot within the stream | text |
//! | `seq` | the harness's position | JSON integer, may be negative |
//! | `workspace_hint` | a hint at the workspace | text, or `null` |
//! | `source_updated_at` | when the source last updated the entry | time, or `null` |
//! | `event_time` | when the event happened | time, or `null` |
//! | `observed_at` | when the collector observed it | time |
//! | `raw` | the raw bytes, when they are valid UTF-8 | JSON string |
//! | `raw_b64` | the raw bytes, when they are not | base64url |
//! | `ingest_seq` | the number the store gave the entry | JSON integer, or `null` |
//! | `ingested_at` | when the store took the entry in | time, or `null` |
//!
//! - **Raw** is carried by exactly one of `raw` and `raw_b64`, and the other key
//!   is not written. The bytes of a harness's log line are almost always text,
//!   and then `raw` holds them as the JSON string they are, so a reader of the
//!   stream, or a tool that reads JSON, sees the line. Bytes that are not valid
//!   UTF-8 go in `raw_b64`. The reader refuses a record with both keys, with
//!   neither, with a `null` in either, and with `raw_b64` for bytes that are
//!   valid UTF-8, so the bytes have one text. A NUL character is valid UTF-8
//!   and is written in `raw` as `\u0000`.
//! - **Text** fields (the labels, `source_version`, `raw`) are JSON strings with
//!   the escapes JSON has. The labels are checked by the types of the domain
//!   when they are read: not empty, no NUL character, at most 512 bytes (the
//!   workspace hint 4096).
//! - **The entry identifier** is recomputed by the reader from the entry the
//!   record holds ([`EntryId::of`](crate::domain::EntryId::of)) and compared
//!   with `entry_id`. A record whose `entry_id` is another is refused, so an
//!   entry read from a stream is one whose identifier is its own.
//! - **Binary** fields (`entry_id`, `raw_b64`) are base64url without padding
//!   (RFC 4648, section 5), so a byte string has one text. The reader refuses
//!   padding, the characters of the standard alphabet, a length no encoding has
//!   and trailing bits that are not zero. An identifier of the wrong length is
//!   refused by its domain type.
//! - **Numbers** (`schema_ver`, `seq`, `ingest_seq`) are JSON integers, read as
//!   `i64` and passed to the constructors of the domain, which decide the range.
//!   A float is refused, even one with no fraction part. The size of the raw
//!   bytes is not a field: it is their length.
//! - **Times** are RFC 3339 in UTC in exactly one form,
//!   `YYYY-MM-DDTHH:MM:SS.ffffffZ`: six fraction digits, an upper-case `T` and
//!   `Z`, 27 bytes. The reader accepts that form only: no other offset, no other
//!   number of digits, no leap second, no date that does not exist. A time is
//!   carried to the microsecond over the whole range of
//!   [`Timestamp`], the years 0001 to 9999, and the
//!   order of the texts is the order of the times.
//! - **A missing value** is `null`, and its key is present: every key of an
//!   entry is required on input, but `raw` and `raw_b64`, of which one is.
//! - **The ingest keys** are written from a
//!   [`StoredEntry`](crate::app::StoredEntry) and are `null` when the writer is
//!   given an entry no store has numbered, such as a request body. On input
//!   they are ignored by [`StreamReader::next_record`], whatever JSON they hold,
//!   and may be absent: the store that takes a record numbers it itself, so an
//!   import reads an export of any store. They are required by
//!   [`StreamReader::next_stored`], which reads the answer of a store: both
//!   present and not `null`, the first a positive integer and the second a time
//!   in the one form below, or the record is
//!   [`StreamError::NotStored`] or a [`StreamError::Field`] naming the key. A
//!   caller reads a whole stream with one of the two entries.
//! - **Unknown keys and duplicate keys** are refused. A string with a JSON
//!   escape in a base64, time, source or entry identifier field is refused,
//!   since no canonical value needs one.
//! - The reader does not depend on the order of the keys of a record and takes
//!   JSON whitespace between tokens, except `\r`, which is refused wherever it
//!   is; the writer writes the order above and no whitespace. The whole line is
//!   checked to be UTF-8, the values the reader skips included.
//!
//! **The footer** is the last line. Its number is the format version again,
//! [`STREAM_VERSION`], written from the same constant, and a reader refuses
//! another as an unknown version. `count` is the number of records.
//!
//! **Order.** The writer writes records in the order it is given them and the
//! reader yields them in file order. An export written from a scan in ingest
//! order is therefore in ingest order, and an import that stores records as they
//! are read keeps the order of the revisions of a slot. Driving a scan into a
//! writer, or a reader into [`Store::put_batch`](crate::app::Store::put_batch),
//! is a procedure over a store and is not part of the format; the format keeps
//! the order it is given.
//!
//! # Texts outside a stream
//!
//! A service that carries a byte string or a time outside a stream, in a path, a
//! query, a JSON answer or a token, uses the format's texts and does not write
//! them again. [`binary_to_text`] and [`binary_from_text`] are the one text of
//! a binary field, [`time_to_text`] and [`time_from_text`] the one form of a
//! time, both as the Format section above states them. They are the functions
//! the writer and the reader use, so a text is accepted here exactly when a
//! record would accept it, and [`FieldError::Base64`] or [`FieldError::Time`]
//! says which rule it breaks. They check no length: the domain type a caller
//! builds from the bytes does.
//!
//! # Flow
//!
//! ```text
//! write:  new ──────────> header
//!         write_stored ─┐
//!         write_entry  ─┴> record ──> count its line (nothing written)
//!                                       │ over MAX_LINE_LEN ──> LineTooLong,
//!                                       │                      nothing written
//!                                       ▼
//!                                  serialise into the inner writer, then "\n"
//!         finish ───────> footer (count) ──> flush ──> the inner writer
//!
//! read:   new ──────────> header line ──> probe the version key ──> strict header
//!                                                                      │
//!                                                                      ▼ vault_id
//!         next_record / next_stored
//!                     ──> one line, at most MAX_LINE_LEN + "\n" read
//!                              │
//!                              ▼
//!                    probe: has the footer's key?
//!                       │ no                       │ yes
//!                       ▼                          ▼
//!                 strict record               strict footer ──> count equals the
//!                       │                                       records read?
//!                       ▼                                          │ yes
//!                 mapper: labels, times,                           ▼
//!                 raw, domain constructors,                  end of input?
//!                 the entry identifier                             │ yes
//!                       │                                          ▼
//!                       ▼                                        Ok(None)
//!                 Ok(Some(entry))
//!                 (next_stored: also the two ingest keys,
//!                  required, as a StoredEntry)
//! ```
//!
//! # Invariants
//!
//! - A stream is whole when, and only when, it has a header, records, and a
//!   footer whose count is the number of records, followed by the end of the
//!   input. [`StreamReader::next_record`] returns `Ok(None)` after exactly that,
//!   and then returns it again; nothing else gives `None`. After any error
//!   every later call returns [`StreamError::Failed`].
//! - A writer that is dropped without [`StreamWriter::finish`], or that failed,
//!   leaves no footer, so a reader refuses what it wrote as cut short.
//! - A value has one text. A binary field and a time are accepted in the one
//!   form the writer writes, and the raw bytes in the one of two keys that fits
//!   them, so an entry that is written and read again is the same entry, to the
//!   last bit and the last microsecond.
//! - An entry read from a stream has the identifier of its content: the reader
//!   never returns an entry whose `entry_id` is not the one it computes.
//! - A line is at most [`MAX_LINE_LEN`] bytes without its `\n`. The writer
//!   refuses a longer record before it writes a byte of it, and the reader
//!   refuses a longer line without reading it whole, so a stream the writer
//!   wrote is a stream the reader reads.
//! - Reading and writing are streaming. The reader holds one line at a time and
//!   gives its buffer back after a line that made it large; the writer holds no
//!   record. Neither holds the stream.
//! - The base64 of `raw_b64` is written through a display straight into the
//!   inner writer, so no encoded copy of it is built in memory. The caller
//!   wraps a file or a socket in a [`BufWriter`](std::io::BufWriter).
//! - A record is returned before the end of the input is seen. A caller that
//!   must not act on a stream that was cut reads to `Ok(None)` before it acts,
//!   or acts in a way that repeats safely, as
//!   [`Store::put_batch`](crate::app::Store::put_batch) does: importing a cut
//!   stream again after it was completed stores the rest.
//! - Whether the vault of a stream is the vault the caller means is not decided
//!   here. [`StreamReader::vault_id`] gives it, and the caller checks it.
//!
//! # Limits
//!
//! A line is at most [`MAX_LINE_LEN`], 64 MiB, without its `\n`. The number is
//! the format's own, and a hosted service that limits the body of a request
//! takes its limit for a body of one entry from it: such a body is a header, one
//! line and a footer. [`MAX_SINGLE_RECORD_STREAM_LEN`] is the length of the
//! longest such stream the writer writes, and [`SINGLE_RECORD_FOOTER_LEN`] the
//! length of its footer line, so that a service reads both from here and
//! measures nothing.
//!
//! The fields of a record other than the raw bytes take less than 9 KiB when
//! every label and the source version (at most 512 bytes) are at their longest
//! and nothing is escaped (the keys, the identifier, the four times, the
//! largest sequence and ingest sequence), and less than 48 KiB when every
//! character of them is escaped as `\u00XX`. The raw bytes take the rest. Text
//! that holds no character JSON escapes takes its own length; a JSON line, whose
//! every quote is escaped, takes a little more; bytes that are not UTF-8 take
//! four thirds of their length, since base64 adds a third, so a raw of 47 MiB of
//! such bytes always fits and one of 48 MiB never does. An entry whose raw size
//! may be up to `i32::MAX` may therefore not fit a line. The writer refuses it
//! with [`StreamError::LineTooLong`], and whoever collects entries splits or
//! skips such an entry.
//!
//! [`line_may_pass_limit`] is the cheap side of that measure: a raw byte takes
//! at most [`RAW_LINE_FACTOR`] bytes of a line (`\u00XX` for a control
//! character; base64 takes four thirds) and the other fields at most
//! [`RECORD_REST_BOUND`], so an entry whose raw is short enough never passes the
//! limit and need not be written to be measured. A test writes records whose
//! every field is at its longest and most escaped, and a raw that is not UTF-8,
//! and checks the bound.
//!
//! # Errors
//!
//! A line number counts from 1, the header being line 1. After any error a
//! reader or writer returns [`StreamError::Failed`] to every later call, with
//! one exception: a record refused for its length by the writer writes nothing
//! and leaves the writer usable.
//!
//! - [`StreamError::Io`]: reading or writing failed. Look at the file or the
//!   connection under the stream. A writer that failed is not used again, since
//!   a line may be half written: start a new stream. A reader is started again
//!   from the beginning of the input.
//! - [`StreamError::Failed`]: an earlier call of this reader or writer failed.
//!   Deal with the first error; the value is not used again.
//! - [`StreamError::Bom`]: the input starts with a UTF-8 byte order mark, which
//!   an editor or a tool that converts text adds. Remove it, or export again.
//! - [`StreamError::LineTooLong`]: reading, a line is longer than
//!   [`MAX_LINE_LEN`]: the input is not a stream of this format or is damaged;
//!   writing, a record would be longer, so its raw bytes are over the limit
//!   above. Split or skip the entry.
//! - [`StreamError::BlankLine`]: a line is empty, as an editor may leave at the
//!   end of a file. Remove it, or export again.
//! - [`StreamError::CarriageReturn`]: a line has a `\r` in it, most often as the
//!   end of a `\r\n` line, as a transfer in text mode may make it. Get the file
//!   again as bytes, or export again.
//! - [`StreamError::NotHeader`]: the first line has no `sesslog_stream` key. The
//!   input is another file, or a stream with its header cut off.
//! - [`StreamError::Json`]: a line is not UTF-8, not one JSON object, or not of
//!   the expected shape: a key missing, unknown or repeated, a value of the
//!   wrong JSON type (a float where an integer goes, a `null` raw), or an
//!   escaped string where the format has none. The [`JsonError`] says where in
//!   the line. The line was not written by this format's writer or is damaged;
//!   export again.
//! - [`StreamError::UnknownVersion`]: the header or the footer names a format
//!   version this reader does not know, so a later writer wrote it. Read it
//!   with a later reader; a version never changes meaning.
//! - [`StreamError::Field`]: a value of the header or a record breaks the rule
//!   of its field, and `field` is the key. The [`FieldError`] says which rule:
//!   - `Base64`: not canonical unpadded base64url (padding, the standard
//!     alphabet, a length no encoding has, trailing bits).
//!   - `Time`: not a time in the one form, or a date or time that does not
//!     exist (29 February of a common year, a 60th second, year 0000).
//!   - `Domain`: the domain refused the value: a wrong length, an unknown code
//!     or source name, an empty, over-long or NUL-holding label, an empty source
//!     version, a number out of range. See
//!     [`DomainError`](crate::domain::DomainError).
//!   - `RawForm`: the raw bytes are not in exactly one of `raw` and `raw_b64`,
//!     or `raw_b64` holds bytes that are valid UTF-8; `field` is `raw` or
//!     `raw_b64`.
//!   - `EntryIdMismatch`: `entry_id` is not the identifier of the entry the
//!     record holds. It is checked after every other field, so a record that
//!     breaks another rule is reported for that rule.
//!
//!   The record is corrupt or was written by something that does not keep the
//!   format. It is refused and reported, not repaired; export again from the
//!   source.
//! - [`StreamError::NotStored`]: [`StreamReader::next_stored`] read a record
//!   whose `ingest_seq` or `ingested_at` is absent or `null`, and `field` is
//!   that key. The stream was not written from a store's entries (an export of
//!   a store has both, a request body has neither). Read it with
//!   [`StreamReader::next_record`] if the entries are all that is wanted.
//! - [`StreamError::CutShort`]: the input ended before the footer, or the
//!   footer has no final `\n`, or the input is empty. The transfer was
//!   interrupted, or the writer was dropped without `finish`. Get the stream
//!   again. Records read before it are valid; storing them again is safe.
//! - [`StreamError::CountMismatch`]: the footer's count is not the number of
//!   records read. A record was lost or added after the footer was written; get
//!   the stream again.
//! - [`StreamError::AfterFooter`]: a line follows the footer, as when two
//!   streams were joined into one file. Read each stream on its own.
//!
//! # Measurement
//!
//! The largest line is measured by hand in a release build, with the test
//! `measure_largest_line`, which writes and reads one record whose raw text is
//! the largest that fits and prints the line length and the two durations:
//!
//! ```text
//! cargo test --release -p sesslog-core -- --ignored --nocapture measure_largest_line
//! ```
//!
//! A line of this size is a cost of memory more than of time: the raw bytes
//! given to the writer, the written stream, the reader's line buffer and the
//! decoded text each take up to 64 MiB. A reader over a file holds only the last
//! two.

mod base64url;
mod dto;
mod error;
mod reader;
mod rfc3339;
mod writer;

use crate::domain::Timestamp;

pub use error::{FieldError, JsonError, StreamError};
pub use reader::StreamReader;
pub use writer::StreamWriter;

/// The version of the format that this module writes and reads, in the header
/// and again in the footer. A reader refuses any other number, so a change an
/// older reader could not read gets a new number and never a new meaning for
/// this one.
pub const STREAM_VERSION: u64 = 1;

/// The most bytes a line of a stream has, without its `\n`: 64 MiB.
///
/// It is the format's one number for the length of a line. The writer refuses a
/// record whose line would be longer and the reader refuses a longer line, so a
/// stream the writer wrote is one the reader reads. The raw bytes of an entry
/// take less than that: what the other fields take, the escapes of a text, or
/// the third that base64 adds to bytes that are not UTF-8.
pub const MAX_LINE_LEN: usize = 64 * 1024 * 1024;

/// The most bytes of a record line one byte of the raw takes: six, a control
/// character written as `\u00XX`. A byte of text otherwise takes one or two,
/// and bytes that are not UTF-8 take four thirds, as base64.
pub const RAW_LINE_FACTOR: usize = 6;

/// An upper bound of the bytes of a record line besides its raw: 64 KiB, over
/// the 48 KiB the other fields take when every label, the source version and
/// the workspace hint are at their longest and every character of them is
/// escaped (the module doc's Limits).
pub const RECORD_REST_BOUND: usize = 64 * 1024;

/// Whether the record line of an entry whose raw is `raw_len` bytes may pass
/// [`MAX_LINE_LEN`]. When it is `false` the line never does, so the entry need
/// not be written to be measured; when it is `true` only writing it tells.
pub const fn line_may_pass_limit(raw_len: usize) -> bool {
    raw_len
        .saturating_mul(RAW_LINE_FACTOR)
        .saturating_add(RECORD_REST_BOUND)
        > MAX_LINE_LEN
}

/// The length of the header line of a stream with its `\n`: the line is 70
/// bytes, the vault's text in it always being 36.
const HEADER_LINE_LEN: usize = 71;

/// The length of the footer line of a stream of exactly one record with its
/// `\n`: `{"sesslog_stream_end":1,"count":1}` is 34 bytes.
///
/// A service that has read the line feed that ends the record of a stream of one
/// record knows that at most this many bytes follow it. The number is written
/// from [`STREAM_VERSION`] and a count of 1, one digit each, and a test writes a
/// stream and checks the length, so a version of two digits fails there.
pub const SINGLE_RECORD_FOOTER_LEN: usize = 35;

/// The length of the longest stream of exactly one record that the writer
/// writes: the header line, a record line of [`MAX_LINE_LEN`] bytes and its `\n`,
/// and the footer line ([`SINGLE_RECORD_FOOTER_LEN`]).
///
/// A hosted service takes its limit for a body of one entry from it. A stream
/// from another writer, with JSON whitespace in its header, may be longer than
/// the canonical one for the same record.
pub const MAX_SINGLE_RECORD_STREAM_LEN: usize =
    HEADER_LINE_LEN + MAX_LINE_LEN + 1 + SINGLE_RECORD_FOOTER_LEN;

/// The text of `bytes` that a binary field of a record holds: base64url without
/// padding. See [the module doc](self#texts-outside-a-stream).
pub fn binary_to_text(bytes: &[u8]) -> String {
    base64url::encode(bytes)
}

/// The bytes of `text`, read as a binary field of a record is read.
///
/// # Errors
///
/// [`FieldError::Base64`] when `text` is not the one text of some byte string:
/// padding, the standard alphabet, a length no encoding has or trailing bits
/// that are not zero.
pub fn binary_from_text(text: &str) -> Result<Vec<u8>, FieldError> {
    base64url::decode(text)
}

/// The text of `time` that a time field of a record holds:
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`. See
/// [the module doc](self#texts-outside-a-stream).
pub fn time_to_text(time: Timestamp) -> String {
    rfc3339::format(time)
}

/// The time of `text`, read as a time field of a record is read.
///
/// # Errors
///
/// [`FieldError::Time`] when `text` is not a time in the one form, or names a
/// date or a time that does not exist.
pub fn time_from_text(text: &str) -> Result<Timestamp, FieldError> {
    rfc3339::parse(text)
}

/// A length as the `u64` that limits and counts of I/O use. A length that does
/// not fit is the largest `u64`.
fn widen(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::{self, BufReader, Read, Write};
    use std::rc::Rc;
    use std::time::Instant;

    use serde_json::{Map, Value, json};

    use crate::app::StoredEntry;
    use crate::domain::{
        DomainError, Entry, EntryParts, Host, IngestSeq, Profile, Raw, SchemaVersion, Sequence,
        SessionId, SlotId, Source, SourceVersion, StreamId, Timestamp, ValueKind, VaultId,
        WorkspaceHint,
    };

    use super::*;

    const VAULT_TEXT: &str = "11111111-1111-1111-1111-111111111111";

    /// The text of a record of `parts()` up to its last raw key, with the key
    /// order, the escapes and every encoding written out in full so that all
    /// are pinned. The identifier is the SHA-256 of
    /// `printf 'sesslog:entry:v1\0claude-code\0session-a\0main\0line:7\0{"type":"user","n":1}'`.
    const KNOWN_HEAD: &str = r#"{"entry_id":"3360O3H61ezZbQspH8HVzrF6pawUmR5g2bEhGM7UKJA","schema_ver":1,"source":"claude-code","source_version":"1.2.3","host":"host-1","profile":"personal","session":"session-a","parent_session":"session-0","stream":"main","slot":"line:7","seq":-3,"workspace_hint":"/work/demo","source_updated_at":"2023-11-14T22:13:20.000001Z","event_time":"1970-01-01T00:00:00.000000Z","observed_at":"2000-02-29T12:34:56.789012Z","raw":"{\"type\":\"user\",\"n\":1}""#;

    fn vault() -> VaultId {
        VaultId::from_array([0x11; 16])
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn host(text: &str) -> Host {
        Host::new(text).unwrap()
    }

    /// An entry of known values, whose text is `expected_record`.
    fn parts() -> EntryParts {
        EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: Some(SourceVersion::new("1.2.3").unwrap()),
            host: host("host-1"),
            profile: Some(Profile::new("personal").unwrap()),
            session: SessionId::new("session-a").unwrap(),
            parent_session: Some(SessionId::new("session-0").unwrap()),
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new("line:7").unwrap(),
            seq: Sequence::new(-3),
            workspace_hint: Some(WorkspaceHint::new("/work/demo").unwrap()),
            source_updated_at: Some(time(1_700_000_000_000_001)),
            event_time: Some(time(0)),
            observed_at: time(951_827_696_789_012),
            raw: Raw::new(br#"{"type":"user","n":1}"#.to_vec()).unwrap(),
        }
    }

    fn entry() -> Entry {
        Entry::new(parts())
    }

    /// An entry of `parts()` apart from the slot and the raw bytes, so that two
    /// of them differ.
    fn numbered(tag: u8, raw: Vec<u8>) -> Entry {
        Entry::new(EntryParts {
            slot: SlotId::new(format!("slot-{tag}")).unwrap(),
            raw: Raw::new(raw).unwrap(),
            ..parts()
        })
    }

    fn stored(entry: Entry, ingest_seq: i64, ingested_micros: i64) -> StoredEntry {
        StoredEntry::new(
            entry,
            IngestSeq::new(ingest_seq).unwrap(),
            time(ingested_micros),
        )
    }

    fn write_bare(entries: &[Entry]) -> Vec<u8> {
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        for entry in entries {
            writer.write_entry(entry).unwrap();
        }
        writer.finish().unwrap()
    }

    fn write_stored(entries: &[StoredEntry]) -> Vec<u8> {
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        for entry in entries {
            writer.write_stored(entry).unwrap();
        }
        writer.finish().unwrap()
    }

    fn read_all(bytes: &[u8]) -> Result<Vec<Entry>, StreamError> {
        let mut reader = StreamReader::new(bytes)?;
        let mut entries = Vec::new();
        while let Some(entry) = reader.next_record()? {
            entries.push(entry);
        }
        Ok(entries)
    }

    fn lines(bytes: &[u8]) -> Vec<String> {
        String::from_utf8(bytes.to_vec())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn header_line() -> String {
        format!(r#"{{"sesslog_stream":1,"vault_id":"{VAULT_TEXT}"}}"#)
    }

    fn footer_line(count: u64) -> String {
        format!(r#"{{"sesslog_stream_end":1,"count":{count}}}"#)
    }

    /// The text of the record of `parts()`, with `ingest` as its last two
    /// keys.
    fn expected_record(ingest: &str) -> String {
        format!("{KNOWN_HEAD},{ingest}}}")
    }

    /// Lines joined, each ended by `\n`.
    fn joined(lines: &[&str]) -> Vec<u8> {
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>()
            .into_bytes()
    }

    /// A whole stream of one record line.
    fn stream_of(record: &str) -> Vec<u8> {
        joined(&[&header_line(), record, &footer_line(1)])
    }

    /// The record line of `entry()`, written by the writer.
    fn sample_line() -> String {
        lines(&write_bare(&[entry()])).swap_remove(1)
    }

    /// The sample record with `edit` applied to its JSON object.
    fn edited(edit: impl FnOnce(&mut Map<String, Value>)) -> String {
        let Value::Object(mut object) = serde_json::from_str::<Value>(&sample_line()).unwrap()
        else {
            panic!("a record is an object");
        };
        edit(&mut object);
        Value::Object(object).to_string()
    }

    fn record_error(edit: impl FnOnce(&mut Map<String, Value>)) -> StreamError {
        read_all(&stream_of(&edited(edit))).unwrap_err()
    }

    fn assert_field(error: StreamError, field: &str, cause: FieldError) {
        match error {
            StreamError::Field {
                line,
                field: found_field,
                cause: found_cause,
            } => assert_eq!((line, found_field, found_cause), (2, field, cause)),
            other => panic!("not a field error: {other:?}"),
        }
    }

    fn assert_json(error: StreamError, line: u64) {
        assert!(
            matches!(error, StreamError::Json { line: found, .. } if found == line),
            "{error:?}"
        );
    }

    // 1. A known-answer stream.

    #[test]
    fn a_known_stream_is_written_byte_for_byte() {
        let bytes = write_stored(&[stored(entry(), 5, 1)]);
        let expected = format!(
            "{}\n{}\n{}\n",
            header_line(),
            expected_record(r#""ingest_seq":5,"ingested_at":"1970-01-01T00:00:00.000001Z""#),
            footer_line(1),
        );
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    }

    #[test]
    fn a_bare_entry_is_written_with_null_ingest_keys() {
        let bytes = write_bare(&[entry()]);
        let expected = format!(
            "{}\n{}\n{}\n",
            header_line(),
            expected_record(r#""ingest_seq":null,"ingested_at":null"#),
            footer_line(1),
        );
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    }

    #[test]
    fn an_entry_with_no_optional_field_is_written_with_nulls() {
        let bare = Entry::new(EntryParts {
            source_version: None,
            profile: None,
            parent_session: None,
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            ..parts()
        });
        let line = lines(&write_bare(&[bare])).swap_remove(1);
        for key in [
            "source_version",
            "profile",
            "parent_session",
            "workspace_hint",
            "source_updated_at",
            "event_time",
        ] {
            assert!(line.contains(&format!(r#""{key}":null"#)), "{key}: {line}");
        }
    }

    #[test]
    fn bytes_that_are_not_text_are_written_in_raw_b64_and_no_raw_key() {
        let binary = Entry::new(EntryParts {
            raw: Raw::new(vec![0xFF, 0xFE]).unwrap(),
            ..parts()
        });
        let line = lines(&write_bare(&[binary])).swap_remove(1);
        assert!(
            line.contains(
                r#""observed_at":"2000-02-29T12:34:56.789012Z","raw_b64":"__4","ingest_seq":null"#
            ),
            "{line}"
        );
        assert!(!line.contains(r#""raw":"#), "{line}");
        // Text is written in `raw` and no `raw_b64` key.
        let text_line = sample_line();
        assert!(text_line.contains(r#""raw":"#));
        assert!(!text_line.contains("raw_b64"));
    }

    #[test]
    fn a_stream_of_no_records_is_a_header_and_a_footer() {
        let bytes = write_bare(&[]);
        assert_eq!(bytes, joined(&[&header_line(), &footer_line(0)]));
        let mut reader = StreamReader::new(&bytes[..]).unwrap();
        assert_eq!(reader.vault_id(), vault());
        assert_eq!(reader.next_record().unwrap(), None);
        assert_eq!(reader.records_read(), 0);
    }

    #[test]
    fn the_other_fields_of_the_longest_record_take_the_documented_bytes() {
        let worst = Entry::new(EntryParts {
            source: Source::AntigravityCli,
            source_version: Some(SourceVersion::new("v".repeat(512)).unwrap()),
            host: host(&"h".repeat(512)),
            profile: Some(Profile::new("p".repeat(512)).unwrap()),
            session: SessionId::new("s".repeat(512)).unwrap(),
            parent_session: Some(SessionId::new("t".repeat(512)).unwrap()),
            stream: StreamId::new("m".repeat(512)).unwrap(),
            slot: SlotId::new("l".repeat(512)).unwrap(),
            seq: Sequence::new(i64::MIN),
            workspace_hint: Some(WorkspaceHint::new("w".repeat(4096)).unwrap()),
            source_updated_at: Some(Timestamp::MAX),
            event_time: Some(Timestamp::MAX),
            observed_at: Timestamp::MAX,
            raw: Raw::new(Vec::new()).unwrap(),
            ..parts()
        });
        let numbered = StoredEntry::new(worst, IngestSeq::new(i64::MAX).unwrap(), Timestamp::MAX);
        let line = serde_json::to_vec(&dto::RecordOut::stored(&numbered)).unwrap();
        assert!(line.len() < 9 * 1024, "{}", line.len());
        assert!(line.len() > 8 * 1024 - 512, "{}", line.len());
    }

    // 2. Round trips.

    fn variants() -> Vec<Entry> {
        let with = |change: fn(EntryParts) -> EntryParts| Entry::new(change(parts()));
        let raw_of = |bytes: &[u8]| Raw::new(bytes.to_vec()).unwrap();
        let mut all = vec![
            entry(),
            with(|p| EntryParts {
                event_time: None,
                ..p
            }),
            with(|p| EntryParts {
                event_time: Some(Timestamp::MIN),
                observed_at: Timestamp::MAX,
                ..p
            }),
            with(|p| EntryParts {
                event_time: Some(time(-2_203_891_200_000_000 + 7)),
                observed_at: time(-1),
                ..p
            }),
            with(|p| EntryParts {
                source_version: None,
                profile: None,
                parent_session: None,
                workspace_hint: None,
                source_updated_at: None,
                ..p
            }),
            with(|p| EntryParts {
                source_version: Some(SourceVersion::new("v\"1\\2\n\u{1}\u{e9}\u{1F600}").unwrap()),
                ..p
            }),
            with(|p| EntryParts {
                host: Host::new("ホスト \"one\"\n\t\\").unwrap(),
                profile: Some(Profile::new("work \u{1F600}").unwrap()),
                session: SessionId::new("セッション/1").unwrap(),
                parent_session: Some(SessionId::new(" \u{1}parent ").unwrap()),
                stream: StreamId::new("side:\u{7f}").unwrap(),
                slot: SlotId::new("\u{1F600}").unwrap(),
                workspace_hint: Some(WorkspaceHint::new("/work/日本語 dir/\"x\"").unwrap()),
                ..p
            }),
            with(|p| EntryParts {
                seq: Sequence::new(i64::MAX),
                ..p
            }),
            with(|p| EntryParts {
                seq: Sequence::new(i64::MIN),
                ..p
            }),
            with(|p| EntryParts {
                host: Host::new("h".repeat(512)).unwrap(),
                workspace_hint: Some(WorkspaceHint::new("w".repeat(4096)).unwrap()),
                ..p
            }),
        ];
        // The raw bytes: text with escapes and Japanese, an emoji, a control
        // character, a NUL character in valid text, no bytes, two line ends,
        // and bytes that are not UTF-8, with a NUL byte, and every byte value.
        let raws: Vec<Vec<u8>> = vec![
            "{\"text\":\"日本語\\n\"}".as_bytes().to_vec(),
            "\u{1F600} \u{1} \u{7f} \u{2028}".as_bytes().to_vec(),
            b"a\0b".to_vec(),
            Vec::new(),
            b"line one\r\nline two\n".to_vec(),
            vec![0xFF, 0xFE, 0x00, 0x80],
            vec![0xE3, 0x81],
            (0..=255).collect(),
        ];
        for bytes in raws {
            all.push(Entry::new(EntryParts {
                raw: raw_of(&bytes),
                ..parts()
            }));
        }
        for source in Source::ALL {
            all.push(Entry::new(EntryParts { source, ..parts() }));
        }
        all
    }

    #[test]
    fn bare_entries_read_back_equal() {
        let all = variants();
        assert_eq!(read_all(&write_bare(&all)).unwrap(), all);
    }

    #[test]
    fn stored_entries_read_back_as_their_entries() {
        let all = variants();
        let entries: Vec<StoredEntry> = all
            .iter()
            .cloned()
            .zip(1..)
            .map(|(entry, number)| stored(entry, number, number * 1_000))
            .collect();
        assert_eq!(read_all(&write_stored(&entries)).unwrap(), all);
    }

    #[test]
    fn times_survive_to_the_microsecond() {
        for micros in [
            Timestamp::MIN.unix_micros(),
            Timestamp::MIN.unix_micros() + 1,
            -1,
            0,
            1,
            Timestamp::MAX.unix_micros() - 1,
            Timestamp::MAX.unix_micros(),
        ] {
            let sample = Entry::new(EntryParts {
                source_updated_at: Some(time(micros)),
                event_time: Some(time(micros)),
                observed_at: time(micros),
                ..parts()
            });
            let read = read_all(&write_bare(std::slice::from_ref(&sample))).unwrap();
            assert_eq!(read, vec![sample], "{micros}");
        }
    }

    #[test]
    fn the_ingest_keys_are_ignored_whatever_they_hold() {
        let expected = vec![entry()];
        let values = [
            Some(json!(null)),
            Some(json!(7)),
            Some(json!(-7)),
            Some(json!("text")),
            Some(json!({"a": [1, 2]})),
            Some(json!(1.5)),
            None,
        ];
        for value in values {
            for key in ["ingest_seq", "ingested_at"] {
                let line = edited(|object| match value.clone() {
                    Some(value) => {
                        object.insert(key.to_owned(), value);
                    }
                    None => {
                        object.remove(key);
                    }
                });
                assert_eq!(read_all(&stream_of(&line)).unwrap(), expected, "{key}");
            }
        }
    }

    #[test]
    fn a_record_in_another_key_order_is_read() {
        let Value::Object(object) = serde_json::from_str::<Value>(&sample_line()).unwrap() else {
            panic!("a record is an object");
        };
        let mut members: Vec<String> = object
            .iter()
            .map(|(key, value)| format!("{}:{value}", json!(key)))
            .collect();
        members.reverse();
        let line = format!("{{{}}}", members.join(","));
        assert_ne!(line, sample_line());
        assert_eq!(read_all(&stream_of(&line)).unwrap(), vec![entry()]);
    }

    // 3. Order.

    #[test]
    fn records_come_back_in_file_order_two_revisions_of_a_slot_included() {
        // Same stream, sequence and slot, other raw bytes: revisions of one slot.
        let revision = |tag: u8| {
            Entry::new(EntryParts {
                raw: Raw::new(vec![tag]).unwrap(),
                ..parts()
            })
        };
        let (first, second, third) = (revision(1), revision(2), revision(3));
        assert_eq!(first.slot(), second.slot());
        for order in [
            [first.clone(), second.clone(), third.clone()],
            [third.clone(), second.clone(), first.clone()],
            [second.clone(), third.clone(), first.clone()],
        ] {
            assert_eq!(read_all(&write_bare(&order)).unwrap(), order.to_vec());
        }
    }

    // 4. Streaming.

    /// A reader that counts the bytes taken from it.
    struct CountingRead<'a> {
        data: io::Cursor<Vec<u8>>,
        taken: &'a Cell<usize>,
    }

    impl Read for CountingRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.data.read(buf)?;
            self.taken.set(self.taken.get() + n);
            Ok(n)
        }
    }

    #[test]
    fn the_first_record_is_yielded_before_the_second_is_read() {
        let all: Vec<Entry> = (1..=3)
            .map(|tag| numbered(tag, vec![b'x'; 64 * 1024]))
            .collect();
        let bytes = write_bare(&all);
        let one_record = lines(&bytes)[1].len() + 1;
        let taken = Cell::new(0);
        let source = BufReader::with_capacity(
            4096,
            CountingRead {
                data: io::Cursor::new(bytes),
                taken: &taken,
            },
        );
        let mut reader = StreamReader::new(source).unwrap();
        assert_eq!(reader.next_record().unwrap(), Some(all[0].clone()));
        assert!(
            taken.get() < 2 * one_record,
            "{} bytes taken, a record is {one_record}",
            taken.get()
        );
        assert_eq!(reader.records_read(), 1);
    }

    #[test]
    fn a_line_past_the_limit_is_refused_without_reading_past_it() {
        let bytes = write_bare(&[numbered(1, vec![b'x'; 64 * 1024])]);
        let taken = Cell::new(0);
        let source = BufReader::with_capacity(
            64,
            CountingRead {
                data: io::Cursor::new(bytes),
                taken: &taken,
            },
        );
        let mut reader = StreamReader::with_limit(source, 1000).unwrap();
        let error = reader.next_record().unwrap_err();
        assert!(
            matches!(error, StreamError::LineTooLong { line: 2 }),
            "{error:?}"
        );
        assert!(taken.get() < 2000, "{} bytes taken", taken.get());
        assert!(matches!(reader.next_record(), Err(StreamError::Failed)));
    }

    #[test]
    fn a_line_exactly_at_the_limit_is_read_and_one_over_is_not() {
        let bytes = write_bare(&[entry()]);
        let at_limit = lines(&bytes)[1].len();
        let mut reader = StreamReader::with_limit(&bytes[..], at_limit).unwrap();
        assert_eq!(reader.next_record().unwrap(), Some(entry()));
        assert_eq!(reader.next_record().unwrap(), None);
        let mut reader = StreamReader::with_limit(&bytes[..], at_limit - 1).unwrap();
        let error = reader.next_record().unwrap_err();
        assert!(
            matches!(error, StreamError::LineTooLong { line: 2 }),
            "{error:?}"
        );
    }

    // 5. Refusals of a stream.

    #[test]
    fn empty_input_is_cut_short() {
        let error = read_all(b"").unwrap_err();
        assert!(
            matches!(error, StreamError::CutShort { records: 0 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_byte_order_mark_is_refused() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(joined(&[&header_line(), &footer_line(0)]));
        let error = read_all(&bytes).unwrap_err();
        assert!(matches!(error, StreamError::Bom), "{error:?}");
    }

    #[test]
    fn a_header_of_another_version_is_refused() {
        let header = format!(r#"{{"sesslog_stream":2,"vault_id":"{VAULT_TEXT}"}}"#);
        let error = read_all(&joined(&[&header, &footer_line(0)])).unwrap_err();
        assert!(
            matches!(error, StreamError::UnknownVersion { found: 2 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_header_of_a_later_version_that_adds_a_key_is_still_another_version() {
        let header =
            format!(r#"{{"sesslog_stream":2,"vault_id":"{VAULT_TEXT}","extra":{{"a":1}}}}"#);
        let error = read_all(&joined(&[&header, &footer_line(0)])).unwrap_err();
        assert!(
            matches!(error, StreamError::UnknownVersion { found: 2 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_header_with_an_unknown_key_is_refused() {
        let header = format!(r#"{{"sesslog_stream":1,"vault_id":"{VAULT_TEXT}","extra":1}}"#);
        let error = read_all(&joined(&[&header, &footer_line(0)])).unwrap_err();
        assert_json(error, 1);
    }

    #[test]
    fn a_first_line_without_the_version_key_is_not_a_header() {
        for first in [r#"{"foo":1}"#.to_owned(), footer_line(0), "{}".to_owned()] {
            let error = read_all(&joined(&[&first, &footer_line(0)])).unwrap_err();
            assert!(
                matches!(error, StreamError::NotHeader),
                "{first}: {error:?}"
            );
        }
    }

    #[test]
    fn a_header_that_is_not_json_is_refused() {
        let error = read_all(&joined(&["not json", &footer_line(0)])).unwrap_err();
        assert_json(error, 1);
    }

    #[test]
    fn a_vault_that_is_not_a_uuid_is_refused() {
        let header = r#"{"sesslog_stream":1,"vault_id":"nope"}"#;
        let error = read_all(&joined(&[header, &footer_line(0)])).unwrap_err();
        match error {
            StreamError::Field { line, field, cause } => {
                assert_eq!((line, field), (1, "vault_id"));
                assert!(matches!(
                    cause,
                    FieldError::Domain(DomainError::Malformed {
                        what: ValueKind::VaultId,
                        ..
                    })
                ));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_stream_with_no_footer_is_cut_short() {
        let bytes = joined(&[&header_line(), &sample_line()]);
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(error, StreamError::CutShort { records: 1 }),
            "{error:?}"
        );
        let error = read_all(&joined(&[&header_line()])).unwrap_err();
        assert!(
            matches!(error, StreamError::CutShort { records: 0 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_footer_without_its_final_newline_is_cut_short() {
        let mut bytes = joined(&[&header_line(), &sample_line()]);
        bytes.extend(footer_line(1).into_bytes());
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(error, StreamError::CutShort { records: 1 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_count_too_high_is_refused() {
        let bytes = joined(&[&header_line(), &sample_line(), &footer_line(2)]);
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(
                error,
                StreamError::CountMismatch {
                    declared: 2,
                    read: 1
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_count_too_low_is_refused() {
        let bytes = joined(&[&header_line(), &sample_line(), &footer_line(0)]);
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(
                error,
                StreamError::CountMismatch {
                    declared: 0,
                    read: 1
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_line_after_the_footer_is_refused() {
        let header = header_line();
        for extra in [r#"{"x":1}"#, "", header.as_str()] {
            let bytes = joined(&[&header, &footer_line(0), extra]);
            let error = read_all(&bytes).unwrap_err();
            assert!(
                matches!(error, StreamError::AfterFooter { line: 3 }),
                "{extra}: {error:?}"
            );
        }
    }

    #[test]
    fn a_footer_of_another_version_is_refused() {
        for footer in [
            r#"{"sesslog_stream_end":2,"count":0}"#,
            r#"{"sesslog_stream_end":2,"count":0,"extra":true}"#,
            r#"{"sesslog_stream_end":0,"count":0}"#,
        ] {
            let error = read_all(&joined(&[&header_line(), footer])).unwrap_err();
            assert!(
                matches!(error, StreamError::UnknownVersion { .. }),
                "{footer}: {error:?}"
            );
        }
    }

    #[test]
    fn a_footer_with_an_unknown_key_is_refused() {
        let footer = r#"{"sesslog_stream_end":1,"count":0,"extra":1}"#;
        let error = read_all(&joined(&[&header_line(), footer])).unwrap_err();
        assert_json(error, 2);
    }

    #[test]
    fn a_blank_line_is_refused() {
        let bytes = joined(&[&header_line(), "", &footer_line(0)]);
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(error, StreamError::BlankLine { line: 2 }),
            "{error:?}"
        );
    }

    #[test]
    fn a_carriage_return_is_refused() {
        let header = format!("{}\r\n{}\n", header_line(), footer_line(0));
        let error = read_all(header.as_bytes()).unwrap_err();
        assert!(
            matches!(error, StreamError::CarriageReturn { line: 1 }),
            "{error:?}"
        );
        let record = format!(
            "{}\n{}\r\n{}\n",
            header_line(),
            sample_line(),
            footer_line(1)
        );
        let error = read_all(record.as_bytes()).unwrap_err();
        assert!(
            matches!(error, StreamError::CarriageReturn { line: 2 }),
            "{error:?}"
        );
    }

    // 6. Refusals of a field.

    #[test]
    fn padded_base64_is_refused() {
        let error = record_error(|object| {
            object.remove("raw");
            object.insert("raw_b64".to_owned(), json!("__4="));
        });
        assert_field(error, "raw_b64", FieldError::Base64);
    }

    #[test]
    fn non_canonical_base64_is_refused() {
        let error = record_error(|object| {
            object.remove("raw");
            object.insert("raw_b64".to_owned(), json!("Zh"));
        });
        assert_field(error, "raw_b64", FieldError::Base64);
    }

    #[test]
    fn the_standard_alphabet_is_refused() {
        let error = record_error(|object| {
            object.insert("entry_id".to_owned(), json!("+/8"));
        });
        assert_field(error, "entry_id", FieldError::Base64);
    }

    #[test]
    fn an_entry_id_one_byte_short_or_long_is_refused() {
        for actual in [31, 33] {
            let text = binary_to_text(&vec![0; actual]);
            let error = record_error(|object| {
                object.insert("entry_id".to_owned(), json!(text));
            });
            assert_field(
                error,
                "entry_id",
                FieldError::Domain(DomainError::Length {
                    what: ValueKind::EntryId,
                    expected: 32,
                    actual,
                }),
            );
        }
    }

    #[test]
    fn an_entry_id_that_is_not_the_identifier_of_the_entry_is_refused() {
        // Another identifier of the right length.
        let error = record_error(|object| {
            object.insert("entry_id".to_owned(), json!(binary_to_text(&[0; 32])));
        });
        assert_field(error, "entry_id", FieldError::EntryIdMismatch);
        // The same identifier over changed content: the raw bytes, the slot,
        // the stream, the session, the source.
        for (key, value) in [
            ("raw", json!("{}")),
            ("slot", json!("line:8")),
            ("stream", json!("side")),
            ("session", json!("session-b")),
            ("source", json!("opencode")),
        ] {
            let error = record_error(|object| {
                object.insert(key.to_owned(), value);
            });
            assert_field(error, "entry_id", FieldError::EntryIdMismatch);
        }
    }

    #[test]
    fn a_change_to_a_field_the_identifier_leaves_out_is_read() {
        let line = edited(|object| {
            object.insert("host".to_owned(), json!("another-host"));
            object.insert("profile".to_owned(), json!(null));
            object.insert("seq".to_owned(), json!(99));
            object.insert("workspace_hint".to_owned(), json!("/elsewhere"));
            object.insert("event_time".to_owned(), json!(null));
        });
        let read = read_all(&stream_of(&line)).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].entry_id(), entry().entry_id());
        assert_eq!(read[0].host().as_str(), "another-host");
        assert_eq!(read[0].profile(), None);
        assert_eq!(read[0].seq(), Sequence::new(99));
    }

    #[test]
    fn a_mismatch_is_reported_after_every_other_refusal() {
        // The raw bytes changed too, so the identifier would not match, but the
        // bad host is the first refusal.
        let error = record_error(|object| {
            object.insert("raw".to_owned(), json!("{}"));
            object.insert("host".to_owned(), json!(""));
        });
        assert_field(
            error,
            "host",
            FieldError::Domain(DomainError::Empty {
                what: ValueKind::Host,
            }),
        );
    }

    #[test]
    fn an_unknown_code_is_refused() {
        for code in [0, 2, -1] {
            let error = record_error(|object| {
                object.insert("schema_ver".to_owned(), json!(code));
            });
            assert_field(
                error,
                "schema_ver",
                FieldError::Domain(DomainError::UnknownCode {
                    what: ValueKind::SchemaVersion,
                    code,
                }),
            );
        }
    }

    #[test]
    fn an_unknown_source_name_is_refused() {
        let error = record_error(|object| {
            object.insert("source".to_owned(), json!("Claude-Code"));
        });
        assert_field(
            error,
            "source",
            FieldError::Domain(DomainError::UnknownName {
                what: ValueKind::Source,
                name: "Claude-Code".to_owned(),
            }),
        );
    }

    #[test]
    fn an_empty_source_version_is_refused() {
        let error = record_error(|object| {
            object.insert("source_version".to_owned(), json!(""));
        });
        assert_field(
            error,
            "source_version",
            FieldError::Domain(DomainError::Empty {
                what: ValueKind::SourceVersion,
            }),
        );
    }

    #[test]
    fn a_label_that_breaks_its_rule_is_refused_in_each_label_field() {
        let labels = [
            ("host", ValueKind::Host, 512),
            ("profile", ValueKind::Profile, 512),
            ("session", ValueKind::SessionId, 512),
            ("parent_session", ValueKind::SessionId, 512),
            ("stream", ValueKind::StreamId, 512),
            ("slot", ValueKind::SlotId, 512),
            ("workspace_hint", ValueKind::WorkspaceHint, 4096),
        ];
        for (key, what, max) in labels {
            let cases = [
                (json!(""), DomainError::Empty { what }),
                (
                    json!("a\u{0}b"),
                    DomainError::ContainsNul { what, offset: 1 },
                ),
                (
                    json!("x".repeat(max + 1)),
                    DomainError::TooLong {
                        what,
                        len: max + 1,
                        max,
                    },
                ),
            ];
            for (value, cause) in cases {
                let error = record_error(|object| {
                    object.insert(key.to_owned(), value);
                });
                assert_field(error, key, FieldError::Domain(cause));
            }
        }
    }

    #[test]
    fn a_label_that_is_null_where_it_may_not_be_is_refused() {
        for key in ["host", "session", "stream", "slot"] {
            let error = record_error(|object| {
                object.insert(key.to_owned(), json!(null));
            });
            assert_json(error, 2);
        }
    }

    #[test]
    fn a_malformed_time_is_refused_in_each_time_field() {
        for key in ["source_updated_at", "event_time", "observed_at"] {
            for text in [
                "1970-01-01T00:00:00Z",
                "1970-01-01T00:00:00.000000+00:00",
                "2023-02-29T00:00:00.000000Z",
                "1970-01-01t00:00:00.000000z",
            ] {
                let error = record_error(|object| {
                    object.insert(key.to_owned(), json!(text));
                });
                assert_field(error, key, FieldError::Time);
            }
        }
    }

    #[test]
    fn the_raw_bytes_are_refused_unless_in_exactly_one_form() {
        // Both keys.
        let error = record_error(|object| {
            object.insert("raw_b64".to_owned(), json!("__4"));
        });
        assert_field(error, "raw", FieldError::RawForm);
        // Neither key.
        let error = record_error(|object| {
            object.remove("raw");
        });
        assert_field(error, "raw", FieldError::RawForm);
        // Bytes that `raw` could hold, in `raw_b64`.
        let error = record_error(|object| {
            object.remove("raw");
            object.insert("raw_b64".to_owned(), json!(binary_to_text(b"abc")));
        });
        assert_field(error, "raw_b64", FieldError::RawForm);
        // A null in either key is the wrong JSON type.
        assert_json(
            record_error(|object| {
                object.insert("raw".to_owned(), json!(null));
            }),
            2,
        );
        assert_json(
            record_error(|object| {
                object.remove("raw");
                object.insert("raw_b64".to_owned(), json!(null));
            }),
            2,
        );
        // A number is not a string.
        assert_json(
            record_error(|object| {
                object.insert("raw".to_owned(), json!(7));
            }),
            2,
        );
    }

    #[test]
    fn bytes_that_are_not_utf8_are_read_back_from_raw_b64() {
        let binary = Entry::new(EntryParts {
            raw: Raw::new(vec![0xFF, 0xFE, 0x00]).unwrap(),
            ..parts()
        });
        let read = read_all(&write_bare(std::slice::from_ref(&binary))).unwrap();
        assert_eq!(read[0].raw().as_bytes(), [0xFF, 0xFE, 0x00]);
        assert_eq!(read, vec![binary]);
    }

    #[test]
    fn a_missing_key_is_refused() {
        for key in [
            "entry_id",
            "schema_ver",
            "source",
            "source_version",
            "host",
            "profile",
            "session",
            "parent_session",
            "stream",
            "slot",
            "seq",
            "workspace_hint",
            "source_updated_at",
            "event_time",
            "observed_at",
        ] {
            let error = record_error(|object| {
                object.remove(key);
            });
            assert_json(error, 2);
        }
    }

    #[test]
    fn an_unknown_key_is_refused() {
        for key in ["extra", "raw_size"] {
            let error = record_error(|object| {
                object.insert(key.to_owned(), json!(1));
            });
            assert_json(error, 2);
        }
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        let line = sample_line().replacen('{', r#"{"seq":1,"#, 1);
        let error = read_all(&stream_of(&line)).unwrap_err();
        assert_json(error, 2);
    }

    #[test]
    fn an_escaped_base64_or_time_string_is_refused() {
        // The last character of the identifier, `A` (code point 0x41), spelled
        // as a JSON escape.
        let escape = ["\\", "u", "0041"].concat();
        let line = sample_line().replace(
            r#"UmR5g2bEhGM7UKJA""#,
            &format!(r#"UmR5g2bEhGM7UKJ{escape}""#),
        );
        assert_ne!(line, sample_line());
        assert_json(read_all(&stream_of(&line)).unwrap_err(), 2);

        let escaped_z = ["\\", "u", "005a"].concat();
        let line = sample_line().replace(
            r#""observed_at":"2000-02-29T12:34:56.789012Z""#,
            &format!(r#""observed_at":"2000-02-29T12:34:56.789012{escaped_z}""#),
        );
        assert_json(read_all(&stream_of(&line)).unwrap_err(), 2);
    }

    #[test]
    fn a_label_or_a_raw_text_with_escapes_is_read() {
        let line = edited(|object| {
            object.insert("host".to_owned(), json!("a\"b\\c\n\u{e9}\u{1F600}"));
            object.insert("source_version".to_owned(), json!("a\"b"));
            object.insert("raw".to_owned(), json!("{\"type\":\"user\",\"n\":1}"));
        });
        let read = read_all(&stream_of(&line)).unwrap();
        assert_eq!(read[0].host().as_str(), "a\"b\\c\n\u{e9}\u{1F600}");
        assert_eq!(
            read[0].source_version().map(SourceVersion::as_str),
            Some("a\"b")
        );
    }

    #[test]
    fn a_json_float_for_the_sequence_is_refused() {
        for value in [json!(1.5), json!(1.0), json!("1"), json!(null), json!(true)] {
            let error = record_error(|object| {
                object.insert("seq".to_owned(), value.clone());
            });
            assert_json(error, 2);
        }
    }

    #[test]
    fn a_line_that_is_not_an_object_is_refused() {
        for line in [
            "[]",
            "1",
            "null",
            r#""text""#,
            "{",
            "{}x",
            r#"{"entry_id":1}"#,
        ] {
            let error = read_all(&stream_of(line)).unwrap_err();
            assert_json(error, 2);
        }
    }

    #[test]
    fn a_line_that_is_not_utf8_is_refused() {
        let mut bytes = joined(&[&header_line()]);
        bytes.extend_from_slice(b"{\"entry_id\":\"\xFF\"}\n");
        bytes.extend(joined(&[&footer_line(1)]));
        assert_json(read_all(&bytes).unwrap_err(), 2);
    }

    #[test]
    fn a_value_the_reader_skips_must_still_be_utf8() {
        for key in ["ingest_seq", "ingested_at"] {
            let line = sample_line();
            let null = format!(r#""{key}":null"#);
            let (before, after) = line.split_once(&null).unwrap();
            let mut bytes = joined(&[&header_line()]);
            bytes.extend_from_slice(before.as_bytes());
            bytes.extend_from_slice(format!(r#""{key}":""#).as_bytes());
            bytes.push(0xFF);
            bytes.push(b'"');
            bytes.extend_from_slice(after.as_bytes());
            bytes.push(b'\n');
            bytes.extend(joined(&[&footer_line(1)]));
            assert_json(read_all(&bytes).unwrap_err(), 2);
        }
    }

    #[test]
    fn a_carriage_return_between_tokens_is_refused() {
        let record = sample_line().replacen(',', ",\r", 1);
        let error = read_all(&stream_of(&record)).unwrap_err();
        assert!(
            matches!(error, StreamError::CarriageReturn { line: 2 }),
            "{error:?}"
        );
        let header = header_line().replacen(',', ",\r", 1);
        let error = read_all(&joined(&[&header, &footer_line(0)])).unwrap_err();
        assert!(
            matches!(error, StreamError::CarriageReturn { line: 1 }),
            "{error:?}"
        );
    }

    // 7. The end.

    #[test]
    fn none_comes_only_after_a_whole_stream_and_again_after_it() {
        let all = vec![numbered(1, vec![b'1']), numbered(2, vec![b'2'])];
        let bytes = write_bare(&all);
        let mut reader = StreamReader::new(&bytes[..]).unwrap();
        assert_eq!(reader.next_record().unwrap(), Some(all[0].clone()));
        assert_eq!(reader.records_read(), 1);
        assert_eq!(reader.next_record().unwrap(), Some(all[1].clone()));
        assert_eq!(reader.next_record().unwrap(), None);
        assert_eq!(reader.next_record().unwrap(), None);
        assert_eq!(reader.records_read(), 2);
    }

    #[test]
    fn after_an_error_every_call_fails() {
        let bytes = joined(&[&header_line(), &sample_line(), &footer_line(5)]);
        let mut reader = StreamReader::new(&bytes[..]).unwrap();
        assert!(reader.next_record().unwrap().is_some());
        assert!(matches!(
            reader.next_record(),
            Err(StreamError::CountMismatch { .. })
        ));
        for _ in 0..2 {
            assert!(matches!(reader.next_record(), Err(StreamError::Failed)));
        }
        assert_eq!(reader.records_read(), 1);
    }

    #[test]
    fn a_stream_cut_short_never_gives_none() {
        let whole = write_bare(&[numbered(1, vec![b'1']), numbered(2, vec![b'2'])]);
        for cut in 0..whole.len() {
            let mut reader = match StreamReader::new(&whole[..cut]) {
                Ok(reader) => reader,
                Err(_) => continue,
            };
            loop {
                match reader.next_record() {
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("a stream cut at {cut} of {} ended whole", whole.len()),
                    Err(_) => break,
                }
            }
        }
    }

    // 8. The writer's limits.

    /// A sink that several owners can look into.
    #[derive(Clone, Default)]
    struct Shared(Rc<RefCell<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A sink that takes `room` bytes and then fails.
    struct Failing {
        room: usize,
    }

    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::other("no room"));
            }
            let taken = buf.len().min(self.room);
            self.room -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_record_past_the_limit_is_refused_and_nothing_of_it_is_written() {
        let line_len = lines(&write_bare(&[entry()]))[1].len();
        let sink = Shared::default();
        let mut writer = StreamWriter::with_limit(sink.clone(), vault(), line_len - 1).unwrap();
        let before = sink.0.borrow().clone();
        let error = writer.write_entry(&entry()).unwrap_err();
        assert!(
            matches!(error, StreamError::LineTooLong { line: 2 }),
            "{error:?}"
        );
        assert_eq!(*sink.0.borrow(), before);
        // The writer is still usable: a shorter record fits, and the next
        // refusal names the next line.
        let short = Entry::new(EntryParts {
            raw: Raw::new(Vec::new()).unwrap(),
            ..parts()
        });
        writer.write_entry(&short).unwrap();
        let before = sink.0.borrow().clone();
        let error = writer.write_stored(&stored(entry(), 1, 0)).unwrap_err();
        assert!(
            matches!(error, StreamError::LineTooLong { line: 3 }),
            "{error:?}"
        );
        assert_eq!(*sink.0.borrow(), before);
        writer.finish().unwrap();
        let bytes = sink.0.borrow().clone();
        assert_eq!(read_all(&bytes).unwrap(), vec![short]);
    }

    #[test]
    fn a_record_exactly_at_the_limit_is_written_and_read_back() {
        let line_len = lines(&write_bare(&[entry()]))[1].len();
        let mut writer = StreamWriter::with_limit(Vec::new(), vault(), line_len).unwrap();
        writer.write_entry(&entry()).unwrap();
        let bytes = writer.finish().unwrap();
        assert_eq!(lines(&bytes)[1].len(), line_len);
        let mut reader = StreamReader::with_limit(&bytes[..], line_len).unwrap();
        assert_eq!(reader.next_record().unwrap(), Some(entry()));
        assert_eq!(reader.next_record().unwrap(), None);
    }

    #[test]
    fn the_limit_counts_the_escapes_of_a_text_and_the_third_base64_adds() {
        // The same number of raw bytes, as quotes (two bytes each in a JSON
        // string), as plain letters (one) and as bytes that are not text (a
        // third more).
        let line_len = |raw: Vec<u8>| {
            let entry = Entry::new(EntryParts {
                raw: Raw::new(raw).unwrap(),
                ..parts()
            });
            lines(&write_bare(&[entry]))[1].len()
        };
        let plain = line_len(vec![b'a'; 300]);
        let quotes = line_len(vec![b'"'; 300]);
        let binary = line_len(vec![0xFF; 300]);
        assert_eq!(quotes - plain, 300);
        assert!(binary > plain, "{binary} {plain}");
    }

    #[test]
    fn the_limit_counts_a_stored_record_with_its_ingest_values() {
        let line_len = lines(&write_stored(&[stored(entry(), 5, 1)]))[1].len();
        let bare_len = lines(&write_bare(&[entry()]))[1].len();
        assert!(line_len > bare_len);
        let mut writer = StreamWriter::with_limit(Vec::new(), vault(), line_len - 1).unwrap();
        writer.write_entry(&entry()).unwrap();
        let error = writer.write_stored(&stored(entry(), 5, 1)).unwrap_err();
        assert!(
            matches!(error, StreamError::LineTooLong { line: 3 }),
            "{error:?}"
        );
    }

    #[test]
    fn after_an_error_of_the_inner_writer_every_call_fails() {
        let mut writer = StreamWriter::new(Failing { room: 100 }, vault()).unwrap();
        let error = writer.write_entry(&entry()).unwrap_err();
        assert!(matches!(error, StreamError::Io(_)), "{error:?}");
        assert!(matches!(
            writer.write_entry(&entry()),
            Err(StreamError::Failed)
        ));
        assert!(matches!(
            writer.write_stored(&stored(entry(), 1, 0)),
            Err(StreamError::Failed)
        ));
        assert!(matches!(writer.finish(), Err(StreamError::Failed)));
    }

    #[test]
    fn an_error_while_writing_the_header_is_returned() {
        let error = StreamWriter::new(Failing { room: 10 }, vault())
            .err()
            .unwrap();
        assert!(matches!(error, StreamError::Io(_)), "{error:?}");
    }

    #[test]
    fn a_writer_dropped_without_finish_leaves_a_stream_that_is_cut_short() {
        let sink = Shared::default();
        {
            let mut writer = StreamWriter::new(sink.clone(), vault()).unwrap();
            writer.write_entry(&entry()).unwrap();
        }
        let bytes = sink.0.borrow().clone();
        let error = read_all(&bytes).unwrap_err();
        assert!(
            matches!(error, StreamError::CutShort { records: 1 }),
            "{error:?}"
        );
    }

    // Texts outside a stream.

    /// The record line of `stored(entry(), 5, 1)` as JSON.
    fn sample_record() -> Value {
        let bytes = write_stored(&[stored(entry(), 5, 1)]);
        serde_json::from_str(&lines(&bytes)[1]).unwrap()
    }

    fn field<'a>(record: &'a Value, key: &str) -> &'a str {
        record[key].as_str().unwrap()
    }

    #[test]
    fn the_binary_texts_agree_with_the_binary_fields_of_a_record_line() {
        let record = sample_record();
        assert_eq!(
            binary_to_text(entry().entry_id().as_array()),
            field(&record, "entry_id")
        );
        assert_eq!(
            binary_from_text(field(&record, "entry_id")),
            Ok(entry().entry_id().as_array().to_vec())
        );
        let binary = Entry::new(EntryParts {
            raw: Raw::new(vec![0xFF, 0xFE]).unwrap(),
            ..parts()
        });
        let line = lines(&write_bare(&[binary])).swap_remove(1);
        let record: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(binary_to_text(&[0xFF, 0xFE]), field(&record, "raw_b64"));
        assert_eq!(
            binary_from_text(field(&record, "raw_b64")),
            Ok(vec![0xFF, 0xFE])
        );
    }

    #[test]
    fn the_binary_text_refuses_what_a_record_refuses() {
        for text in ["Zg==", "Zm9v+A", "Zm9vY", "Zh", "Zm9v\n", " Zm9v"] {
            assert_eq!(binary_from_text(text), Err(FieldError::Base64), "{text:?}");
        }
        assert_eq!(binary_from_text(""), Ok(Vec::new()));
        assert_eq!(binary_to_text(&[]), "");
    }

    #[test]
    fn the_time_texts_agree_with_the_time_fields_of_a_record_line() {
        let record = sample_record();
        let fields = [
            ("source_updated_at", time(1_700_000_000_000_001)),
            ("event_time", time(0)),
            ("observed_at", time(951_827_696_789_012)),
            ("ingested_at", time(1)),
        ];
        for (key, expected) in fields {
            assert_eq!(time_to_text(expected), field(&record, key), "{key}");
            assert_eq!(time_from_text(field(&record, key)), Ok(expected), "{key}");
        }
    }

    #[test]
    fn the_time_text_holds_the_whole_range_and_refuses_what_a_record_refuses() {
        for edge in [Timestamp::MIN, Timestamp::MAX] {
            let text = time_to_text(edge);
            assert_eq!(text.len(), 27, "{text}");
            assert_eq!(time_from_text(&text), Ok(edge));
        }
        for text in [
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00.000000+00:00",
            "1970-01-01t00:00:00.000000z",
            "2001-02-29T00:00:00.000000Z",
            "0000-01-01T00:00:00.000000Z",
            "",
        ] {
            assert_eq!(time_from_text(text), Err(FieldError::Time), "{text:?}");
        }
    }

    // The bound of a stream of one record.

    /// A stream of one record written with a line limit of `limit`, whose
    /// record line fills the limit exactly, and the lengths of its three lines
    /// without their line feeds.
    fn one_record_stream(id: VaultId, limit: usize) -> (Vec<u8>, [usize; 3]) {
        let without_raw = Entry::new(EntryParts {
            raw: Raw::new(Vec::new()).unwrap(),
            ..parts()
        });
        let empty_len = lines(&write_bare(&[without_raw]))[1].len();
        assert!(limit >= empty_len);
        // The raw text is letters without escapes, so it pads the line.
        let padded = Entry::new(EntryParts {
            raw: Raw::new(vec![b'x'; limit - empty_len]).unwrap(),
            ..parts()
        });
        let mut writer = StreamWriter::with_limit(Vec::new(), id, limit).unwrap();
        writer.write_entry(&padded).unwrap();
        let bytes = writer.finish().unwrap();
        let text = lines(&bytes);
        assert_eq!(text.len(), 3);
        (bytes, [text[0].len(), text[1].len(), text[2].len()])
    }

    #[test]
    fn the_header_and_footer_of_a_stream_of_one_record_have_the_lengths_the_bound_uses() {
        for id in [
            VaultId::from_array([0; 16]),
            vault(),
            VaultId::from_array([0xFF; 16]),
        ] {
            let (bytes, [header, record, footer]) = one_record_stream(id, 1_000);
            assert_eq!(header + 1, HEADER_LINE_LEN);
            assert_eq!(record, 1_000);
            assert_eq!(footer + 1, SINGLE_RECORD_FOOTER_LEN);
            // A record at the limit makes the stream of the bound's formula for
            // that limit; the bound is the same formula at MAX_LINE_LEN.
            assert_eq!(
                bytes.len(),
                HEADER_LINE_LEN + 1_000 + 1 + SINGLE_RECORD_FOOTER_LEN
            );
        }
        assert_eq!(
            MAX_SINGLE_RECORD_STREAM_LEN,
            HEADER_LINE_LEN + MAX_LINE_LEN + 1 + SINGLE_RECORD_FOOTER_LEN
        );
    }

    #[test]
    fn the_bound_of_a_stream_of_one_record_is_the_documented_number() {
        assert_eq!(MAX_SINGLE_RECORD_STREAM_LEN, 67_108_971);
    }

    // The measurement.

    #[test]
    #[ignore = "measures the largest line; run by hand in a release build"]
    fn measure_largest_line() {
        let empty = numbered(1, Vec::new());
        let overhead = serde_json::to_vec(&dto::RecordOut::unnumbered(&empty))
            .unwrap()
            .len();
        // The largest raw text, of letters that need no escape, whose line
        // still fits.
        let largest = MAX_LINE_LEN - overhead;
        let entry = numbered(1, vec![b'a'; largest]);

        let started = Instant::now();
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        writer.write_entry(&entry).unwrap();
        let bytes = writer.finish().unwrap();
        let write_time = started.elapsed();
        let line_len = bytes.split(|byte| *byte == b'\n').nth(1).unwrap().len();
        assert_eq!(line_len, MAX_LINE_LEN, "{line_len}");

        let started = Instant::now();
        let mut reader = StreamReader::new(&bytes[..]).unwrap();
        let read = reader.next_record().unwrap().unwrap();
        assert_eq!(reader.next_record().unwrap(), None);
        let read_time = started.elapsed();
        assert_eq!(read, entry);

        println!(
            "raw {largest} bytes; line {line_len} bytes of {MAX_LINE_LEN}; \
             write {write_time:?}; read {read_time:?}"
        );
    }

    #[test]
    fn a_record_line_keeps_within_the_bound_of_its_raw_and_its_other_fields() {
        // Every text field at its longest, each character a control character
        // the writer escapes six-fold.
        let control = |len: usize| "\u{1}".repeat(len);
        let widest = EntryParts {
            source_version: Some(SourceVersion::new(control(SourceVersion::MAX_LEN)).unwrap()),
            host: Host::new(control(Host::MAX_LEN)).unwrap(),
            profile: Some(Profile::new(control(Profile::MAX_LEN)).unwrap()),
            session: SessionId::new(control(SessionId::MAX_LEN)).unwrap(),
            parent_session: Some(SessionId::new(control(SessionId::MAX_LEN)).unwrap()),
            stream: StreamId::new(control(StreamId::MAX_LEN)).unwrap(),
            slot: SlotId::new(control(SlotId::MAX_LEN)).unwrap(),
            seq: Sequence::new(i64::MIN),
            workspace_hint: Some(WorkspaceHint::new(control(WorkspaceHint::MAX_LEN)).unwrap()),
            ..parts()
        };
        // Bytes that are not UTF-8, which are written as base64.
        let not_utf8: Vec<u8> = (0..4096)
            .map(|n| if n % 2 == 0 { 0xFF } else { 0x80 })
            .collect();
        for raw in [b"\x01".repeat(4096), not_utf8, Vec::new()] {
            let raw_len = raw.len();
            let record = Entry::new(EntryParts {
                raw: Raw::new(raw).unwrap(),
                ..widest.clone()
            });
            let written = write_bare(&[record]);
            let line = lines(&written)[1].len();
            assert!(
                line <= raw_len * RAW_LINE_FACTOR + RECORD_REST_BOUND,
                "a line of {line} bytes for a raw of {raw_len}"
            );
        }
        assert!(!line_may_pass_limit(0));
        assert!(!line_may_pass_limit(
            (MAX_LINE_LEN - RECORD_REST_BOUND) / RAW_LINE_FACTOR
        ));
        assert!(line_may_pass_limit(MAX_LINE_LEN / RAW_LINE_FACTOR));
        assert!(line_may_pass_limit(usize::MAX), "no overflow");
    }
}
