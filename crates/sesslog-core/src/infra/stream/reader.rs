//! The reader of the stream format.
//!
//! The module doc of [`super`] states the format, the flow and the errors; this
//! module adds how a line is read and told apart.

use std::io::{BufRead, Read};

use crate::app::StoredEntry;
use crate::domain::{Entry, VaultId};

use super::dto::{self, FooterDto, HeaderDto, HeaderProbe, LineProbe, RecordIn, Refused};
use super::{FieldError, JsonError, MAX_LINE_LEN, STREAM_VERSION, StreamError, widen};

/// The UTF-8 byte order mark, which a stream never starts with.
const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// The capacity of the line buffer above which it is given back after a line,
/// so that one large record does not keep its memory for the rest of the
/// stream.
const KEEP_BUFFER: usize = 1 << 20;

/// What a line is: a record or the footer. Told apart by a first pass over the
/// borrowed line, so no copy of it is made.
// One value lives for one line, so boxing the record would add an allocation
// to every line to save a few bytes of stack.
#[allow(clippy::large_enum_variant)]
enum Line<'a> {
    Record(RecordIn<'a>),
    Footer(FooterDto),
}

/// What a line decoded to: the record in the form a reader's entry returns it
/// in, or the footer.
// One value lives for one line, as with `Line`.
#[allow(clippy::large_enum_variant)]
enum Step<T> {
    Record(T),
    Footer(FooterDto),
}

/// Where a reader is in its stream.
enum State {
    /// Records may follow.
    Open,
    /// The footer was read and the input ended: the stream was whole.
    Ended,
    /// A call failed: the reader is not used again.
    Failed,
}

/// Reads a stream: the header on construction, then one record at a time.
///
/// Reading is streaming: one line is held at a time, and a line past the limit
/// is refused without being read whole. It is not an `Iterator`: the end of a
/// stream is `Ok(None)` of [`StreamReader::next_record`] and nothing else, and
/// an iterator's `None` would also be what a caller sees after dropping the
/// errors of a stream that was cut.
///
/// A stream is read in one of two forms, by one of two entries:
/// [`StreamReader::next_record`] returns entries and ignores the two ingest
/// keys, as an import needs; [`StreamReader::next_stored`] returns stored
/// entries and requires them, as the answer of a store needs. A caller uses one
/// entry for a whole stream.
pub struct StreamReader<R: BufRead> {
    inner: R,
    vault: VaultId,
    limit: usize,
    buf: Vec<u8>,
    line: u64,
    records: u64,
    state: State,
}

impl<R: BufRead> StreamReader<R> {
    /// Reads the header of `inner` and checks it: no byte order mark, a known
    /// format version, a vault identifier in its written form.
    ///
    /// # Errors
    ///
    /// Any [`StreamError`] a header can give: see the module doc.
    pub fn new(inner: R) -> Result<Self, StreamError> {
        Self::with_limit(inner, MAX_LINE_LEN)
    }

    /// [`StreamReader::new`] with a line limit of its own, so that a test
    /// reaches the limit with a small record.
    pub(super) fn with_limit(mut inner: R, limit: usize) -> Result<Self, StreamError> {
        let mut buf = Vec::new();
        read_line(&mut inner, &mut buf, limit, 1, 0)?;
        if buf.starts_with(&BOM) {
            return Err(StreamError::Bom);
        }
        check_line(&buf, 1)?;
        let vault = parse_header(&buf)?;
        let mut reader = Self {
            inner,
            vault,
            limit,
            buf,
            line: 1,
            records: 0,
            state: State::Open,
        };
        reader.release_buffer();
        Ok(reader)
    }

    /// The vault the stream says it holds. Whether that is the vault the caller
    /// means is the caller's decision, made over this value.
    pub fn vault_id(&self) -> VaultId {
        self.vault
    }

    /// The number of records returned so far.
    pub fn records_read(&self) -> u64 {
        self.records
    }

    /// The next record in file order. `Ok(None)` comes only after the footer
    /// was read, its version and count checked, and the end of the input
    /// reached: it means the stream ended whole and nothing else, and it is
    /// returned again by every later call. After an error every later call
    /// returns [`StreamError::Failed`].
    ///
    /// A record is returned before the end of the input is seen. A caller that
    /// must not act on a stream that was cut reads to `Ok(None)` before it acts,
    /// or acts in a way that repeats safely.
    ///
    /// # Errors
    ///
    /// Any [`StreamError`] a line can give: see the module doc.
    ///
    /// The two ingest keys of a record are ignored, whatever they hold, and
    /// may be absent: the store that takes the entry numbers it itself.
    ///
    /// The `entry_id` of the record is recomputed from the entry the record
    /// holds, and a record whose identifier is another is refused with
    /// [`FieldError::EntryIdMismatch`], so an entry read here is one whose
    /// identifier is its own.
    pub fn next_record(&mut self) -> Result<Option<Entry>, StreamError> {
        self.next_with(entry_of)
    }

    /// The next record as a stored entry, with the ingest sequence and the time
    /// of ingest the stream carries. Everything else is as for
    /// [`StreamReader::next_record`]: the same reading, checks and end.
    ///
    /// Both ingest keys are required and not `null`: a record without them is
    /// [`StreamError::NotStored`], naming the key. A value that is not a
    /// positive ingest sequence, or not a time in the one form, is
    /// [`StreamError::Field`].
    ///
    /// A caller uses this entry or [`StreamReader::next_record`] for a whole
    /// stream, not both.
    ///
    /// # Errors
    ///
    /// Any [`StreamError`] a line can give: see the module doc.
    pub fn next_stored(&mut self) -> Result<Option<StoredEntry>, StreamError> {
        self.next_with(stored_of)
    }

    /// The body of both entries: the state check, one step, and the failure
    /// that ends the reader.
    fn next_with<T>(
        &mut self,
        record: impl FnOnce(RecordIn<'_>, u64) -> Result<T, StreamError>,
    ) -> Result<Option<T>, StreamError> {
        match self.state {
            State::Failed => return Err(StreamError::Failed),
            State::Ended => return Ok(None),
            State::Open => {}
        }
        let next = self.advance(record);
        if next.is_err() {
            self.state = State::Failed;
        }
        next
    }

    /// Reads and decodes one line, and settles the end of the stream when that
    /// line is the footer.
    fn advance<T>(
        &mut self,
        record: impl FnOnce(RecordIn<'_>, u64) -> Result<T, StreamError>,
    ) -> Result<Option<T>, StreamError> {
        let line = self.line.saturating_add(1);
        read_line(
            &mut self.inner,
            &mut self.buf,
            self.limit,
            line,
            self.records,
        )?;
        check_line(&self.buf, line)?;
        let step = decode(&self.buf, line, record);
        self.release_buffer();
        self.line = line;
        match step? {
            Step::Record(item) => {
                self.records = self.records.saturating_add(1);
                Ok(Some(item))
            }
            Step::Footer(footer) => {
                if footer.count != self.records {
                    return Err(StreamError::CountMismatch {
                        declared: footer.count,
                        read: self.records,
                    });
                }
                if self.inner.fill_buf()?.is_empty() {
                    self.state = State::Ended;
                    Ok(None)
                } else {
                    Err(StreamError::AfterFooter {
                        line: line.saturating_add(1),
                    })
                }
            }
        }
    }

    /// Empties the line buffer and gives back its memory if one line made it
    /// large.
    fn release_buffer(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > KEEP_BUFFER {
            self.buf.shrink_to(KEEP_BUFFER);
        }
    }
}

/// Reads one line of `inner` into `buf`, without its line feed.
///
/// At most the limit, the line feed and one byte more are read, so a line past
/// the limit is seen to be over it and refused without being read whole. An
/// input that ends before a line feed, with nothing or with part of a line,
/// ended before the footer.
fn read_line<R: BufRead>(
    inner: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
    line: u64,
    records: u64,
) -> Result<(), StreamError> {
    buf.clear();
    let window = widen(limit.saturating_add(2));
    inner.by_ref().take(window).read_until(b'\n', buf)?;
    let ended = buf.last() == Some(&b'\n');
    if buf.len().saturating_sub(usize::from(ended)) > limit {
        return Err(StreamError::LineTooLong { line });
    }
    if !ended {
        return Err(StreamError::CutShort { records });
    }
    buf.pop();
    Ok(())
}

/// Refuses a blank line and a line with a carriage return in it. A raw `\r` in
/// a JSON line can only be whitespace, since a string must escape it, and the
/// format has none.
fn check_line(line_bytes: &[u8], line: u64) -> Result<(), StreamError> {
    if line_bytes.is_empty() {
        return Err(StreamError::BlankLine { line });
    }
    if line_bytes.contains(&b'\r') {
        return Err(StreamError::CarriageReturn { line });
    }
    Ok(())
}

/// The text of a line. The whole line is checked here, once, so that a value
/// the JSON reader skips without looking at it is still UTF-8.
fn utf8(bytes: &[u8], line: u64) -> Result<&str, StreamError> {
    std::str::from_utf8(bytes)
        .map_err(|error| json_error(line, <serde_json::Error as serde::de::Error>::custom(error)))
}

/// The error for a line the JSON reader refused.
fn json_error(line: u64, source: serde_json::Error) -> StreamError {
    StreamError::Json {
        line,
        source: JsonError::new(source),
    }
}

/// The error for a field of a line that broke its rule.
fn field_error(line: u64, (field, cause): (&'static str, FieldError)) -> StreamError {
    StreamError::Field { line, field, cause }
}

/// The vault of a header line.
///
/// The line is read in two passes: the probe finds the version key alone, so
/// that a header of another version that added a key is an unknown version and
/// not a refusal of its shape, and a line without the key is not a header;
/// then the strict pass reads the whole header.
fn parse_header(bytes: &[u8]) -> Result<VaultId, StreamError> {
    let text = utf8(bytes, 1)?;
    let probe: HeaderProbe = serde_json::from_str(text).map_err(|e| json_error(1, e))?;
    match probe.sesslog_stream {
        None => return Err(StreamError::NotHeader),
        Some(found) if found != STREAM_VERSION => {
            return Err(StreamError::UnknownVersion { found });
        }
        Some(_) => {}
    }
    let header: HeaderDto<'_> = serde_json::from_str(text).map_err(|e| json_error(1, e))?;
    dto::vault(&header).map_err(|e| field_error(1, e))
}

/// Tells a footer from a record, and parses it strictly.
///
/// The probe pass looks for the footer's key alone and skips everything else
/// without holding it; when the key is there the line is a footer, of a version
/// that must be [`STREAM_VERSION`], and otherwise a record.
fn parse_line(text: &str, line: u64) -> Result<Line<'_>, StreamError> {
    let probe: LineProbe = serde_json::from_str(text).map_err(|e| json_error(line, e))?;
    match probe.sesslog_stream_end {
        None => serde_json::from_str(text)
            .map(Line::Record)
            .map_err(|e| json_error(line, e)),
        Some(found) if found != STREAM_VERSION => Err(StreamError::UnknownVersion { found }),
        Some(_) => serde_json::from_str(text)
            .map(Line::Footer)
            .map_err(|e| json_error(line, e)),
    }
}

/// Decodes a line to a record, by the mapper of the reader's entry, or the
/// footer.
fn decode<T>(
    bytes: &[u8],
    line: u64,
    record: impl FnOnce(RecordIn<'_>, u64) -> Result<T, StreamError>,
) -> Result<Step<T>, StreamError> {
    match parse_line(utf8(bytes, line)?, line)? {
        Line::Record(parsed) => record(parsed, line).map(Step::Record),
        Line::Footer(footer) => Ok(Step::Footer(footer)),
    }
}

/// The mapper of [`StreamReader::next_record`]: the entry of a record.
fn entry_of(record: RecordIn<'_>, line: u64) -> Result<Entry, StreamError> {
    dto::record_in(record).map_err(|e| field_error(line, e))
}

/// The mapper of [`StreamReader::next_stored`]: the stored entry of a record.
fn stored_of(record: RecordIn<'_>, line: u64) -> Result<StoredEntry, StreamError> {
    dto::stored_in(record).map_err(|refused| match refused {
        Refused::Missing(field) => StreamError::NotStored { line, field },
        Refused::Field(field, cause) => field_error(line, (field, cause)),
    })
}

#[cfg(test)]
mod tests {
    use crate::domain::{
        EntryParts, Host, IngestSeq, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source,
        StreamId, Timestamp,
    };

    use super::super::StreamWriter;
    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn vault() -> VaultId {
        VaultId::from_array([0x22; 16])
    }

    /// An entry of invented text, whose slot, sequence and text come from `tag`.
    fn entry(tag: u8) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("session-a").unwrap(),
            parent_session: None,
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new(format!("slot-{tag}")).unwrap(),
            seq: Sequence::new(i64::from(tag)),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: time(1_000_000),
            raw: Raw::new(format!("line {tag}").into_bytes()).unwrap(),
        })
    }

    fn stored(tag: u8, ingest: i64, micros: i64) -> StoredEntry {
        StoredEntry::new(entry(tag), IngestSeq::new(ingest).unwrap(), time(micros))
    }

    fn write_stored(entries: &[StoredEntry]) -> Vec<u8> {
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        for entry in entries {
            writer.write_stored(entry).unwrap();
        }
        writer.finish().unwrap()
    }

    /// A stream of the one record of `entry`, with its two ingest keys
    /// replaced by `ingest` (a JSON text of members, or empty for none).
    fn with_ingest(ingest: &str) -> Vec<u8> {
        let text = String::from_utf8(write_stored(&[stored(1, 5, 7)])).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let record = &lines[1];
        let cut = record.find(r#","ingest_seq""#).unwrap();
        lines[1] = format!("{}{}}}", &record[..cut], ingest);
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>()
            .into_bytes()
    }

    fn read_stored(bytes: &[u8]) -> Result<Vec<StoredEntry>, StreamError> {
        let mut reader = StreamReader::new(bytes)?;
        let mut entries = Vec::new();
        while let Some(entry) = reader.next_stored()? {
            entries.push(entry);
        }
        Ok(entries)
    }

    fn read_records(bytes: &[u8]) -> Result<Vec<Entry>, StreamError> {
        let mut reader = StreamReader::new(bytes)?;
        let mut entries = Vec::new();
        while let Some(entry) = reader.next_record()? {
            entries.push(entry);
        }
        Ok(entries)
    }

    #[test]
    fn stored_entries_come_back_with_their_ingest_values_to_the_microsecond() {
        let entries = vec![
            stored(1, 1, 0),
            stored(2, 40, 951_827_696_789_012),
            stored(3, i64::MAX, Timestamp::MAX.unix_micros()),
        ];
        assert_eq!(read_stored(&write_stored(&entries)).unwrap(), entries);
    }

    #[test]
    fn an_empty_stream_is_read_to_its_end_by_both_entries() {
        let bytes = write_stored(&[]);
        assert!(read_stored(&bytes).unwrap().is_empty());
        assert!(read_records(&bytes).unwrap().is_empty());
    }

    #[test]
    fn a_null_or_an_absent_ingest_key_is_not_stored_and_names_the_key() {
        for (ingest, field) in [
            (
                r#","ingest_seq":null,"ingested_at":"1970-01-01T00:00:00.000007Z""#,
                "ingest_seq",
            ),
            (
                r#","ingested_at":"1970-01-01T00:00:00.000007Z""#,
                "ingest_seq",
            ),
            (r#","ingest_seq":5,"ingested_at":null"#, "ingested_at"),
            (r#","ingest_seq":5"#, "ingested_at"),
            ("", "ingest_seq"),
        ] {
            match read_stored(&with_ingest(ingest)).unwrap_err() {
                StreamError::NotStored { line, field: found } => {
                    assert_eq!((line, found), (2, field), "{ingest}");
                }
                other => panic!("not a NotStored: {other:?}"),
            }
        }
    }

    #[test]
    fn a_stream_of_unnumbered_entries_is_not_stored() {
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        writer.write_entry(&entry(1)).unwrap();
        let bytes = writer.finish().unwrap();
        assert!(matches!(
            read_stored(&bytes),
            Err(StreamError::NotStored {
                line: 2,
                field: "ingest_seq"
            })
        ));
    }

    #[test]
    fn an_ingest_value_of_the_wrong_form_is_a_field_error_naming_the_key() {
        let time_ok = r#""ingested_at":"1970-01-01T00:00:00.000007Z""#;
        for (ingest, field) in [
            (format!(r#","ingest_seq":0,{time_ok}"#), "ingest_seq"),
            (format!(r#","ingest_seq":-3,{time_ok}"#), "ingest_seq"),
            (format!(r#","ingest_seq":"5",{time_ok}"#), "ingest_seq"),
            (format!(r#","ingest_seq":1.5,{time_ok}"#), "ingest_seq"),
            (format!(r#","ingest_seq":[1],{time_ok}"#), "ingest_seq"),
            (
                format!(r#","ingest_seq":18446744073709551615,{time_ok}"#),
                "ingest_seq",
            ),
            (
                r#","ingest_seq":5,"ingested_at":7"#.to_owned(),
                "ingested_at",
            ),
            (
                r#","ingest_seq":5,"ingested_at":"1970-01-01T00:00:00Z""#.to_owned(),
                "ingested_at",
            ),
            (
                r#","ingest_seq":5,"ingested_at":{"a":1}"#.to_owned(),
                "ingested_at",
            ),
        ] {
            match read_stored(&with_ingest(&ingest)).unwrap_err() {
                StreamError::Field {
                    line, field: found, ..
                } => {
                    assert_eq!((line, found), (2, field), "{ingest}");
                }
                other => panic!("not a field error: {other:?}"),
            }
        }
    }

    #[test]
    fn next_record_ignores_the_ingest_keys_whatever_they_hold() {
        let expected = vec![entry(1)];
        for ingest in [
            r#","ingest_seq":null,"ingested_at":null"#,
            r#","ingest_seq":"text","ingested_at":7"#,
            r#","ingest_seq":-7,"ingested_at":{"a":[1,2]}"#,
            r#","ingest_seq":1.5"#,
            "",
        ] {
            assert_eq!(
                read_records(&with_ingest(ingest)).unwrap(),
                expected,
                "{ingest}"
            );
        }
    }

    #[test]
    fn a_failed_next_stored_fails_every_later_call() {
        let bytes = with_ingest("");
        let mut reader = StreamReader::new(bytes.as_slice()).unwrap();
        assert!(matches!(
            reader.next_stored(),
            Err(StreamError::NotStored { .. })
        ));
        assert!(matches!(reader.next_stored(), Err(StreamError::Failed)));
        assert!(matches!(reader.next_record(), Err(StreamError::Failed)));
    }
}
