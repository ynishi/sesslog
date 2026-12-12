//! The reader of the stream format.
//!
//! The module doc of [`super`] states the format, the flow and the errors; this
//! module adds how a line is read and told apart.

use std::io::{BufRead, Read};

use crate::domain::{Envelope, VaultId};

use super::dto::{self, FooterDto, HeaderDto, HeaderProbe, LineProbe, RecordIn};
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

/// What a line decoded to: the envelope of a record, or the footer.
// One value lives for one line, as with `Line`.
#[allow(clippy::large_enum_variant)]
enum Step {
    Record(Envelope),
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
    pub fn next_record(&mut self) -> Result<Option<Envelope>, StreamError> {
        match self.state {
            State::Failed => return Err(StreamError::Failed),
            State::Ended => return Ok(None),
            State::Open => {}
        }
        let next = self.advance();
        if next.is_err() {
            self.state = State::Failed;
        }
        next
    }

    /// Reads and decodes one line, and settles the end of the stream when that
    /// line is the footer.
    fn advance(&mut self) -> Result<Option<Envelope>, StreamError> {
        let line = self.line.saturating_add(1);
        read_line(
            &mut self.inner,
            &mut self.buf,
            self.limit,
            line,
            self.records,
        )?;
        check_line(&self.buf, line)?;
        let step = decode(&self.buf, line);
        self.release_buffer();
        self.line = line;
        match step? {
            Step::Record(envelope) => {
                self.records = self.records.saturating_add(1);
                Ok(Some(envelope))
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

/// Decodes a line to an envelope or the footer.
fn decode(bytes: &[u8], line: u64) -> Result<Step, StreamError> {
    match parse_line(utf8(bytes, line)?, line)? {
        Line::Record(record) => dto::record_in(record)
            .map(Step::Record)
            .map_err(|e| field_error(line, e)),
        Line::Footer(footer) => Ok(Step::Footer(footer)),
    }
}
