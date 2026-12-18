//! What the hosted service and its client must agree on, beside the stream
//! format: two limits of a body, the text of the cursors, and the header by
//! which a search says what it honours ([`SEARCH_HONOURS`]).
//!
//! The header by which a search that filters by a tag says where the derived
//! tags stand ([`TAGS_STANDING`]), its text ([`tags_standing_to_text`]) and what
//! an absent header means ([`tags_told`]) are here too.
//!
//! Each value is written once, here, and the service and the client both read
//! it from here. A client that copied one would carry a second statement of it,
//! and a test that compared the copies would only show that two statements
//! agree today.
//!
//! # The limits
//!
//! [`BATCH_LIMIT`] is the most bytes a batch body has, 8 MiB. [`RESPONSE_BUDGET`]
//! is the bytes a response body reaches before the service cuts the page; it is
//! defined as [`BATCH_LIMIT`], since the meaning is the same: a body of records
//! is no larger than the largest batch body, so a client that holds a batch it
//! sends can hold a page it reads. If the two ever need to differ, the
//! definition of [`RESPONSE_BUDGET`] changes in this one place.
//!
//! # The cursors
//!
//! A cursor is bytes written in the stream format's one text for binary
//! ([`binary_to_text`]). The first byte is the kind, which is the version and
//! the type of the cursor, so a later form gets a new byte. The numbers are
//! big-endian, and a text is its UTF-8 bytes after a length:
//!
//! ```text
//! session scan   [1][source_len: u8][source: its canonical name]
//!                [session_len: u16 BE][session: its text]
//!                [stream_len: u16 BE][stream: its text]
//!                [seq: i64 BE][ingest_seq: i64 BE]
//!
//! search         [2][ingest_seq: i64 BE]
//!
//! search by time [4][time: i64 BE, Unix microseconds][ingest_seq: i64 BE]
//! ```
//!
//! Kind 3 is the cursor of the service's session list, which the service
//! writes itself. A range cursor has no text here: it is the plain ingest
//! sequence it holds, and the interface that carries it writes the number.
//!
//! # Flow
//!
//! ```text
//! session_cursor_to_text(&scan, &cursor) ──> text
//!
//! text ──> session_cursor_from_text(text, &scan)
//!            │ not canonical base64url ──────────────────> Text
//!            │ another kind ─────────────────────────────> Kind
//!            │ a length runs past the end, or bytes
//!            │ are left over ────────────────────────────> Length
//!            │ source, session, stream or ingest
//!            │ sequence no value ────────────────────────> Value
//!            │ another source, session, or stream ───────> OtherScan
//!            ▼
//!       SessionCursor
//!
//! search_cursor_to_text(cursor) ──> text
//!
//! text ──> search_cursor_from_text(text)
//!            │ Text, Kind, Length, Value as above
//!            ▼
//!       SearchCursor
//!
//! time_cursor_to_text(cursor) ──> text ──> time_cursor_from_text(text) ──> TimeCursor
//!            (the errors of a search cursor; a time outside the domain's is Value)
//! ```
//!
//! # Invariants
//!
//! - A cursor is parsed and validated, not signed. It holds only values the
//!   client has already received in records and points at a position in a read
//!   that the same API key may make from the start anyway, so a forged but
//!   well-formed cursor reads nothing it may not read.
//! - A session cursor is bound to its scan: its source and session are those of
//!   the scan, and its stream is the scan's when the scan names one. A cursor of
//!   one session is refused on another rather than starting at a meaningless
//!   place.
//! - A search cursor is not bound to a query: it names a place in the arrival
//!   order, and any query may continue from it. A time cursor names a place in
//!   the order by time in the same way, and is another kind: a cursor of one
//!   order is refused by a search in the other.
//! - A text has one cursor and a cursor has one text: the reader refuses what
//!   the writer does not write.
//!
//! # Errors
//!
//! [`SessionCursorTextError`] and [`SearchCursorTextError`] say which check a
//! text failed. None of their variants holds the text that was refused. A
//! client that gets one for a text it made itself has a bug; a service that gets
//! one answers `400 bad_cursor`.

use crate::app::{SessionScan, TagsStanding, TagsTold};
use crate::domain::{
    IngestSeq, SearchCursor, Sequence, SessionCursor, SessionId, Source, StreamId, TimeCursor,
    Timestamp,
};

use super::stream::{binary_from_text, binary_to_text};

/// The most bytes a batch body has: 8 MiB. It is the issue's own number.
pub const BATCH_LIMIT: usize = 8 * 1024 * 1024;

/// The bytes a response body reaches before the page is cut: the same as
/// [`BATCH_LIMIT`], not a second 8 MiB. If the two ever need to differ, this
/// definition changes in one place.
pub const RESPONSE_BUDGET: usize = BATCH_LIMIT;

/// The header with which the service says, on every answer of a search, what
/// of a search it honours: [`SEARCH_HONOURS_VALUE`]. A service older than the
/// tags sends none and ignores `tag`, `session_tag` and `order`, so a client
/// that asked for one of them refuses an answer without it. The value is a list
/// separated by commas; a later service may list more, and a client looks only
/// for the members it used.
pub const SEARCH_HONOURS: &str = "sesslog-search-honours";

/// The value of [`SEARCH_HONOURS`]: the tag filters of the entry and of its
/// session, and the order.
pub const SEARCH_HONOURS_VALUE: &str = "tag,session_tag,order";

/// The header with which the service says, on the answer of a search that
/// filters by a tag, where the derived tags stand ([`TagsStanding`]): the text
/// of [`tags_standing_to_text`]. A search that filters by no tag has none. A
/// service older than this sends none either, and the client reads an absent
/// header as [`TagsTold::NotSaid`] ([`tags_told`]).
pub const TAGS_STANDING: &str = "sesslog-tags-standing";

/// The text of a [`TagsStanding`] on the wire: in the header
/// [`TAGS_STANDING`] and in the JSON of the route that answers it.
pub fn tags_standing_to_text(standing: TagsStanding) -> &'static str {
    match standing {
        TagsStanding::NotThrough => "not-through",
        TagsStanding::Changing => "changing",
        TagsStanding::Current => "current",
    }
}

/// What a client was told by a header value of [`TAGS_STANDING`], or by its
/// absence (`None`). An absent header, a value that is not text and a text that
/// is none of the three of [`tags_standing_to_text`] are all
/// [`TagsTold::NotSaid`]: a service older than this says nothing, a later one
/// may say what this client does not know, and neither is a claim that the
/// tags are current.
pub fn tags_told(text: Option<&str>) -> TagsTold {
    match text {
        Some("not-through") => TagsTold::Said(TagsStanding::NotThrough),
        Some("changing") => TagsTold::Said(TagsStanding::Changing),
        Some("current") => TagsTold::Said(TagsStanding::Current),
        _ => TagsTold::NotSaid,
    }
}

/// The kind byte of a session cursor.
const SESSION_KIND: u8 = 1;

/// The kind byte of a search cursor.
const SEARCH_KIND: u8 = 2;

/// The kind byte of a cursor of a search by time. Kind 3 is the service's
/// session list.
const TIME_KIND: u8 = 4;

/// A session cursor's text was refused. It holds none of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionCursorTextError {
    /// The text is not the one canonical text of some bytes.
    #[error("the cursor is not canonical base64url")]
    Text,
    /// The cursor is of another kind, or of a form this version does not know.
    #[error("the cursor is of another kind")]
    Kind,
    /// The bytes are not as long as the cursor's own fields say.
    #[error("the cursor has the wrong length")]
    Length,
    /// A value of the cursor is no domain value: a source that is none, a
    /// session or a stream that is no label, an ingest sequence below 1.
    #[error("the cursor holds a value that is not valid")]
    Value,
    /// The cursor is well formed but belongs to another scan.
    #[error("the cursor is not of this scan")]
    OtherScan,
}

/// A search cursor's text was refused. It holds none of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SearchCursorTextError {
    /// The text is not the one canonical text of some bytes.
    #[error("the cursor is not canonical base64url")]
    Text,
    /// The cursor is of another kind, or of a form this version does not know.
    #[error("the cursor is of another kind")]
    Kind,
    /// The bytes are not as long as the cursor is.
    #[error("the cursor has the wrong length")]
    Length,
    /// The ingest sequence of the cursor is below 1.
    #[error("the cursor holds a value that is not valid")]
    Value,
}

/// A length as the byte that holds it. Every source name is a few characters,
/// so the saturation is never reached.
fn length_byte(len: usize) -> u8 {
    // arch-lint: allow(no-silent-result-drop) reason="a length over a byte saturates by design; a source name is never so long"
    u8::try_from(len).unwrap_or(u8::MAX)
}

/// A length as the two bytes that hold it. A label is at most 512 bytes, so the
/// saturation is never reached.
fn length_word(len: usize) -> u16 {
    // arch-lint: allow(no-silent-result-drop) reason="a length over two bytes saturates by design; a label is never so long"
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// Bytes read from the front, each read refused (`None`) when too few are
/// left.
struct Front<'a>(&'a [u8]);

impl<'a> Front<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn word(&mut self) -> Option<u16> {
        let &[high, low] = self.take(2)? else {
            return None;
        };
        Some(u16::from_be_bytes([high, low]))
    }

    fn number(&mut self) -> Option<i64> {
        let &[a, b, c, d, e, f, g, h] = self.take(8)? else {
            return None;
        };
        Some(i64::from_be_bytes([a, b, c, d, e, f, g, h]))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The text of the cursor to go on with in the session scan `scan`.
///
/// It takes the scan because the cursor holds its source and session.
pub fn session_cursor_to_text(scan: &SessionScan, cursor: &SessionCursor) -> String {
    let source = scan.source.as_str().as_bytes();
    let session = scan.session.as_str().as_bytes();
    let stream = cursor.stream().as_str().as_bytes();
    let fixed = 1 + 1 + 2 + 2 + 16;
    let mut bytes = Vec::with_capacity(fixed + source.len() + session.len() + stream.len());
    bytes.push(SESSION_KIND);
    bytes.push(length_byte(source.len()));
    bytes.extend_from_slice(source);
    bytes.extend_from_slice(&length_word(session.len()).to_be_bytes());
    bytes.extend_from_slice(session);
    bytes.extend_from_slice(&length_word(stream.len()).to_be_bytes());
    bytes.extend_from_slice(stream);
    bytes.extend_from_slice(&cursor.seq().get().to_be_bytes());
    bytes.extend_from_slice(&cursor.ingest_seq().get().to_be_bytes());
    binary_to_text(&bytes)
}

/// The session cursor a text holds, if it is a well-formed cursor of `scan`.
///
/// # Errors
///
/// [`SessionCursorTextError`], naming the first check the text failed.
pub fn session_cursor_from_text(
    text: &str,
    scan: &SessionScan,
) -> Result<SessionCursor, SessionCursorTextError> {
    use SessionCursorTextError::{Kind, Length, OtherScan, Text, Value};

    let bytes = binary_from_text(text).map_err(|_| Text)?;
    let mut front = Front(&bytes);
    if front.byte().ok_or(Length)? != SESSION_KIND {
        return Err(Kind);
    }
    let source_len = usize::from(front.byte().ok_or(Length)?);
    let source = front.take(source_len).ok_or(Length)?;
    let session_len = usize::from(front.word().ok_or(Length)?);
    let session = front.take(session_len).ok_or(Length)?;
    let stream_len = usize::from(front.word().ok_or(Length)?);
    let stream = front.take(stream_len).ok_or(Length)?;
    let seq = front.number().ok_or(Length)?;
    let ingest_seq = front.number().ok_or(Length)?;
    if !front.is_empty() {
        return Err(Length);
    }

    let source = std::str::from_utf8(source)
        .map_err(|_| Value)?
        .parse::<Source>()
        .map_err(|_| Value)?;
    let session =
        SessionId::new(std::str::from_utf8(session).map_err(|_| Value)?).map_err(|_| Value)?;
    let stream =
        StreamId::new(std::str::from_utf8(stream).map_err(|_| Value)?).map_err(|_| Value)?;
    let ingest_seq = IngestSeq::new(ingest_seq).map_err(|_| Value)?;

    if source != scan.source || session != scan.session {
        return Err(OtherScan);
    }
    if scan.stream.as_ref().is_some_and(|wanted| *wanted != stream) {
        return Err(OtherScan);
    }
    Ok(SessionCursor::new(stream, Sequence::new(seq), ingest_seq))
}

/// The text of the cursor to go on with in a search.
pub fn search_cursor_to_text(cursor: SearchCursor) -> String {
    let mut bytes = Vec::with_capacity(9);
    bytes.push(SEARCH_KIND);
    bytes.extend_from_slice(&cursor.ingest_seq().get().to_be_bytes());
    binary_to_text(&bytes)
}

/// The search cursor a text holds, if it is a well-formed one.
///
/// # Errors
///
/// [`SearchCursorTextError`], naming the first check the text failed.
pub fn search_cursor_from_text(text: &str) -> Result<SearchCursor, SearchCursorTextError> {
    use SearchCursorTextError::{Kind, Length, Text, Value};

    let bytes = binary_from_text(text).map_err(|_| Text)?;
    let mut front = Front(&bytes);
    if front.byte().ok_or(Length)? != SEARCH_KIND {
        return Err(Kind);
    }
    let ingest_seq = front.number().ok_or(Length)?;
    if !front.is_empty() {
        return Err(Length);
    }
    IngestSeq::new(ingest_seq)
        .map(SearchCursor::new)
        .map_err(|_| Value)
}

/// The text of the cursor to go on with in a search by time.
pub fn time_cursor_to_text(cursor: TimeCursor) -> String {
    let mut bytes = Vec::with_capacity(17);
    bytes.push(TIME_KIND);
    bytes.extend_from_slice(&cursor.time().unix_micros().to_be_bytes());
    bytes.extend_from_slice(&cursor.ingest_seq().get().to_be_bytes());
    binary_to_text(&bytes)
}

/// The time cursor a text holds, if it is a well-formed one.
///
/// # Errors
///
/// [`SearchCursorTextError`], naming the first check the text failed: a time
/// outside the domain's range or an ingest sequence below 1 is `Value`.
pub fn time_cursor_from_text(text: &str) -> Result<TimeCursor, SearchCursorTextError> {
    use SearchCursorTextError::{Kind, Length, Text, Value};

    let bytes = binary_from_text(text).map_err(|_| Text)?;
    let mut front = Front(&bytes);
    if front.byte().ok_or(Length)? != TIME_KIND {
        return Err(Kind);
    }
    let micros = front.number().ok_or(Length)?;
    let ingest_seq = front.number().ok_or(Length)?;
    if !front.is_empty() {
        return Err(Length);
    }
    let time = Timestamp::from_unix_micros(micros).map_err(|_| Value)?;
    let ingest_seq = IngestSeq::new(ingest_seq).map_err(|_| Value)?;
    Ok(TimeCursor::new(time, ingest_seq))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_standing_has_its_three_texts_and_each_reads_back() {
        let cases = [
            (TagsStanding::NotThrough, "not-through"),
            (TagsStanding::Changing, "changing"),
            (TagsStanding::Current, "current"),
        ];
        for (standing, text) in cases {
            assert_eq!(tags_standing_to_text(standing), text);
            assert_eq!(tags_told(Some(text)), TagsTold::Said(standing));
        }
        assert_eq!(TAGS_STANDING, "sesslog-tags-standing");
    }

    #[test]
    fn an_absent_or_unknown_header_says_nothing() {
        assert_eq!(tags_told(None), TagsTold::NotSaid);
        for text in ["", "Current", "current ", "done", "not_through", "1"] {
            assert_eq!(tags_told(Some(text)), TagsTold::NotSaid, "{text:?}");
        }
    }

    #[test]
    fn what_was_told_is_ordered_weakest_first_and_only_the_last_is_current() {
        let ordered = [
            TagsTold::NotSaid,
            TagsTold::Said(TagsStanding::NotThrough),
            TagsTold::Said(TagsStanding::Changing),
            TagsTold::Said(TagsStanding::Current),
        ];
        for pair in ordered.windows(2) {
            assert!(pair[0] < pair[1], "{:?} before {:?}", pair[0], pair[1]);
        }
        assert_eq!(ordered.iter().copied().min(), Some(TagsTold::NotSaid));
        let current: Vec<bool> = ordered.iter().map(|told| told.is_current()).collect();
        assert_eq!(current, [false, false, false, true]);
    }

    #[test]
    fn a_time_cursor_is_written_as_documented_round_trips_and_is_no_search_cursor() {
        let cursor = TimeCursor::new(
            Timestamp::from_unix_micros(-5).unwrap(),
            IngestSeq::new(258).unwrap(),
        );
        let text = time_cursor_to_text(cursor);
        let mut expected = vec![4];
        expected.extend_from_slice(&(-5_i64).to_be_bytes());
        expected.extend_from_slice(&258_i64.to_be_bytes());
        assert_eq!(binary_from_text(&text), Ok(expected));
        assert_eq!(time_cursor_from_text(&text), Ok(cursor));
        // The two orders' cursors are refused by each other.
        assert_eq!(
            search_cursor_from_text(&text),
            Err(SearchCursorTextError::Kind)
        );
        let search = search_cursor_to_text(SearchCursor::new(IngestSeq::new(5).unwrap()));
        assert_eq!(
            time_cursor_from_text(&search),
            Err(SearchCursorTextError::Kind)
        );
        // A byte short, a byte over, a time outside the domain, a sequence of 0.
        let short = binary_to_text(&[TIME_KIND, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            time_cursor_from_text(&short),
            Err(SearchCursorTextError::Length)
        );
        let mut over = binary_from_text(&text).unwrap();
        over.push(0);
        assert_eq!(
            time_cursor_from_text(&binary_to_text(&over)),
            Err(SearchCursorTextError::Length)
        );
        let mut far = vec![TIME_KIND];
        far.extend_from_slice(&i64::MAX.to_be_bytes());
        far.extend_from_slice(&1_i64.to_be_bytes());
        assert_eq!(
            time_cursor_from_text(&binary_to_text(&far)),
            Err(SearchCursorTextError::Value)
        );
        let mut zero = vec![TIME_KIND];
        zero.extend_from_slice(&0_i64.to_be_bytes());
        zero.extend_from_slice(&0_i64.to_be_bytes());
        assert_eq!(
            time_cursor_from_text(&binary_to_text(&zero)),
            Err(SearchCursorTextError::Value)
        );
        assert_eq!(
            time_cursor_from_text("not base64!"),
            Err(SearchCursorTextError::Text)
        );
    }

    fn scan(source: Source, session: &str, stream: Option<&str>) -> SessionScan {
        SessionScan {
            source,
            session: SessionId::new(session).unwrap(),
            stream: stream.map(|stream| StreamId::new(stream).unwrap()),
        }
    }

    fn position(stream: &str, seq: i64, ingest: i64) -> SessionCursor {
        SessionCursor::new(
            StreamId::new(stream).unwrap(),
            Sequence::new(seq),
            IngestSeq::new(ingest).unwrap(),
        )
    }

    /// The bytes of the session cursor of a known position.
    fn session_bytes() -> Vec<u8> {
        let scan = scan(Source::ClaudeCode, "s1", None);
        binary_from_text(&session_cursor_to_text(&scan, &position("main", -3, 40))).unwrap()
    }

    /// The text of a session cursor made by hand, for the refusals the encoder
    /// never writes.
    fn session_text(edit: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut bytes = session_bytes();
        edit(&mut bytes);
        binary_to_text(&bytes)
    }

    #[test]
    fn the_response_budget_is_the_batch_limit() {
        assert_eq!(RESPONSE_BUDGET, BATCH_LIMIT);
        assert_eq!(BATCH_LIMIT, 8 * 1024 * 1024);
    }

    #[test]
    fn a_session_cursor_is_written_as_documented() {
        let mut expected = vec![1, 11];
        expected.extend_from_slice(b"claude-code");
        expected.extend_from_slice(&[0, 2]);
        expected.extend_from_slice(b"s1");
        expected.extend_from_slice(&[0, 4]);
        expected.extend_from_slice(b"main");
        expected.extend_from_slice(&(-3_i64).to_be_bytes());
        expected.extend_from_slice(&40_i64.to_be_bytes());
        assert_eq!(session_bytes(), expected);
    }

    #[test]
    fn a_session_cursor_round_trips_for_each_source_and_a_negative_sequence() {
        for source in Source::ALL {
            let scan = scan(source, "s1", Some("main"));
            let cursor = position("main", -3, 40);
            let text = session_cursor_to_text(&scan, &cursor);
            assert_eq!(session_cursor_from_text(&text, &scan), Ok(cursor));
        }
        let all_streams = scan(Source::OpenCode, "s1", None);
        let cursor = position("side", i64::MIN, i64::MAX);
        assert_eq!(
            session_cursor_from_text(&session_cursor_to_text(&all_streams, &cursor), &all_streams),
            Ok(cursor)
        );
    }

    #[test]
    fn a_session_cursor_holds_labels_with_any_character_and_the_longest_label() {
        let long = "あ".repeat(170);
        let scan = scan(Source::ClaudeCode, &long, None);
        for stream in [long.as_str(), "\u{1F600} with \"quotes\"\n", "a"] {
            let cursor = position(stream, 7, 9);
            let text = session_cursor_to_text(&scan, &cursor);
            assert_eq!(session_cursor_from_text(&text, &scan), Ok(cursor));
        }
    }

    #[test]
    fn a_cursor_of_another_scan_is_refused() {
        let scan_a = scan(Source::ClaudeCode, "s1", None);
        let text = session_cursor_to_text(&scan_a, &position("main", 0, 5));
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::OpenCode, "s1", None)),
            Err(SessionCursorTextError::OtherScan),
            "another source"
        );
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::ClaudeCode, "s9", None)),
            Err(SessionCursorTextError::OtherScan),
            "another session"
        );
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::ClaudeCode, "s1", Some("side"))),
            Err(SessionCursorTextError::OtherScan),
            "another stream"
        );
        assert!(
            session_cursor_from_text(&text, &scan(Source::ClaudeCode, "s1", Some("main"))).is_ok()
        );
    }

    #[test]
    fn another_kind_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        for kind in [0, 2, 3] {
            let text = session_text(|bytes| bytes[0] = kind);
            assert_eq!(
                session_cursor_from_text(&text, &scan),
                Err(SessionCursorTextError::Kind),
                "kind {kind}"
            );
        }
    }

    #[test]
    fn a_character_changed_or_a_byte_dropped_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let text = session_cursor_to_text(&scan, &position("main", 0, 5));
        // The first character holds the kind, the fourth the source's name.
        for index in [0, 4] {
            let mut chars: Vec<char> = text.chars().collect();
            chars[index] = if chars[index] == 'A' { 'B' } else { 'A' };
            let changed: String = chars.into_iter().collect();
            assert!(
                session_cursor_from_text(&changed, &scan).is_err(),
                "character {index}"
            );
        }
        // The text is as long as its bytes need: one more character is no
        // text of any bytes, or leaves bytes over.
        let padded = format!("{text}=");
        assert_eq!(
            session_cursor_from_text(&padded, &scan),
            Err(SessionCursorTextError::Text)
        );
        let dropped = session_text(|bytes| {
            bytes.pop();
        });
        assert_eq!(
            session_cursor_from_text(&dropped, &scan),
            Err(SessionCursorTextError::Length)
        );
        let extra = session_text(|bytes| bytes.push(0));
        assert_eq!(
            session_cursor_from_text(&extra, &scan),
            Err(SessionCursorTextError::Length)
        );
        assert_eq!(
            session_cursor_from_text("", &scan),
            Err(SessionCursorTextError::Length)
        );
        assert_eq!(
            session_cursor_from_text("not base64!", &scan),
            Err(SessionCursorTextError::Text)
        );
    }

    #[test]
    fn a_length_past_the_end_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let past_the_end = session_text(|bytes| bytes[1] = 200);
        assert_eq!(
            session_cursor_from_text(&past_the_end, &scan),
            Err(SessionCursorTextError::Length)
        );
        // A session length that runs into the stream and the numbers.
        let session_too_long = session_text(|bytes| bytes[14] = 0xFF);
        assert_eq!(
            session_cursor_from_text(&session_too_long, &scan),
            Err(SessionCursorTextError::Length)
        );
        let only_the_kind = binary_to_text(&[SESSION_KIND]);
        assert_eq!(
            session_cursor_from_text(&only_the_kind, &scan),
            Err(SessionCursorTextError::Length)
        );
    }

    #[test]
    fn a_value_that_is_no_domain_value_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let unknown_source = session_text(|bytes| bytes[2] = b'X');
        assert_eq!(
            session_cursor_from_text(&unknown_source, &scan),
            Err(SessionCursorTextError::Value)
        );
        let not_utf8 = session_text(|bytes| bytes[2] = 0xFF);
        assert_eq!(
            session_cursor_from_text(&not_utf8, &scan),
            Err(SessionCursorTextError::Value)
        );
        // An empty session: its length set to 0 and its two bytes left as the
        // length of the stream, so build the bytes by hand.
        let mut empty_session = vec![SESSION_KIND, 11];
        empty_session.extend_from_slice(b"claude-code");
        empty_session.extend_from_slice(&[0, 0]);
        empty_session.extend_from_slice(&[0, 4]);
        empty_session.extend_from_slice(b"main");
        empty_session.extend_from_slice(&0_i64.to_be_bytes());
        empty_session.extend_from_slice(&1_i64.to_be_bytes());
        assert_eq!(
            session_cursor_from_text(&binary_to_text(&empty_session), &scan),
            Err(SessionCursorTextError::Value)
        );
        // A stream with a NUL character.
        let nul_stream = session_text(|bytes| {
            let at = bytes.len() - 16 - 1;
            bytes[at] = 0;
        });
        assert_eq!(
            session_cursor_from_text(&nul_stream, &scan),
            Err(SessionCursorTextError::Value)
        );
        // An ingest sequence below 1: the last eight bytes zero.
        let zero_ingest = session_text(|bytes| {
            let end = bytes.len();
            bytes[end - 8..].fill(0);
        });
        assert_eq!(
            session_cursor_from_text(&zero_ingest, &scan),
            Err(SessionCursorTextError::Value)
        );
    }

    #[test]
    fn a_search_cursor_is_written_as_documented_and_round_trips() {
        let cursor = SearchCursor::new(IngestSeq::new(258).unwrap());
        let text = search_cursor_to_text(cursor);
        let mut expected = vec![2];
        expected.extend_from_slice(&258_i64.to_be_bytes());
        assert_eq!(binary_from_text(&text), Ok(expected));
        assert_eq!(search_cursor_from_text(&text), Ok(cursor));
        for number in [1, 2, i64::MAX] {
            let cursor = SearchCursor::new(IngestSeq::new(number).unwrap());
            assert_eq!(
                search_cursor_from_text(&search_cursor_to_text(cursor)),
                Ok(cursor)
            );
        }
    }

    #[test]
    fn a_search_cursor_text_is_refused_when_it_is_not_the_one_text() {
        let good = search_cursor_to_text(SearchCursor::new(IngestSeq::new(5).unwrap()));
        assert_eq!(
            search_cursor_from_text("not base64!"),
            Err(SearchCursorTextError::Text)
        );
        assert_eq!(
            search_cursor_from_text(&format!("{good}=")),
            Err(SearchCursorTextError::Text)
        );
        assert_eq!(
            search_cursor_from_text(""),
            Err(SearchCursorTextError::Length)
        );
        // Another kind: a session cursor is no search cursor, and the other way.
        assert_eq!(
            search_cursor_from_text(&session_text(|_| {})),
            Err(SearchCursorTextError::Kind)
        );
        let search_as_kind_one = {
            let mut bytes = binary_from_text(&good).unwrap();
            bytes[0] = SESSION_KIND;
            binary_to_text(&bytes)
        };
        assert_eq!(
            session_cursor_from_text(&search_as_kind_one, &scan(Source::ClaudeCode, "s1", None)),
            Err(SessionCursorTextError::Length)
        );
        // A byte short, a byte over.
        let short = binary_to_text(&[SEARCH_KIND, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(
            search_cursor_from_text(&short),
            Err(SearchCursorTextError::Length)
        );
        let over = binary_to_text(&[SEARCH_KIND, 0, 0, 0, 0, 0, 0, 0, 5, 0]);
        assert_eq!(
            search_cursor_from_text(&over),
            Err(SearchCursorTextError::Length)
        );
    }

    #[test]
    fn a_search_cursor_below_one_is_refused() {
        for number in [0_i64, -1, i64::MIN] {
            let mut bytes = vec![SEARCH_KIND];
            bytes.extend_from_slice(&number.to_be_bytes());
            assert_eq!(
                search_cursor_from_text(&binary_to_text(&bytes)),
                Err(SearchCursorTextError::Value),
                "{number}"
            );
        }
    }

    #[test]
    fn every_error_has_its_own_message() {
        let session = [
            SessionCursorTextError::Text,
            SessionCursorTextError::Kind,
            SessionCursorTextError::Length,
            SessionCursorTextError::Value,
            SessionCursorTextError::OtherScan,
        ];
        let messages: std::collections::HashSet<String> =
            session.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), session.len());
        let search = [
            SearchCursorTextError::Text,
            SearchCursorTextError::Kind,
            SearchCursorTextError::Length,
            SearchCursorTextError::Value,
        ];
        let messages: std::collections::HashSet<String> =
            search.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), search.len());
    }
}
