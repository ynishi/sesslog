//! The cursors of a page as the client sees them: the opaque cursor of a
//! session scan, the opaque cursor of a search and the opaque cursor of the
//! session list.
//!
//! All three are bytes written in the core's one text for binary (base64url
//! without padding). The first byte is the kind, which is the version and the
//! type of the cursor, so one kind is never read as another and a later form gets
//! a new byte:
//!
//! ```text
//! session scan   [1][source_len: u8][source: its canonical name]
//!                [session_len: u16 BE][session: its text]
//!                [stream_len: u16 BE][stream: its text]
//!                [seq: i64 BE][ingest_seq: i64 BE]
//! search         [2][ingest_seq: i64 BE]                                          9 bytes
//! session list   [3][last_ingest_seq: i64 BE]                                     9 bytes
//! search by time [4][time: i64 BE, Unix microseconds][ingest_seq: i64 BE]       17 bytes
//! ```
//!
//! The cursor of a search by time is the core's too ([`encode_time`],
//! [`decode_time`]); a search by arrival refuses it, and the reverse.
//!
//! The text of the session scan's cursor and of the search's is the core's
//! ([`sesslog_core::infra::wire`]), which the client of the service reads too, so
//! it is written once; [`encode_session`], [`decode_session`], [`encode_search`]
//! and [`decode_search`] call it and map its error to [`CursorError`]. The
//! session list's cursor is the service's own and is written here. The list's
//! kind is 3 and not the search's 2, whose bytes it would otherwise be equal to:
//! a cursor of the list is refused by a search, and the reverse.
//!
//! The range cursor is not here: it stays the plain `after_ingest_seq` the
//! query names, which a follower keeps across runs.
//!
//! # Flow
//!
//! ```text
//! encode_session(&scan, &cursor) ──> text ──> Sesslog-Next-Cursor header
//! encode_search(cursor)          ──> text ──> Sesslog-Next-Before header
//!
//! ?cursor=text ──> decode_session(text, &scan)
//!                    │ not canonical base64url ──────────────────> Text
//!                    │ another kind ─────────────────────────────> Kind
//!                    │ a length runs past the end ───────────────> Length
//!                    │ source, session, stream or ingest
//!                    │ sequence no value ────────────────────────> Value
//!                    │ another source, session, or stream ───────> OtherScan
//!                    ▼
//!               SessionCursor
//!
//! ?before=text ──> decode_search(text) ──> SearchCursor   (Text, Kind, Length, Value)
//! ```
//!
//! # Invariants
//!
//! - A cursor is parsed and validated, not MAC-ed. It holds only values the
//!   client has already received in records (the source, the session, the
//!   stream, two sequence numbers) and points at a position in a read the same
//!   key may make from the start anyway, so a forged but well-formed cursor of
//!   the same scan is a position the client could reach by paging and reads
//!   nothing it may not read. A MAC would need a server secret, shared by every
//!   replica and rotated, to protect nothing.
//! - A session cursor is bound to its scan: its source and session are those of
//!   the scan, and its stream is the scan's when the scan names one. A cursor of
//!   one session is refused on another rather than starting at a meaningless
//!   place.
//! - A search cursor is bound to no query: it names a place in the arrival order,
//!   and a client may continue any search from it.
//!
//! # Errors
//!
//! [`CursorError`] says which check a cursor failed; every variant is a `400`
//! with the code `bad_cursor`, and none holds the text that was refused. The
//! issue's "a cursor that was tampered with" is read as "malformed or not of
//! this scan".

use sesslog_core::app::SessionScan;
use sesslog_core::domain::{IngestSeq, SearchCursor, SessionCursor, TimeCursor};
use sesslog_core::infra::stream::{binary_from_text, binary_to_text};
use sesslog_core::infra::wire::{
    SearchCursorTextError, SessionCursorTextError, search_cursor_from_text, search_cursor_to_text,
    session_cursor_from_text, session_cursor_to_text, time_cursor_from_text, time_cursor_to_text,
};

use crate::sessions::SessionHeadCursor;

/// The kind byte of a session-list cursor.
const LIST_KIND: u8 = 3;

/// A cursor was refused. It holds none of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    /// The text is not the one canonical text of some bytes.
    #[error("the cursor is not canonical base64url")]
    Text,
    /// The cursor is of another kind: a session cursor where the session list
    /// is meant, or the reverse, or a form this version does not know.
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

impl From<SessionCursorTextError> for CursorError {
    fn from(error: SessionCursorTextError) -> Self {
        match error {
            SessionCursorTextError::Text => Self::Text,
            SessionCursorTextError::Kind => Self::Kind,
            SessionCursorTextError::Length => Self::Length,
            SessionCursorTextError::Value => Self::Value,
            SessionCursorTextError::OtherScan => Self::OtherScan,
            // The core's enum is non-exhaustive; a check added there that this
            // layer does not know is a refusal of the value.
            _ => Self::Value,
        }
    }
}

impl From<SearchCursorTextError> for CursorError {
    fn from(error: SearchCursorTextError) -> Self {
        match error {
            SearchCursorTextError::Text => Self::Text,
            SearchCursorTextError::Kind => Self::Kind,
            SearchCursorTextError::Length => Self::Length,
            SearchCursorTextError::Value => Self::Value,
            // As above: a check this layer does not know is a refusal of the
            // value.
            _ => Self::Value,
        }
    }
}

/// The text of the cursor to go on with in the session scan `scan`.
///
/// It takes the scan because the cursor holds its source and session.
pub fn encode_session(scan: &SessionScan, cursor: &SessionCursor) -> String {
    session_cursor_to_text(scan, cursor)
}

/// The session cursor a text holds, if it is a well-formed cursor of `scan`.
pub fn decode_session(text: &str, scan: &SessionScan) -> Result<SessionCursor, CursorError> {
    session_cursor_from_text(text, scan).map_err(CursorError::from)
}

/// The text of the cursor to go on with in a search.
pub fn encode_search(cursor: SearchCursor) -> String {
    search_cursor_to_text(cursor)
}

/// The search cursor a text holds, if it is a well-formed one.
pub fn decode_search(text: &str) -> Result<SearchCursor, CursorError> {
    search_cursor_from_text(text).map_err(CursorError::from)
}

/// The text of the cursor to go on with in a search by time.
pub fn encode_time(cursor: TimeCursor) -> String {
    time_cursor_to_text(cursor)
}

/// The time cursor a text holds, if it is a well-formed one. A cursor of a
/// search by arrival is another kind, and refused.
pub fn decode_time(text: &str) -> Result<TimeCursor, CursorError> {
    time_cursor_from_text(text).map_err(CursorError::from)
}

/// The text of the cursor to go on with in the session list.
pub fn encode_list(cursor: SessionHeadCursor) -> String {
    let mut bytes = Vec::with_capacity(9);
    bytes.push(LIST_KIND);
    bytes.extend_from_slice(&cursor.ingest_seq().get().to_be_bytes());
    binary_to_text(&bytes)
}

/// The session-list cursor a text holds, if it is a well-formed one.
pub fn decode_list(text: &str) -> Result<SessionHeadCursor, CursorError> {
    let bytes = binary_from_text(text).map_err(|_| CursorError::Text)?;
    let (&kind, rest) = bytes.split_first().ok_or(CursorError::Length)?;
    if kind != LIST_KIND {
        return Err(CursorError::Kind);
    }
    if rest.len() != 8 {
        return Err(CursorError::Length);
    }
    let ingest_seq = IngestSeq::new(big_endian(rest)?).map_err(|_| CursorError::Value)?;
    Ok(SessionHeadCursor::new(ingest_seq))
}

/// The `i64` of eight big-endian bytes.
fn big_endian(bytes: &[u8]) -> Result<i64, CursorError> {
    <[u8; 8]>::try_from(bytes)
        .map(i64::from_be_bytes)
        .map_err(|_| CursorError::Length)
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{Sequence, SessionId, Source, StreamId};

    use super::*;

    /// The kind byte of a session cursor, as the core's text writes it.
    const SESSION_KIND: u8 = 1;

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

    fn list_cursor(ingest: i64) -> SessionHeadCursor {
        SessionHeadCursor::new(IngestSeq::new(ingest).unwrap())
    }

    fn search_cursor(ingest: i64) -> SearchCursor {
        SearchCursor::new(IngestSeq::new(ingest).unwrap())
    }

    /// The text of a session cursor made by hand, for the refusals the encoder
    /// never writes.
    fn session_text(edit: impl FnOnce(&mut Vec<u8>)) -> String {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let mut bytes =
            binary_from_text(&encode_session(&scan, &position("main", -3, 40))).unwrap();
        edit(&mut bytes);
        binary_to_text(&bytes)
    }

    #[test]
    fn a_session_cursor_round_trips_for_each_source_and_a_negative_sequence() {
        for source in Source::ALL {
            let scan = scan(source, "s1", Some("main"));
            let cursor = position("main", -3, 40);
            let text = encode_session(&scan, &cursor);
            assert_eq!(decode_session(&text, &scan), Ok(cursor));
        }
        let all_streams = scan(Source::OpenCode, "s1", None);
        let cursor = position("日本語/side", i64::MIN, i64::MAX);
        assert_eq!(
            decode_session(&encode_session(&all_streams, &cursor), &all_streams),
            Ok(cursor)
        );
    }

    #[test]
    fn a_search_cursor_and_a_list_cursor_round_trip() {
        for ingest in [1, 7, i64::MAX] {
            let cursor = search_cursor(ingest);
            assert_eq!(decode_search(&encode_search(cursor)), Ok(cursor));
            let cursor = list_cursor(ingest);
            assert_eq!(decode_list(&encode_list(cursor)), Ok(cursor));
        }
    }

    #[test]
    fn a_cursor_of_another_scan_is_refused() {
        let scan_a = scan(Source::ClaudeCode, "s1", None);
        let text = encode_session(&scan_a, &position("side", 0, 5));
        assert_eq!(
            decode_session(&text, &scan(Source::OpenCode, "s1", None)),
            Err(CursorError::OtherScan),
            "another source"
        );
        assert_eq!(
            decode_session(&text, &scan(Source::ClaudeCode, "s9", None)),
            Err(CursorError::OtherScan),
            "another session"
        );
        assert_eq!(
            decode_session(&text, &scan(Source::ClaudeCode, "s1", Some("other"))),
            Err(CursorError::OtherScan),
            "another stream"
        );
        assert!(decode_session(&text, &scan(Source::ClaudeCode, "s1", Some("side"))).is_ok());
    }

    #[test]
    fn the_three_kinds_are_never_read_as_each_other() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let session = encode_session(&scan, &position("main", 0, 5));
        let search = encode_search(search_cursor(5));
        let list = encode_list(list_cursor(5));
        assert_ne!(search, list, "the same number is two texts");
        assert_eq!(decode_list(&session), Err(CursorError::Kind));
        assert_eq!(decode_list(&search), Err(CursorError::Kind));
        assert_eq!(decode_search(&list), Err(CursorError::Kind));
        assert_eq!(decode_search(&session), Err(CursorError::Kind));
        assert_eq!(decode_session(&list, &scan), Err(CursorError::Kind));
        assert_eq!(decode_session(&search, &scan), Err(CursorError::Kind));
        let unknown_kind = session_text(|bytes| bytes[0] = 4);
        assert_eq!(decode_session(&unknown_kind, &scan), Err(CursorError::Kind));
    }

    #[test]
    fn a_character_changed_or_a_byte_dropped_is_refused() {
        let scan = scan(Source::ClaudeCode, "s12", None);
        let text = encode_session(&scan, &position("main", 0, 5));
        // The cursor is 40 bytes: not a multiple of three, so its last character
        // carries trailing bits, which are zero in the one canonical text.
        let length = binary_from_text(&text).unwrap().len();
        assert_ne!(
            length % 3,
            0,
            "the precondition of the last-character check"
        );
        // The first character holds the kind, the fourth the source's name.
        for index in [0, 4] {
            let mut chars: Vec<char> = text.chars().collect();
            chars[index] = if chars[index] == 'A' { 'B' } else { 'A' };
            let changed: String = chars.into_iter().collect();
            assert!(
                decode_session(&changed, &scan).is_err(),
                "character {index}"
            );
        }
        // The last character changed to one with trailing bits set.
        let mut chars: Vec<char> = text.chars().collect();
        chars[text.len() - 1] = '_';
        let changed: String = chars.into_iter().collect();
        assert_eq!(decode_session(&changed, &scan), Err(CursorError::Text));

        let dropped = session_text(|bytes| {
            bytes.pop();
        });
        assert_eq!(decode_session(&dropped, &scan), Err(CursorError::Length));
        assert_eq!(decode_session("", &scan), Err(CursorError::Length));
        assert_eq!(decode_session("not base64!", &scan), Err(CursorError::Text));
        let padded = format!("{text}=");
        assert_eq!(decode_session(&padded, &scan), Err(CursorError::Text));
        assert_eq!(decode_search("not base64!"), Err(CursorError::Text));
        assert_eq!(decode_search(""), Err(CursorError::Length));
    }

    #[test]
    fn a_source_length_past_the_end_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let past_the_end = session_text(|bytes| bytes[1] = 200);
        assert_eq!(
            decode_session(&past_the_end, &scan),
            Err(CursorError::Length)
        );
        let too_short = session_text(|bytes| bytes[1] = 3);
        assert_eq!(decode_session(&too_short, &scan), Err(CursorError::Length));
        let only_the_kind = binary_to_text(&[SESSION_KIND]);
        assert_eq!(
            decode_session(&only_the_kind, &scan),
            Err(CursorError::Length)
        );
    }

    #[test]
    fn a_value_that_is_no_domain_value_is_refused() {
        let scan = scan(Source::ClaudeCode, "s1", None);
        let unknown_source = session_text(|bytes| bytes[2] = b'X');
        assert_eq!(
            decode_session(&unknown_source, &scan),
            Err(CursorError::Value)
        );
        let not_utf8 = session_text(|bytes| bytes[2] = 0xFF);
        assert_eq!(decode_session(&not_utf8, &scan), Err(CursorError::Value));
        // An ingest sequence below 1: the last eight bytes zero.
        let zero_ingest = session_text(|bytes| {
            let end = bytes.len();
            bytes[end - 8..].fill(0);
        });
        assert_eq!(decode_session(&zero_ingest, &scan), Err(CursorError::Value));
        let mut list = vec![LIST_KIND];
        list.extend_from_slice(&0_i64.to_be_bytes());
        assert_eq!(decode_list(&binary_to_text(&list)), Err(CursorError::Value));
        list[1..].fill(0xFF);
        assert_eq!(decode_list(&binary_to_text(&list)), Err(CursorError::Value));
        // The same two for a search cursor, whose kind byte is 2.
        let mut search = vec![2];
        search.extend_from_slice(&0_i64.to_be_bytes());
        assert_eq!(
            decode_search(&binary_to_text(&search)),
            Err(CursorError::Value)
        );
        search[1..].fill(0xFF);
        assert_eq!(
            decode_search(&binary_to_text(&search)),
            Err(CursorError::Value)
        );
    }

    #[test]
    fn a_list_and_a_search_cursor_have_exactly_nine_bytes() {
        let text = encode_list(list_cursor(5));
        let mut bytes = binary_from_text(&text).unwrap();
        assert_eq!(bytes.len(), 9);
        bytes.push(0);
        assert_eq!(
            decode_list(&binary_to_text(&bytes)),
            Err(CursorError::Length)
        );
        bytes.truncate(8);
        assert_eq!(
            decode_list(&binary_to_text(&bytes)),
            Err(CursorError::Length)
        );
        assert_eq!(decode_list(""), Err(CursorError::Length));

        let mut search = binary_from_text(&encode_search(search_cursor(5))).unwrap();
        assert_eq!(search.len(), 9);
        search.push(0);
        assert_eq!(
            decode_search(&binary_to_text(&search)),
            Err(CursorError::Length)
        );
        search.truncate(8);
        assert_eq!(
            decode_search(&binary_to_text(&search)),
            Err(CursorError::Length)
        );
    }
}
