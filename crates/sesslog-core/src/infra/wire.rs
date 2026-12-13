//! What the hosted service and its client must agree on, beside the stream
//! format: two limits of a body and the text of a session cursor.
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
//! # The cursor of a session scan
//!
//! The cursor is bytes written in the stream format's one text for binary
//! ([`binary_to_text`]). The first byte is the kind, which is the version and
//! the type of the cursor, so a later form gets a new byte:
//!
//! ```text
//! session scan   [1][source_len: u8][source: its canonical name]
//!                [session_key: 16][stream_key: 16][seq: i64 BE][ingest_seq: i64 BE]
//! ```
//!
//! # Flow
//!
//! ```text
//! session_cursor_to_text(&scan, cursor) ──> text
//!
//! text ──> session_cursor_from_text(text, &scan)
//!            │ not canonical base64url ──────────────────> Text
//!            │ another kind ─────────────────────────────> Kind
//!            │ length does not match source_len ─────────> Length
//!            │ source or ingest sequence no value ───────> Value
//!            │ another source, session, or stream ───────> OtherScan
//!            ▼
//!       SessionCursor
//! ```
//!
//! # Invariants
//!
//! - A cursor is parsed and validated, not MAC-ed. It holds only blind values
//!   the client has already received in records and points at a position in a
//!   scan the same key may read from the start anyway, so a forged but
//!   well-formed cursor of the same scan reads nothing it may not read.
//! - A session cursor is bound to its scan: its source and session key are
//!   those of the scan, and its stream key is the scan's when the scan names
//!   one. A cursor of one session is refused on another rather than starting at
//!   a meaningless place.
//!
//! # Errors
//!
//! [`SessionCursorTextError`] says which check a text failed. None of its
//! variants holds the text that was refused. A client that gets one for a text
//! it made itself has a bug; a service that gets one answers `400 bad_cursor`.

use crate::app::SessionScan;
use crate::domain::{IngestSeq, Sequence, SessionCursor, SessionKey, Source, StreamKey};

use super::stream::{binary_from_text, binary_to_text};

/// The most bytes a batch body has: 8 MiB. It is the issue's own number.
pub const BATCH_LIMIT: usize = 8 * 1024 * 1024;

/// The bytes a response body reaches before the page is cut: the same as
/// [`BATCH_LIMIT`], not a second 8 MiB. If the two ever need to differ, this
/// definition changes in one place.
pub const RESPONSE_BUDGET: usize = BATCH_LIMIT;

/// The kind byte of a session cursor.
const SESSION_KIND: u8 = 1;

/// The bytes of a session cursor that do not depend on the source: the session
/// key, the stream key, the sequence and the ingest sequence.
const SESSION_FIXED_LEN: usize = SessionKey::LEN + StreamKey::LEN + 8 + 8;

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
    /// A value of the cursor is no domain value: a source that is none, an
    /// ingest sequence below 1.
    #[error("the cursor holds a value that is not valid")]
    Value,
    /// The cursor is well formed but belongs to another scan.
    #[error("the cursor is not of this scan")]
    OtherScan,
}

/// A byte count as the byte that holds it. Every source name is a few
/// characters, so the saturation is never reached.
fn length_byte(len: usize) -> u8 {
    // arch-lint: allow(no-silent-result-drop) reason="a length over a byte saturates by design; a source name is never so long"
    u8::try_from(len).unwrap_or(u8::MAX)
}

/// The text of the cursor to go on with in the session scan `scan`.
///
/// It takes the scan because the cursor holds its source and session key.
pub fn session_cursor_to_text(scan: &SessionScan, cursor: SessionCursor) -> String {
    let source = scan.source.as_str().as_bytes();
    let mut bytes = Vec::with_capacity(2 + source.len() + SESSION_FIXED_LEN);
    bytes.push(SESSION_KIND);
    bytes.push(length_byte(source.len()));
    bytes.extend_from_slice(source);
    bytes.extend_from_slice(scan.session_key.as_array());
    bytes.extend_from_slice(cursor.stream_key().as_array());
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
    let bytes = binary_from_text(text).map_err(|_| SessionCursorTextError::Text)?;
    let (&kind, rest) = bytes.split_first().ok_or(SessionCursorTextError::Length)?;
    if kind != SESSION_KIND {
        return Err(SessionCursorTextError::Kind);
    }
    let (&source_len, rest) = rest.split_first().ok_or(SessionCursorTextError::Length)?;
    let source_len = usize::from(source_len);
    if rest.len() != source_len + SESSION_FIXED_LEN {
        return Err(SessionCursorTextError::Length);
    }
    let (source, rest) = rest
        .split_at_checked(source_len)
        .ok_or(SessionCursorTextError::Length)?;
    let (session_key, rest) = rest
        .split_at_checked(SessionKey::LEN)
        .ok_or(SessionCursorTextError::Length)?;
    let (stream_key, rest) = rest
        .split_at_checked(StreamKey::LEN)
        .ok_or(SessionCursorTextError::Length)?;
    let (seq, ingest_seq) = rest
        .split_at_checked(8)
        .ok_or(SessionCursorTextError::Length)?;

    let source = std::str::from_utf8(source)
        .map_err(|_| SessionCursorTextError::Value)?
        .parse::<Source>()
        .map_err(|_| SessionCursorTextError::Value)?;
    let session_key =
        SessionKey::try_from(session_key).map_err(|_| SessionCursorTextError::Value)?;
    let stream_key = StreamKey::try_from(stream_key).map_err(|_| SessionCursorTextError::Value)?;
    let seq = Sequence::new(big_endian(seq)?);
    let ingest_seq =
        IngestSeq::new(big_endian(ingest_seq)?).map_err(|_| SessionCursorTextError::Value)?;

    if source != scan.source || session_key != scan.session_key {
        return Err(SessionCursorTextError::OtherScan);
    }
    if scan.stream_key.is_some_and(|wanted| wanted != stream_key) {
        return Err(SessionCursorTextError::OtherScan);
    }
    Ok(SessionCursor::new(stream_key, seq, ingest_seq))
}

/// The `i64` of eight big-endian bytes.
fn big_endian(bytes: &[u8]) -> Result<i64, SessionCursorTextError> {
    <[u8; 8]>::try_from(bytes)
        .map(i64::from_be_bytes)
        .map_err(|_| SessionCursorTextError::Length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(source: Source, session: u8, stream: Option<u8>) -> SessionScan {
        SessionScan {
            source,
            session_key: SessionKey::from_array([session; SessionKey::LEN]),
            stream_key: stream.map(|stream| StreamKey::from_array([stream; StreamKey::LEN])),
        }
    }

    fn position(stream: u8, seq: i64, ingest: i64) -> SessionCursor {
        SessionCursor::new(
            StreamKey::from_array([stream; StreamKey::LEN]),
            Sequence::new(seq),
            IngestSeq::new(ingest).unwrap(),
        )
    }

    /// The text of a session cursor made by hand, for the refusals the encoder
    /// never writes.
    fn session_text(edit: impl FnOnce(&mut Vec<u8>)) -> String {
        let scan = scan(Source::ClaudeCode, 1, None);
        let mut bytes =
            binary_from_text(&session_cursor_to_text(&scan, position(2, -3, 40))).unwrap();
        edit(&mut bytes);
        binary_to_text(&bytes)
    }

    #[test]
    fn the_response_budget_is_the_batch_limit() {
        assert_eq!(RESPONSE_BUDGET, BATCH_LIMIT);
        assert_eq!(BATCH_LIMIT, 8 * 1024 * 1024);
    }

    #[test]
    fn a_session_cursor_round_trips_for_each_source_and_a_negative_sequence() {
        for source in Source::ALL {
            let scan = scan(source, 1, Some(2));
            let cursor = position(2, -3, 40);
            let text = session_cursor_to_text(&scan, cursor);
            assert_eq!(session_cursor_from_text(&text, &scan), Ok(cursor));
        }
        let all_streams = scan(Source::OpenCode, 1, None);
        let cursor = position(9, i64::MIN, i64::MAX);
        assert_eq!(
            session_cursor_from_text(&session_cursor_to_text(&all_streams, cursor), &all_streams),
            Ok(cursor)
        );
    }

    #[test]
    fn a_cursor_of_another_scan_is_refused() {
        let scan_a = scan(Source::ClaudeCode, 1, None);
        let text = session_cursor_to_text(&scan_a, position(2, 0, 5));
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::OpenCode, 1, None)),
            Err(SessionCursorTextError::OtherScan),
            "another source"
        );
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::ClaudeCode, 9, None)),
            Err(SessionCursorTextError::OtherScan),
            "another session"
        );
        assert_eq!(
            session_cursor_from_text(&text, &scan(Source::ClaudeCode, 1, Some(3))),
            Err(SessionCursorTextError::OtherScan),
            "another stream"
        );
        assert!(session_cursor_from_text(&text, &scan(Source::ClaudeCode, 1, Some(2))).is_ok());
    }

    #[test]
    fn another_kind_is_refused() {
        let scan = scan(Source::ClaudeCode, 1, None);
        let unknown_kind = session_text(|bytes| bytes[0] = 3);
        assert_eq!(
            session_cursor_from_text(&unknown_kind, &scan),
            Err(SessionCursorTextError::Kind)
        );
        let list_kind = session_text(|bytes| bytes[0] = 2);
        assert_eq!(
            session_cursor_from_text(&list_kind, &scan),
            Err(SessionCursorTextError::Kind)
        );
    }

    #[test]
    fn a_character_changed_or_a_byte_dropped_is_refused() {
        let scan = scan(Source::ClaudeCode, 1, None);
        let text = session_cursor_to_text(&scan, position(2, 0, 5));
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
        // The last character carries the trailing bits of the text, which are
        // zero in the one canonical text.
        let mut chars: Vec<char> = text.chars().collect();
        chars[text.len() - 1] = '_';
        let changed: String = chars.into_iter().collect();
        assert_eq!(
            session_cursor_from_text(&changed, &scan),
            Err(SessionCursorTextError::Text)
        );

        let dropped = session_text(|bytes| {
            bytes.pop();
        });
        assert_eq!(
            session_cursor_from_text(&dropped, &scan),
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
        let padded = format!("{text}=");
        assert_eq!(
            session_cursor_from_text(&padded, &scan),
            Err(SessionCursorTextError::Text)
        );
    }

    #[test]
    fn a_source_length_past_the_end_is_refused() {
        let scan = scan(Source::ClaudeCode, 1, None);
        let past_the_end = session_text(|bytes| bytes[1] = 200);
        assert_eq!(
            session_cursor_from_text(&past_the_end, &scan),
            Err(SessionCursorTextError::Length)
        );
        let too_short = session_text(|bytes| bytes[1] = 3);
        assert_eq!(
            session_cursor_from_text(&too_short, &scan),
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
        let scan = scan(Source::ClaudeCode, 1, None);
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
    fn every_error_has_its_own_message() {
        let errors = [
            SessionCursorTextError::Text,
            SessionCursorTextError::Kind,
            SessionCursorTextError::Length,
            SessionCursorTextError::Value,
            SessionCursorTextError::OtherScan,
        ];
        let messages: std::collections::HashSet<String> =
            errors.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), errors.len());
    }
}
