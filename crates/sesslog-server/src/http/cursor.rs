//! The cursors of a page as the client sees them: the opaque cursor of a
//! session scan and the opaque cursor of the session list.
//!
//! Both are bytes written in the core's one text for binary (base64url without
//! padding). The first byte is the kind, which is the version and the type of
//! the cursor, so one kind is never read as the other and a later form gets a
//! new byte:
//!
//! ```text
//! session scan   [1][source_len: u8][source: its canonical name]
//!                [session_key: 16][stream_key: 16][seq: i64 BE][ingest_seq: i64 BE]
//! session list   [2][last_ingest_seq: i64 BE]                                     9 bytes
//! ```
//!
//! The text of the session scan's cursor is the core's
//! ([`sesslog_core::infra::wire`]), which the client of the service reads too,
//! so it is written once; [`encode_session`] and [`decode_session`] call it and
//! map its error to [`CursorError`]. The session list's cursor is the
//! service's own and is written here.
//!
//! The range cursor is not here: it stays the plain `after_ingest_seq` the
//! query names, which a follower keeps across runs.
//!
//! # Flow
//!
//! ```text
//! encode_session(&scan, cursor) ──> text ──> Sesslog-Next-Cursor header
//!
//! ?cursor=text ──> decode_session(text, &scan)
//!                    │ not canonical base64url ──────────────────> Text
//!                    │ another kind ─────────────────────────────> Kind
//!                    │ length does not match source_len ─────────> Length
//!                    │ source or ingest sequence no value ───────> Value
//!                    │ another source, session, or stream ───────> OtherScan
//!                    ▼
//!               SessionCursor
//! ```
//!
//! # Invariants
//!
//! - A cursor is parsed and validated, not MAC-ed. It holds only blind values
//!   the client has already received in records (the session key, the stream
//!   key, two sequence numbers) and points at a position in a scan the same key
//!   may read from the start anyway, so a forged but well-formed cursor of the
//!   same scan is a position the client could reach by paging and reads nothing
//!   it may not read. A MAC would need a server secret, shared by every replica
//!   and rotated, to protect nothing. The server holds no key of an entry and
//!   the cursor needs none.
//! - A session cursor is bound to its scan: its source and session key are
//!   those of the scan, and its stream key is the scan's when the scan names
//!   one. A cursor of one session is refused on another rather than starting at
//!   a meaningless place.
//!
//! # Errors
//!
//! [`CursorError`] says which check a cursor failed; every variant is a `400`
//! with the code `bad_cursor`, and none holds the text that was refused. The
//! issue's "a cursor that was tampered with" is read as "malformed or not of
//! this scan".

use sesslog_core::app::SessionScan;
use sesslog_core::domain::{IngestSeq, SessionCursor};
use sesslog_core::infra::stream::{binary_from_text, binary_to_text};
use sesslog_core::infra::wire::{
    SessionCursorTextError, session_cursor_from_text, session_cursor_to_text,
};

use crate::sessions::SessionHeadCursor;

/// The kind byte of a session-list cursor.
const LIST_KIND: u8 = 2;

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
    /// A value of the cursor is no domain value: a source that is none, an
    /// ingest sequence below 1.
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

/// The text of the cursor to go on with in the session scan `scan`.
///
/// It takes the scan because the cursor holds its source and session key.
pub fn encode_session(scan: &SessionScan, cursor: SessionCursor) -> String {
    session_cursor_to_text(scan, cursor)
}

/// The session cursor a text holds, if it is a well-formed cursor of `scan`.
pub fn decode_session(text: &str, scan: &SessionScan) -> Result<SessionCursor, CursorError> {
    session_cursor_from_text(text, scan).map_err(CursorError::from)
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
    use sesslog_core::domain::{Sequence, SessionKey, Source, StreamKey};

    use super::*;

    /// The kind byte of a session cursor, as the core's text writes it.
    const SESSION_KIND: u8 = 1;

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

    fn list_cursor(ingest: i64) -> SessionHeadCursor {
        SessionHeadCursor::new(IngestSeq::new(ingest).unwrap())
    }

    /// The text of a session cursor made by hand, for the refusals the encoder
    /// never writes.
    fn session_text(edit: impl FnOnce(&mut Vec<u8>)) -> String {
        let scan = scan(Source::ClaudeCode, 1, None);
        let mut bytes = binary_from_text(&encode_session(&scan, position(2, -3, 40))).unwrap();
        edit(&mut bytes);
        binary_to_text(&bytes)
    }

    #[test]
    fn a_session_cursor_round_trips_for_each_source_and_a_negative_sequence() {
        for source in Source::ALL {
            let scan = scan(source, 1, Some(2));
            let cursor = position(2, -3, 40);
            let text = encode_session(&scan, cursor);
            assert_eq!(decode_session(&text, &scan), Ok(cursor));
        }
        let all_streams = scan(Source::OpenCode, 1, None);
        let cursor = position(9, i64::MIN, i64::MAX);
        assert_eq!(
            decode_session(&encode_session(&all_streams, cursor), &all_streams),
            Ok(cursor)
        );
    }

    #[test]
    fn a_list_cursor_round_trips() {
        for ingest in [1, 7, i64::MAX] {
            let cursor = list_cursor(ingest);
            assert_eq!(decode_list(&encode_list(cursor)), Ok(cursor));
        }
    }

    #[test]
    fn a_cursor_of_another_scan_is_refused() {
        let scan_a = scan(Source::ClaudeCode, 1, None);
        let text = encode_session(&scan_a, position(2, 0, 5));
        assert_eq!(
            decode_session(&text, &scan(Source::OpenCode, 1, None)),
            Err(CursorError::OtherScan),
            "another source"
        );
        assert_eq!(
            decode_session(&text, &scan(Source::ClaudeCode, 9, None)),
            Err(CursorError::OtherScan),
            "another session"
        );
        assert_eq!(
            decode_session(&text, &scan(Source::ClaudeCode, 1, Some(3))),
            Err(CursorError::OtherScan),
            "another stream"
        );
        assert!(decode_session(&text, &scan(Source::ClaudeCode, 1, Some(2))).is_ok());
    }

    #[test]
    fn the_two_kinds_are_never_read_as_each_other() {
        let scan = scan(Source::ClaudeCode, 1, None);
        let session = encode_session(&scan, position(2, 0, 5));
        let list = encode_list(list_cursor(5));
        assert_eq!(decode_list(&session), Err(CursorError::Kind));
        assert_eq!(decode_session(&list, &scan), Err(CursorError::Kind));
        let unknown_kind = session_text(|bytes| bytes[0] = 3);
        assert_eq!(decode_session(&unknown_kind, &scan), Err(CursorError::Kind));
    }

    #[test]
    fn a_character_changed_or_a_byte_dropped_is_refused() {
        let scan = scan(Source::ClaudeCode, 1, None);
        let text = encode_session(&scan, position(2, 0, 5));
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
        // The last character carries the trailing bits of the text, which are
        // zero in the one canonical text.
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
    }

    #[test]
    fn a_source_length_past_the_end_is_refused() {
        let scan = scan(Source::ClaudeCode, 1, None);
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
        let scan = scan(Source::ClaudeCode, 1, None);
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
    }

    #[test]
    fn a_list_cursor_has_exactly_nine_bytes() {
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
    }
}
