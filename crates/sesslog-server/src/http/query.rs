//! The request parsers: the values of a path and a query string, read into the
//! domain's types.
//!
//! Every function here builds [`ApiError::BadRequest`] itself, with a fixed text
//! that holds none of the input. There is no blanket `From` from the domain's
//! errors to [`ApiError`]: a [`DomainError`](sesslog_core::domain::DomainError)
//! or a [`FieldError`](sesslog_core::infra::stream::FieldError) can also arise
//! from a stored row or a page being written, where it means a fault, so the
//! parser that reads a request wraps what it met and `?` cannot give it the
//! wrong status elsewhere.
//!
//! # Flow
//!
//! ```text
//! path / query text ──> binary_from_text / time_from_text (the core's one text)
//!                           │ FieldError ──> BadRequest
//!                           ▼
//!                  EntryId, SessionKey, StreamKey, Timestamp, Source, KeyId
//!                           │ DomainError / KeyIdError ──> BadRequest
//!
//! limit ──> page_limit        1 to 1000, default 100
//! after_ingest_seq ──> range_after   IngestSeq::new, at least 1
//! before ──> audit_before            AuditEventId, a decimal number of at least 1
//! source, since, until ──> range_filter   RangeFilter::new; EmptyWindow ──> BadRequest
//! ```
//!
//! # Invariants
//!
//! - A value has one spelling: a binary value is base64url without padding, a
//!   time is `YYYY-MM-DDTHH:MM:SS.ffffffZ`, a source is its canonical name.
//! - `limit` is 1 to 1000 and defaults to 100. The two numbers are this
//!   service's.
//! - `after_ingest_seq` is the range cursor of the port, as the plain integer
//!   a follower keeps. It is at least 1; absent means from the start.
//! - `before` of the audit events is the plain event identifier, a decimal
//!   number of at least 1; absent means from the newest.
//!
//! # Errors
//!
//! Every refusal is `400` with the code `bad_request`.

use std::num::NonZeroU32;

use axum::extract::Path;
use axum::extract::Query;
use axum::extract::rejection::{PathRejection, QueryRejection};
use serde::Deserialize;
use sesslog_core::app::RangeFilter;
use sesslog_core::domain::{
    EntryId, IngestSeq, RangeCursor, SessionKey, Source, StreamKey, Timestamp,
};
use sesslog_core::infra::stream::{binary_from_text, time_from_text};

use super::error::ApiError;
use crate::audit::AuditEventId;
use crate::auth::KeyId;

/// The page size when the query gives none.
pub const DEFAULT_LIMIT: u32 = 100;

/// The largest page size.
pub const MAX_LIMIT: u32 = 1_000;

/// The query of the range scan. Every value is text here and is read by the
/// functions below.
#[derive(Debug, Deserialize)]
pub struct RangeQuery {
    /// The range cursor: the last ingest sequence the client has.
    pub after_ingest_seq: Option<String>,
    /// The source the entries must come from.
    pub source: Option<String>,
    /// The first time of the window.
    pub since: Option<String>,
    /// The first time after the window.
    pub until: Option<String>,
    /// The page size.
    pub limit: Option<String>,
}

/// The query of the session scan.
#[derive(Debug, Deserialize)]
pub struct SessionQuery {
    /// Restricts the scan to one stream of the session.
    pub stream_key: Option<String>,
    /// The cursor of the page before.
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<String>,
}

/// The query of the session list.
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// The cursor of the page before.
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<String>,
}

/// The query of the audit events: the event to list below, and the page size.
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// The identifier of the last event of the page before.
    pub before: Option<String>,
    /// The page size.
    pub limit: Option<String>,
}

/// The query string an extractor read, or `400` when the string itself is
/// malformed.
pub fn query<T>(extracted: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    match extracted {
        Ok(Query(value)) => Ok(value),
        Err(_) => Err(ApiError::BadRequest("the query string is malformed")),
    }
}

/// The path parameters an extractor read, or `400` when one cannot be decoded.
pub fn path<T>(extracted: Result<Path<T>, PathRejection>) -> Result<T, ApiError> {
    match extracted {
        Ok(Path(value)) => Ok(value),
        Err(_) => Err(ApiError::BadRequest("a path value cannot be decoded")),
    }
}

/// The page size: 1 to 1000, 100 when absent.
pub fn page_limit(text: Option<&str>) -> Result<NonZeroU32, ApiError> {
    const MESSAGE: &str = "limit is an integer from 1 to 1000";
    let Some(text) = text else {
        return NonZeroU32::new(DEFAULT_LIMIT).ok_or(ApiError::Internal("the default page size"));
    };
    let limit = text
        .parse::<u32>()
        .map_err(|_| ApiError::BadRequest(MESSAGE))?;
    if limit > MAX_LIMIT {
        return Err(ApiError::BadRequest(MESSAGE));
    }
    NonZeroU32::new(limit).ok_or(ApiError::BadRequest(MESSAGE))
}

/// The range cursor `after_ingest_seq` names, or `None` when it is absent.
pub fn range_after(text: Option<&str>) -> Result<Option<RangeCursor>, ApiError> {
    const MESSAGE: &str = "after_ingest_seq is an integer of at least 1";
    let Some(text) = text else {
        return Ok(None);
    };
    let number = text
        .parse::<i64>()
        .map_err(|_| ApiError::BadRequest(MESSAGE))?;
    let seq = IngestSeq::new(number).map_err(|_| ApiError::BadRequest(MESSAGE))?;
    Ok(Some(RangeCursor::new(seq)))
}

/// The event identifier `before` names, or `None` when it is absent: the plain
/// decimal number, as the list gives it.
pub fn audit_before(text: Option<&str>) -> Result<Option<AuditEventId>, ApiError> {
    const MESSAGE: &str = "before is an integer of at least 1";
    text.map(|text| {
        text.parse::<AuditEventId>()
            .map_err(|_| ApiError::BadRequest(MESSAGE))
    })
    .transpose()
}

/// The bytes of a binary value in a path or query.
fn binary(text: &str) -> Result<Vec<u8>, ApiError> {
    binary_from_text(text)
        .map_err(|_| ApiError::BadRequest("a binary value is base64url without padding"))
}

/// The entry identifier a path names.
pub fn entry_id(text: &str) -> Result<EntryId, ApiError> {
    EntryId::try_from(binary(text)?.as_slice())
        .map_err(|_| ApiError::BadRequest("an entry identifier is 32 bytes"))
}

/// The session key a path names.
pub fn session_key(text: &str) -> Result<SessionKey, ApiError> {
    SessionKey::try_from(binary(text)?.as_slice())
        .map_err(|_| ApiError::BadRequest("a session key is 16 bytes"))
}

/// The stream key a query names.
pub fn stream_key(text: &str) -> Result<StreamKey, ApiError> {
    StreamKey::try_from(binary(text)?.as_slice())
        .map_err(|_| ApiError::BadRequest("a stream key is 16 bytes"))
}

/// The source a path or query names, by its canonical name.
pub fn source(text: &str) -> Result<Source, ApiError> {
    text.parse::<Source>()
        .map_err(|_| ApiError::BadRequest("a source is one of its canonical names"))
}

/// A time in a query, in the stream format's one form.
pub fn time(text: &str) -> Result<Timestamp, ApiError> {
    time_from_text(text)
        .map_err(|_| ApiError::BadRequest("a time is written YYYY-MM-DDTHH:MM:SS.ffffffZ"))
}

/// The key a path names.
pub fn key_id(text: &str) -> Result<KeyId, ApiError> {
    text.parse::<KeyId>()
        .map_err(|_| ApiError::BadRequest("a key id is a UUID"))
}

/// The filter of a range scan: the source and the window, which must hold some
/// time.
pub fn range_filter(
    source_text: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
) -> Result<RangeFilter, ApiError> {
    let source = source_text.map(source).transpose()?;
    let since = since.map(time).transpose()?;
    let until = until.map(time).transpose()?;
    RangeFilter::new(source, since, until)
        .map_err(|_| ApiError::BadRequest("the window holds no time: since must be before until"))
}

#[cfg(test)]
mod tests {
    use sesslog_core::infra::stream::{binary_to_text, time_to_text};

    use super::*;

    fn is_bad_request<T: std::fmt::Debug>(result: Result<T, ApiError>) -> bool {
        matches!(result, Err(ApiError::BadRequest(_)))
    }

    #[test]
    fn the_page_limit_is_one_to_a_thousand_and_defaults_to_a_hundred() {
        assert_eq!(page_limit(None).unwrap().get(), 100);
        assert_eq!(page_limit(Some("1")).unwrap().get(), 1);
        assert_eq!(page_limit(Some("1000")).unwrap().get(), 1_000);
        for bad in ["0", "1001", "-1", "", "ten", "1.5", " 5", "4294967296"] {
            assert!(is_bad_request(page_limit(Some(bad))), "limit {bad:?}");
        }
    }

    #[test]
    fn the_range_cursor_is_a_plain_ingest_sequence_of_at_least_one() {
        assert_eq!(range_after(None).unwrap(), None);
        let cursor = range_after(Some("1")).unwrap().unwrap();
        assert_eq!(cursor.ingest_seq().get(), 1);
        let big = range_after(Some("9223372036854775807")).unwrap().unwrap();
        assert_eq!(big.ingest_seq().get(), i64::MAX);
        for bad in ["0", "-1", "", "abc", "1.0", "9223372036854775808"] {
            assert!(
                is_bad_request(range_after(Some(bad))),
                "after_ingest_seq {bad:?}"
            );
        }
    }

    #[test]
    fn a_binary_value_has_one_spelling_and_a_length() {
        let id = EntryId::from_array([7; EntryId::LEN]);
        assert_eq!(entry_id(&binary_to_text(id.as_array())).unwrap(), id);
        let session = SessionKey::from_array([8; SessionKey::LEN]);
        assert_eq!(
            session_key(&binary_to_text(session.as_array())).unwrap(),
            session
        );
        let stream = StreamKey::from_array([9; StreamKey::LEN]);
        assert_eq!(
            stream_key(&binary_to_text(stream.as_array())).unwrap(),
            stream
        );

        // The wrong length, padding, the standard alphabet and text that is no
        // base64 are all a bad request; so is one kind of key given as another.
        assert!(is_bad_request(entry_id(&binary_to_text(&[7; 31]))));
        assert!(is_bad_request(entry_id(&binary_to_text(&[7; 33]))));
        assert!(is_bad_request(entry_id(&format!(
            "{}=",
            binary_to_text(&[7; 32])
        ))));
        assert!(is_bad_request(entry_id("not base64!")));
        assert!(is_bad_request(entry_id("")));
        assert!(is_bad_request(session_key(&binary_to_text(id.as_array()))));
        assert!(is_bad_request(stream_key(&binary_to_text(id.as_array()))));
    }

    #[test]
    fn a_source_is_its_canonical_name() {
        for known in Source::ALL {
            assert_eq!(source(known.as_str()).unwrap(), known);
        }
        for bad in ["", "Claude-Code", "claude_code", "nowhere"] {
            assert!(is_bad_request(source(bad)), "source {bad:?}");
        }
    }

    #[test]
    fn a_time_is_the_one_form_of_the_stream_format() {
        let at = Timestamp::from_unix_micros(1_700_000_000_123_456).unwrap();
        assert_eq!(time(&time_to_text(at)).unwrap(), at);
        for bad in [
            "",
            "2024-01-01",
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:00.000000+00:00",
            "yesterday",
        ] {
            assert!(is_bad_request(time(bad)), "time {bad:?}");
        }
    }

    #[test]
    fn a_key_id_is_a_hyphenated_uuid() {
        let text = "01234567-89ab-7def-8123-456789abcdef";
        assert_eq!(key_id(text).unwrap().to_string(), text);
        for bad in ["", "01234567", "{01234567-89ab-7def-8123-456789abcdef}"] {
            assert!(is_bad_request(key_id(bad)), "key id {bad:?}");
        }
    }

    #[test]
    fn a_range_filter_needs_a_known_source_a_real_time_and_a_window_that_holds_some() {
        let since = time_to_text(Timestamp::from_unix_micros(1_000_000).unwrap());
        let until = time_to_text(Timestamp::from_unix_micros(2_000_000).unwrap());
        let filter = range_filter(Some("opencode"), Some(&since), Some(&until)).unwrap();
        assert_eq!(filter.source(), Some(Source::OpenCode));
        assert!(filter.since().is_some() && filter.until().is_some());
        assert_eq!(
            range_filter(None, None, None).unwrap(),
            RangeFilter::default()
        );
        assert!(is_bad_request(range_filter(Some("nowhere"), None, None)));
        assert!(is_bad_request(range_filter(None, Some("later"), None)));
        assert!(is_bad_request(range_filter(None, None, Some("never"))));
        // An empty window, and a reversed one.
        assert!(is_bad_request(range_filter(
            None,
            Some(&since),
            Some(&since)
        )));
        assert!(is_bad_request(range_filter(
            None,
            Some(&until),
            Some(&since)
        )));
    }
}
