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
//!                  EntryId, Timestamp, Source, KeyId
//!                           │ DomainError / KeyIdError ──> BadRequest
//!
//! session, stream, host, profile ──> SessionId / StreamId / Host / Profile::new
//!                           │ DomainError ──> BadRequest   (plain text, percent-decoded
//!                           ▼                               by the router before it gets here)
//! limit ──> page_limit        1 to 1000, default 100
//! after_ingest_seq ──> range_after   IngestSeq::new, at least 1
//! before (audit) ──> audit_before    AuditEventId, a decimal number of at least 1
//! source, since, until ──> range_filter   RangeFilter::new; EmptyWindow ──> BadRequest
//! q, source, host, profile, session, since, until ──> search_query
//!                           SearchText::new, SearchFilter::new; EmptyWindow ──> BadRequest
//!                           SearchQuery::tagged; no q and no tag ──> BadRequest
//! the whole query string ──> search_tags: every tag=, every session_tag= ──> Tag::from_str
//!                           ──> TagFilter, TagFilter; a pair that is no tag ──> BadRequest
//! order ──> search_order      arrival (default) or time
//! ```
//!
//! # Invariants
//!
//! - A value has one spelling: an entry identifier is base64url without
//!   padding, a time is `YYYY-MM-DDTHH:MM:SS.ffffffZ`, a source is its canonical
//!   name. A session, a stream, a host and a profile are plain text: what the
//!   path or the query holds after percent-decoding, as the harness wrote it,
//!   under the rules of the domain's labels (not empty, no NUL, at most 512
//!   bytes). In a query string `+` is a space and a literal `+` is sent as
//!   `%2B`; in a path `+` is a literal plus sign.
//! - `limit` is 1 to 1000 and defaults to 100. The two numbers are this
//!   service's, and the range scan and the search take them alike.
//! - `after_ingest_seq` is the range cursor of the port, as the plain integer
//!   a follower keeps. It is at least 1; absent means from the start.
//! - `before` of the audit events is the plain event identifier, a decimal
//!   number of at least 1; absent means from the newest. `before` of a search
//!   is not that: it is the opaque cursor of the search (`cursor`).
//! - `q` of a search is the search text: trimmed, not empty after it, at most
//!   1024 bytes, no NUL character. It is what is looked for, not a pattern: `%`,
//!   `_` and `\` in it match themselves. It is required unless a `tag` or a
//!   `session_tag` is given.
//! - `tag` and `session_tag` may each be given any number of times, each
//!   `name=value`: several values of one name match an entry with any of them,
//!   several names must all match (`TagFilter`). They are read from the whole
//!   query string, since the reader of the other values takes each key once.
//!
//! # Errors
//!
//! Every refusal is `400` with the code `bad_request`.

use std::num::NonZeroU32;

use axum::extract::Path;
use axum::extract::Query;
use axum::extract::rejection::{PathRejection, QueryRejection};
use serde::Deserialize;
use sesslog_core::app::{RangeFilter, SearchFilter, SearchQuery, SearchText};
use sesslog_core::domain::{
    EntryId, Host, IngestSeq, Profile, RangeCursor, SessionId, Source, StreamId, Tag, TagFilter,
    Timestamp,
};
use sesslog_core::infra::stream::{binary_from_text, time_from_text};
use url::form_urlencoded;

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
    pub stream: Option<String>,
    /// The cursor of the page before.
    pub cursor: Option<String>,
    /// The page size.
    pub limit: Option<String>,
}

/// The query of the search.
#[derive(Debug, Deserialize)]
pub struct SearchParams {
    /// The text to look for; required.
    pub q: Option<String>,
    /// The source the entries must come from.
    pub source: Option<String>,
    /// The machine the entries must have been read on.
    pub host: Option<String>,
    /// The profile the entries must have been read under.
    pub profile: Option<String>,
    /// The session the entries must belong to.
    pub session: Option<String>,
    /// The first time of the window.
    pub since: Option<String>,
    /// The first time after the window.
    pub until: Option<String>,
    /// The page size.
    pub limit: Option<String>,
    /// The cursor of the page before: entries listed before it.
    pub before: Option<String>,
    /// The order: `arrival` (the default) or `time`.
    pub order: Option<String>,
}

/// The order of a search the query asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchOrder {
    /// Newest first by arrival: `Store::search`.
    Arrival,
    /// Newest first by effective time: `Store::search_by_time`.
    Time,
}

/// The key of a tag of the entry in the query of a search, given once for each
/// tag.
const TAG_KEY: &str = "tag";

/// The key of a tag of the entry's session in the query of a search.
const SESSION_TAG_KEY: &str = "session_tag";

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

/// The session a path or a query names, as the harness wrote it.
pub fn session_id(text: &str) -> Result<SessionId, ApiError> {
    SessionId::new(text).map_err(|_| {
        ApiError::BadRequest("a session is 1 to 512 bytes of text with no NUL character")
    })
}

/// The stream a query names, as the harness wrote it.
pub fn stream_id(text: &str) -> Result<StreamId, ApiError> {
    StreamId::new(text).map_err(|_| {
        ApiError::BadRequest("a stream is 1 to 512 bytes of text with no NUL character")
    })
}

/// The host a query names.
pub fn host(text: &str) -> Result<Host, ApiError> {
    Host::new(text)
        .map_err(|_| ApiError::BadRequest("a host is 1 to 512 bytes of text with no NUL character"))
}

/// The profile a query names.
pub fn profile(text: &str) -> Result<Profile, ApiError> {
    Profile::new(text).map_err(|_| {
        ApiError::BadRequest("a profile is 1 to 512 bytes of text with no NUL character")
    })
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

/// The tag filters of a search: every `tag` of the query string, and every
/// `session_tag`, each written `name=value` and percent-decoded as the query
/// string is (a `=` of the value may be sent as it is or as `%3D`). The query
/// string is read whole because a key may be given more than once. A pair that
/// is no tag is refused.
pub fn search_tags(raw: Option<&str>) -> Result<(TagFilter, TagFilter), ApiError> {
    const MESSAGE: &str = "a tag is name=value: a name of a-z, 0-9, -, _ and . from a letter, \
         and a value of 1 to 4096 bytes with no NUL character";
    let mut tags = TagFilter::new();
    let mut session_tags = TagFilter::new();
    for (key, value) in form_urlencoded::parse(raw.map_or("", |raw| raw).as_bytes()) {
        let wanted = match key.as_ref() {
            TAG_KEY => &mut tags,
            SESSION_TAG_KEY => &mut session_tags,
            _ => continue,
        };
        let tag = value
            .parse::<Tag>()
            .map_err(|_| ApiError::BadRequest(MESSAGE))?;
        *wanted = std::mem::take(wanted).with(tag);
    }
    Ok((tags, session_tags))
}

/// The order a search asks for: `arrival` (also when absent) or `time`.
pub fn search_order(text: Option<&str>) -> Result<SearchOrder, ApiError> {
    match text {
        None | Some("arrival") => Ok(SearchOrder::Arrival),
        Some("time") => Ok(SearchOrder::Time),
        Some(_) => Err(ApiError::BadRequest("order is arrival or time")),
    }
}

/// The query of a search: its text, its filter and its tag filters. The text
/// is required unless a tag filter is given; each part of the filter is
/// optional, and the window must hold some time.
pub fn search_query(
    params: &SearchParams,
    tags: TagFilter,
    session_tags: TagFilter,
) -> Result<SearchQuery, ApiError> {
    let text = params
        .q
        .as_deref()
        .map(|text| {
            SearchText::new(text).map_err(|_| {
                ApiError::BadRequest(
                    "q is 1 to 1024 bytes of text, not only white space, with no NUL character",
                )
            })
        })
        .transpose()?;
    let filter = SearchFilter::new(
        params.source.as_deref().map(source).transpose()?,
        params.host.as_deref().map(host).transpose()?,
        params.profile.as_deref().map(profile).transpose()?,
        params.session.as_deref().map(session_id).transpose()?,
        params.since.as_deref().map(time).transpose()?,
        params.until.as_deref().map(time).transpose()?,
    )
    .map_err(|_| ApiError::BadRequest("the window holds no time: since must be before until"))?;
    SearchQuery::tagged(text, filter, tags, session_tags).map_err(|_| {
        ApiError::BadRequest("q, the text to look for, is required unless a tag is given")
    })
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
    fn an_entry_identifier_has_one_spelling_and_a_length() {
        let id = EntryId::from_array([7; EntryId::LEN]);
        assert_eq!(entry_id(&binary_to_text(id.as_array())).unwrap(), id);

        // The wrong length, padding, the standard alphabet and text that is no
        // base64 are all a bad request.
        assert!(is_bad_request(entry_id(&binary_to_text(&[7; 31]))));
        assert!(is_bad_request(entry_id(&binary_to_text(&[7; 33]))));
        assert!(is_bad_request(entry_id(&format!(
            "{}=",
            binary_to_text(&[7; 32])
        ))));
        assert!(is_bad_request(entry_id("not base64!")));
        assert!(is_bad_request(entry_id("")));
    }

    #[test]
    fn a_session_a_stream_a_host_and_a_profile_are_plain_text_under_the_rule_of_a_label() {
        assert_eq!(session_id("abc-1").unwrap().as_str(), "abc-1");
        assert_eq!(session_id("日本語 / x").unwrap().as_str(), "日本語 / x");
        assert_eq!(stream_id("side:tab 1").unwrap().as_str(), "side:tab 1");
        assert_eq!(host("laptop").unwrap().as_str(), "laptop");
        assert_eq!(profile("work").unwrap().as_str(), "work");
        let long = "x".repeat(513);
        for bad in ["", "a\0b", long.as_str()] {
            assert!(is_bad_request(session_id(bad)), "session {bad:?}");
            assert!(is_bad_request(stream_id(bad)), "stream {bad:?}");
            assert!(is_bad_request(host(bad)), "host {bad:?}");
            assert!(is_bad_request(profile(bad)), "profile {bad:?}");
        }
    }

    fn params(q: Option<&str>) -> SearchParams {
        SearchParams {
            q: q.map(str::to_owned),
            source: None,
            host: None,
            profile: None,
            session: None,
            since: None,
            until: None,
            limit: None,
            before: None,
            order: None,
        }
    }

    /// A search query with no tag filter, as before tags.
    fn untagged(params: &SearchParams) -> Result<SearchQuery, ApiError> {
        search_query(params, TagFilter::new(), TagFilter::new())
    }

    #[test]
    fn the_tags_of_a_search_are_every_tag_and_session_tag_of_the_query_string() {
        let (tags, session_tags) = search_tags(Some(
            "q=x&tag=speaker%3Duser&tag=speaker=assistant&session_tag=path%3D%2Fwork%2Fa%20b.rs&limit=5",
        ))
        .unwrap();
        let pairs = |filter: &TagFilter| -> Vec<String> {
            filter
                .pairs()
                .map(|(name, value)| format!("{name}={value}"))
                .collect()
        };
        assert_eq!(pairs(&tags), ["speaker=assistant", "speaker=user"]);
        assert_eq!(pairs(&session_tags), ["path=/work/a b.rs"]);
        let (none, no_session) = search_tags(None).unwrap();
        assert!(none.is_empty() && no_session.is_empty());
        for bad in [
            "tag=speaker",
            "tag=Speaker%3Duser",
            "session_tag=%3Dx",
            "tag=a%3D",
        ] {
            assert!(is_bad_request(search_tags(Some(bad))), "{bad:?}");
        }
    }

    #[test]
    fn the_order_of_a_search_is_arrival_or_time() {
        assert_eq!(search_order(None).unwrap(), SearchOrder::Arrival);
        assert_eq!(search_order(Some("arrival")).unwrap(), SearchOrder::Arrival);
        assert_eq!(search_order(Some("time")).unwrap(), SearchOrder::Time);
        for bad in ["", "Time", "newest", "event"] {
            assert!(is_bad_request(search_order(Some(bad))), "{bad:?}");
        }
    }

    #[test]
    fn a_search_without_text_needs_a_tag() {
        let tag: Tag = "layer=conversation".parse().unwrap();
        let by_tag = search_query(
            &params(None),
            TagFilter::new().with(tag.clone()),
            TagFilter::new(),
        )
        .unwrap();
        assert_eq!(by_tag.text(), None);
        let by_session =
            search_query(&params(None), TagFilter::new(), TagFilter::new().with(tag)).unwrap();
        assert!(!by_session.session_tags().is_empty());
        assert!(is_bad_request(untagged(&params(None))));
        // A text that is given is checked, with tags or without.
        assert!(is_bad_request(search_query(
            &params(Some(" ")),
            TagFilter::new().with("layer=api".parse().unwrap()),
            TagFilter::new()
        )));
    }

    #[test]
    fn a_search_needs_its_text_and_takes_each_part_of_its_filter() {
        let found = untagged(&params(Some("  needle \n"))).unwrap();
        assert_eq!(found.text().map(SearchText::as_str), Some("needle"));
        assert_eq!(found.filter(), &SearchFilter::default());

        let since = sesslog_core::infra::stream::time_to_text(
            Timestamp::from_unix_micros(1_000_000).unwrap(),
        );
        let until = sesslog_core::infra::stream::time_to_text(
            Timestamp::from_unix_micros(2_000_000).unwrap(),
        );
        let full = untagged(&SearchParams {
            source: Some("opencode".to_owned()),
            host: Some("laptop".to_owned()),
            profile: Some("work".to_owned()),
            session: Some("s 1".to_owned()),
            since: Some(since.clone()),
            until: Some(until.clone()),
            ..params(Some("100%_\\"))
        })
        .unwrap();
        assert_eq!(
            full.text().map(SearchText::as_str),
            Some("100%_\\"),
            "the text is not a pattern"
        );
        assert_eq!(full.filter().source(), Some(Source::OpenCode));
        assert_eq!(full.filter().host().map(Host::as_str), Some("laptop"));
        assert_eq!(full.filter().profile().map(Profile::as_str), Some("work"));
        assert_eq!(full.filter().session().map(SessionId::as_str), Some("s 1"));
        assert!(full.filter().since().is_some() && full.filter().until().is_some());

        // No text, a text that is only white space, a NUL, a text over 1024
        // bytes, and each part of the filter that is no value.
        let long = "x".repeat(1025);
        for bad in [
            None,
            Some(""),
            Some("  \t\n"),
            Some("a\0b"),
            Some(long.as_str()),
        ] {
            assert!(is_bad_request(untagged(&params(bad))), "q {bad:?}");
        }
        for filter in [
            SearchParams {
                source: Some("nowhere".to_owned()),
                ..params(Some("x"))
            },
            SearchParams {
                host: Some(String::new()),
                ..params(Some("x"))
            },
            SearchParams {
                profile: Some(String::new()),
                ..params(Some("x"))
            },
            SearchParams {
                session: Some("a\0b".to_owned()),
                ..params(Some("x"))
            },
            SearchParams {
                since: Some("yesterday".to_owned()),
                ..params(Some("x"))
            },
            SearchParams {
                since: Some(until.clone()),
                until: Some(since.clone()),
                ..params(Some("x"))
            },
            SearchParams {
                since: Some(since.clone()),
                until: Some(since),
                ..params(Some("x"))
            },
        ] {
            assert!(is_bad_request(untagged(&filter)), "{filter:?}");
        }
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
