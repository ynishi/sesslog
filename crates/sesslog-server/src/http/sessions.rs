//! The handlers of the session routes: the session list and the session scan.
//!
//! # Flow
//!
//! ```text
//! GET /v1/sessions?cursor=&limit=                                   [read]
//!   cursor::decode_list, page_limit (400) ──> SessionList::list_sessions
//!   ──> fitting: the heads whose bodies fit the response budget (at least one)
//!   ──> JSON {"sessions": [...], "next_cursor": text | null}, newest first
//!       each session: {"source", "session", "host", "profile", ..., "tags", "tags_omitted"}
//!       next_cursor: the last head shown when the budget cut the page, else the page's
//!
//! GET /v1/sessions/{source}/{session}/entries?stream=&cursor=&limit=     [read]
//!   Source, SessionId, StreamId (plain text, percent-decoded) ──> SessionScan;
//!   cursor::decode_session(text, &scan) (400 bad_cursor) ──> Store::scan_session
//!   ──> write_stream (8 MiB budget) ──> session_next ──> stream + Sesslog-Next-Cursor
//!       (present iff more follow)
//! ```
//!
//! # Invariants
//!
//! - The vault of every call is the key's.
//! - The session and the stream are the harness's text, as it wrote it. In a
//!   path the client percent-encodes what is not a plain path segment (`/`
//!   included); the router decodes it before the handler sees it, and a session
//!   with a `/` in it does not cut the route.
//! - The cursor of a session scan is bound to the scan it came from: another
//!   source, session or stream is refused. The cursor of the list is another
//!   kind and is refused here, and the reverse.
//! - A session written while a client pages the list moves to the front, so it
//!   can be missed or seen twice across pages: a listing is a view, and
//!   following what arrives is the range scan's job.
//! - The body of the list is at most the response budget (8 MiB), the bound
//!   every answer of entries keeps: a page is cut before the session that would
//!   pass it, and goes on from the last one shown. A session shows a bounded
//!   part of its tags ([`SessionHead::SHOWN_VALUES`],
//!   [`SessionHead::SHOWN_NAMES`]), so one always fits.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use sesslog_core::app::{SessionScan, StoredEntry};
use sesslog_core::infra::wire::RESPONSE_BUDGET;

use super::body::{NEXT_CURSOR, session_next, stream_response, write_stream};
use super::cursor::{decode_list, decode_session, encode_list, encode_session};
use super::dto::{SessionsBody, session_head_body};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, ListQuery, SessionQuery};
use super::{AppState, Backend};
use crate::auth::Read;
use crate::sessions::{SessionHead, SessionHeadCursor};

/// `GET /v1/sessions`: the sessions of the key's vault, the most recently
/// written first.
pub(super) async fn list<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    raw: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<SessionsBody>, ApiError> {
    let parsed = query::query(raw)?;
    let limit = query::page_limit(parsed.limit.as_deref())?;
    let before = parsed.cursor.as_deref().map(decode_list).transpose()?;
    let page = state
        .backend
        .list_sessions(auth.principal().vault(), before, limit)
        .await?;
    let heads = page.heads();
    let fit = fitting(heads, RESPONSE_BUDGET);
    let next = match (
        fit < heads.len(),
        fit.checked_sub(1).and_then(|last| heads.get(last)),
    ) {
        (true, Some(last)) => Some(SessionHeadCursor::new(last.last_ingest_seq)),
        _ => page.next(),
    };
    Ok(Json(SessionsBody {
        sessions: heads.iter().take(fit).map(session_head_body).collect(),
        next_cursor: next.map(encode_list),
    }))
}

/// How many of `heads`, from the first, the body of the list holds within
/// `budget` bytes: every head whose body still fits, and always the first. A
/// head at the bounds of [`SessionHead`] is far below the response budget, so
/// the body of a page never passes it.
fn fitting(heads: &[SessionHead], budget: usize) -> usize {
    let mut used = 0_usize;
    let mut count = 0_usize;
    for head in heads {
        let size = serde_json::to_vec(&session_head_body(head))
            .map_or(usize::MAX, |body| body.len())
            .saturating_add(1);
        used = used.saturating_add(size);
        if count > 0 && used > budget {
            break;
        }
        count += 1;
    }
    count
}

/// `GET /v1/sessions/{source}/{session}/entries`: the entries of one session of
/// the key's vault, in stream and sequence order.
pub(super) async fn scan<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    path: Result<Path<(String, String)>, PathRejection>,
    raw: Result<Query<SessionQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let (source, session) = query::path(path)?;
    let parsed = query::query(raw)?;
    let scan = SessionScan {
        source: query::source(&source)?,
        session: query::session_id(&session)?,
        stream: parsed.stream.as_deref().map(query::stream_id).transpose()?,
    };
    let limit = query::page_limit(parsed.limit.as_deref())?;
    let after = parsed
        .cursor
        .as_deref()
        .map(|text| decode_session(text, &scan))
        .transpose()?;
    let vault = auth.principal().vault();
    let page = state
        .backend
        .scan_session(vault, scan.clone(), after, limit)
        .await?;
    let whole_next = page.next();
    let entries: Arc<[StoredEntry]> = Arc::from(page.into_entries());
    let written = write_stream(vault, Arc::clone(&entries)).await?;
    let mut headers = Vec::new();
    if let Some(next) = session_next(whole_next, &entries, &written) {
        headers.push((NEXT_CURSOR, encode_session(&scan, &next)));
    }
    stream_response(written.body, &headers)
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{
        Host, IngestSeq, SessionId, Source, TagName, TagValue, Tags, Timestamp,
    };

    use super::*;

    /// A session head with `names` many-valued names of `values` values of
    /// `len` bytes each, and the four single-valued tags at their longest.
    fn head(seq: i64, names: usize, values: usize, len: usize) -> SessionHead {
        let time = Timestamp::from_unix_micros(0).unwrap();
        let mut tags = Tags::new();
        for single in [
            TagName::TITLE,
            TagName::DIRECTORY,
            TagName::DRIVER,
            TagName::SUBAGENTS,
        ] {
            tags.insert(
                single,
                TagValue::new("s".repeat(TagValue::MAX_LEN)).unwrap(),
            );
        }
        for name in 0..names {
            for value in 0..values {
                let text = format!("{value:04}{}", "v".repeat(len.saturating_sub(4)));
                tags.insert(
                    TagName::new(format!("name-{name:02}")).unwrap(),
                    TagValue::new(text).unwrap(),
                );
            }
        }
        SessionHead {
            source: Source::ClaudeCode,
            session: SessionId::new("s".repeat(512)).unwrap(),
            host: Host::new("h".repeat(512)).unwrap(),
            profile: None,
            first_event_time: Some(time),
            last_event_time: Some(time),
            first_ingested_at: time,
            last_ingested_at: time,
            entry_count: u64::MAX,
            raw_bytes_total: u64::MAX,
            last_ingest_seq: IngestSeq::new(seq).unwrap(),
            tags,
            tags_omitted: u64::MAX,
        }
    }

    #[test]
    fn a_session_at_the_bounds_of_the_list_is_far_below_the_response_budget() {
        let largest = head(
            1,
            SessionHead::SHOWN_NAMES,
            SessionHead::SHOWN_VALUES,
            TagValue::MAX_LEN,
        );
        let body = serde_json::to_vec(&session_head_body(&largest)).unwrap();
        assert!(
            body.len() * 4 < RESPONSE_BUDGET,
            "{} bytes against a budget of {RESPONSE_BUDGET}",
            body.len()
        );
    }

    #[test]
    fn a_page_is_cut_before_the_head_that_would_pass_the_budget_and_keeps_its_first() {
        let heads: Vec<SessionHead> = (1..=5).rev().map(|seq| head(seq, 1, 1, 1_000)).collect();
        let one = serde_json::to_vec(&session_head_body(&heads[0]))
            .unwrap()
            .len()
            + 1;
        assert_eq!(fitting(&heads, one * 5), 5);
        assert_eq!(fitting(&heads, one * 3 + one / 2), 3);
        assert_eq!(fitting(&heads, 1), 1, "the first head is always shown");
        assert_eq!(fitting(&[], 1), 0);
    }
}
