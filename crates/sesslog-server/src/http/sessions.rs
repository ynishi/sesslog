//! The handlers of the session routes: the session list and the session scan.
//!
//! # Flow
//!
//! ```text
//! GET /v1/sessions?cursor=&limit=                                   [read]
//!   cursor::decode_list, page_limit (400) ──> SessionList::list_sessions
//!   ──> JSON {"sessions": [...], "next_cursor": text | null}, newest first
//!       each session: {"source", "session", "host", "profile", ...}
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

use super::body::{NEXT_CURSOR, session_next, stream_response, write_stream};
use super::cursor::{decode_list, decode_session, encode_list, encode_session};
use super::dto::{SessionsBody, session_head_body};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, ListQuery, SessionQuery};
use super::{AppState, Backend};
use crate::auth::Read;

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
    Ok(Json(SessionsBody {
        sessions: page.heads().iter().map(session_head_body).collect(),
        next_cursor: page.next().map(encode_list),
    }))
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
