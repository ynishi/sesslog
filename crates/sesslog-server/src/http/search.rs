//! The handler of the search route: the entries of the key's vault whose raw
//! text holds a text, newest first.
//!
//! # Flow
//!
//! ```text
//! GET /v1/search?q=&source=&host=&profile=&session=&since=&until=&limit=&before=     [read]
//!   Authenticated<Read> (401/403/429)
//!   ──> query parsers: search_query, page_limit, decode_search (400 bad_request / bad_cursor)
//!   ──> Store::search(vault of the key, query, limit, before) ──> Page
//!   ──> write_stream (8 MiB budget) ──> Written { body, count }
//!   ──> search_next: cut? the last written's cursor : page.next()
//!   ──> stream + Sesslog-Next-Before (present iff more follow)
//! ```
//!
//! # Invariants
//!
//! - The vault of the call is the vault of the key, never a value of the
//!   request, and a search reads that vault alone.
//! - Authentication and the rate of the key come first, by the order of the
//!   extractors, as for the range scan: a request that is not authorised or is
//!   over its rate parses no query and reaches no store call.
//! - The answer is the canonical stream of the entries, newest first, written
//!   with the writer of the stream format, and cut at the same budget as a range
//!   scan (8 MiB of body, at least one record). A cut page says more follow with
//!   the cursor of the last record it wrote, so a client that goes on with it
//!   never skips an entry.
//! - The cursor is carried the way the range scan carries its own, in a header
//!   present exactly when more follow: `Sesslog-Next-Before`, the text of
//!   [`search_cursor_to_text`](sesslog_core::infra::wire::search_cursor_to_text),
//!   which the next request passes as `before`. It is not bound to a query.
//! - `q` is the text to look for and not a pattern, and the match is a substring
//!   compared without regard to the case of an ASCII letter: the rule of the
//!   core's `SearchQuery`.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses: a missing or
//! invalid `q`, a bad filter or `limit`, an empty window, `400 bad_request`; a
//! cursor that is not a search cursor, `400 bad_cursor`; the store's own errors
//! as for every read.

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::response::Response;
use sesslog_core::app::StoredEntry;

use super::body::{NEXT_BEFORE, search_next, stream_response, write_stream};
use super::cursor::{decode_search, encode_search};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, SearchParams};
use super::{AppState, Backend};
use crate::auth::Read;

/// `GET /v1/search`: the entries of the key's vault whose raw text holds `q` and
/// that pass the filter, newest first, with the cursor to go on with in a
/// header.
pub(super) async fn search<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    raw: Result<Query<SearchParams>, QueryRejection>,
) -> Result<Response, ApiError> {
    let params = query::query(raw)?;
    let search = query::search_query(&params)?;
    let limit = query::page_limit(params.limit.as_deref())?;
    let before = params.before.as_deref().map(decode_search).transpose()?;
    let vault = auth.principal().vault();
    let page = state.backend.search(vault, &search, limit, before).await?;
    let whole_next = page.next();
    let entries: Arc<[StoredEntry]> = Arc::from(page.into_entries());
    let written = write_stream(vault, Arc::clone(&entries)).await?;
    let mut headers = Vec::new();
    if let Some(next) = search_next(whole_next, &entries, &written) {
        headers.push((NEXT_BEFORE, encode_search(next)));
    }
    stream_response(written.body, &headers)
}
