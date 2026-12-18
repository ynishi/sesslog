//! The handler of the search route: the entries of the key's vault whose raw
//! text holds a text and that have the tags asked for, newest first by arrival
//! or by time.
//!
//! # Flow
//!
//! ```text
//! GET /v1/search?q=&source=&host=&profile=&session=&since=&until=
//!               &tag=&session_tag=&order=&limit=&before=                       [read]
//!   Authenticated<Read> (401/403/429)
//!   ──> query parsers: search_tags (every tag and session_tag of the query string),
//!       search_query, page_limit, search_order (400 bad_request)
//!   ──> order arrival (the default): decode_search (400 bad_cursor) ──> Store::search
//!       order time:                  decode_time   (400 bad_cursor) ──> Store::search_by_time
//!   ──> Page ──> write_stream (8 MiB budget) ──> Written { body, count }
//!   ──> search_next / time_next: cut? the last written's cursor : page.next()
//!   ──> stream + Sesslog-Next-Before (present iff more follow)
//!              + Sesslog-Search-Honours: tag,session_tag,order (always)
//!              + Sesslog-Tags-Standing: not-through | changing | current
//!                (iff SearchQuery::tag_filters() is not None; read before the store call)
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
//!   [`search_cursor_to_text`](sesslog_core::infra::wire::search_cursor_to_text)
//!   for a search by arrival and of
//!   [`time_cursor_to_text`](sesslog_core::infra::wire::time_cursor_to_text) for
//!   a search by time, which the next request passes as `before` with the same
//!   `order`. It is not bound to a query; a cursor of the other order is
//!   refused.
//! - `q` is the text to look for and not a pattern, and the match is a substring
//!   compared without regard to the case of an ASCII letter: the rule of the
//!   core's `SearchQuery`. It may be left out when a `tag` or a `session_tag`
//!   is given. A request with no tag, no `order` and a `q` is answered as it was
//!   before tags, with one header more.
//! - Every answer says, in `Sesslog-Search-Honours`
//!   ([`SEARCH_HONOURS`](sesslog_core::infra::wire::SEARCH_HONOURS)), that the
//!   service honours the tag filters and the order, so a client can tell it
//!   from a service older than them, which would ignore them.
//! - An answer to a search that filters by a tag, of the entry or of its
//!   session ([`SearchQuery::tag_filters`](sesslog_core::app::SearchQuery::tag_filters)
//!   is not `None`), says where the derived tags stand in `Sesslog-Tags-Standing`
//!   ([`TAGS_STANDING`](sesslog_core::infra::wire::TAGS_STANDING)); a search
//!   with no such filter carries none. The value is read from the function of
//!   the router's options before the store call, and nothing else of the answer
//!   changes: the same entries are answered whatever it is, and the handler
//!   asks the database nothing for it.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses: a missing or
//! invalid `q` with no tag, a tag that is not `name=value`, an order that is
//! neither `arrival` nor `time`, a bad filter or `limit`, an empty window,
//! `400 bad_request`; a cursor that is not a cursor of the order asked for,
//! `400 bad_cursor`; the store's own errors as for every read.

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, RawQuery, State};
use axum::http::HeaderName;
use axum::response::Response;
use sesslog_core::app::{StoredEntry, TagFilters};
use sesslog_core::infra::wire::{
    SEARCH_HONOURS, SEARCH_HONOURS_VALUE, TAGS_STANDING, tags_standing_to_text,
};

use super::body::{NEXT_BEFORE, search_next, stream_response, time_next, write_stream};
use super::cursor::{decode_search, decode_time, encode_search, encode_time};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, SearchOrder, SearchParams};
use super::{AppState, Backend};
use crate::auth::Read;

/// `GET /v1/search`: the entries of the key's vault whose raw text holds `q`,
/// that pass the filter and have the tags asked for, newest first by arrival or
/// by time, with the cursor to go on with in a header.
pub(super) async fn search<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    raw: Result<Query<SearchParams>, QueryRejection>,
    RawQuery(whole): RawQuery,
) -> Result<Response, ApiError> {
    let params = query::query(raw)?;
    let (tags, session_tags) = query::search_tags(whole.as_deref())?;
    let search = query::search_query(&params, tags, session_tags)?;
    let limit = query::page_limit(params.limit.as_deref())?;
    let order = query::search_order(params.order.as_deref())?;
    // Read before the store call: a value read as `current` here speaks of rows
    // the last pass saw in line, where one read after the call could say
    // `current` of rows read while a pass was still changing them.
    let standing = (search.tag_filters() != TagFilters::None).then(|| (state.standing)());
    let vault = auth.principal().vault();
    let (written, next) = match order {
        SearchOrder::Arrival => {
            let before = params.before.as_deref().map(decode_search).transpose()?;
            let page = state.backend.search(vault, &search, limit, before).await?;
            let whole_next = page.next();
            let entries: Arc<[StoredEntry]> = Arc::from(page.into_entries());
            let written = write_stream(vault, Arc::clone(&entries)).await?;
            let next = search_next(whole_next, &entries, &written).map(encode_search);
            (written, next)
        }
        SearchOrder::Time => {
            let before = params.before.as_deref().map(decode_time).transpose()?;
            let page = state
                .backend
                .search_by_time(vault, &search, limit, before)
                .await?;
            let whole_next = page.next();
            let entries: Arc<[StoredEntry]> = Arc::from(page.into_entries());
            let written = write_stream(vault, Arc::clone(&entries)).await?;
            let next = time_next(whole_next, &entries, &written).map(encode_time);
            (written, next)
        }
    };
    let mut headers = vec![(
        HeaderName::from_static(SEARCH_HONOURS),
        SEARCH_HONOURS_VALUE.to_owned(),
    )];
    if let Some(standing) = standing {
        headers.push((
            HeaderName::from_static(TAGS_STANDING),
            tags_standing_to_text(standing).to_owned(),
        ));
    }
    if let Some(next) = next {
        headers.push((NEXT_BEFORE, next));
    }
    stream_response(written.body, &headers)
}
