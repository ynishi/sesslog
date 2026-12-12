//! The handlers of the entry routes: the batch put, the get by identifier and
//! the range scan.
//!
//! # Flow
//!
//! ```text
//! POST /v1/entries:batch                          [ingest]
//!   Authenticated<Ingest> ──> require_ndjson (415) ──> collect_batch (413) ──> read_batch (400/403/413)
//!   ──> Store::put_batch(vault of the key) ──> JSON outcome, 200
//!
//! GET /v1/entries/{entry_id}                      [read]
//!   path::entry_id (400) ──> Store::get_by_id ──> None: 404 │ Some ──> write_stream ──> 200
//!
//! GET /v1/entries?after_ingest_seq=&source=&since=&until=&limit=     [read]
//!   query parsers (400) ──> Store::scan_range ──> write_stream (8 MiB budget)
//!   ──> range_cursors ──> stream + Sesslog-Next-After-Ingest-Seq / Sesslog-Resume-After-Ingest-Seq
//! ```
//!
//! # Invariants
//!
//! - The vault of every call is the vault of the key (`Principal::vault`), never a
//!   value of the request.
//! - Authentication comes first, by the order of the extractors: a request that
//!   is not authorised reads no body and parses no query.
//! - The range cursor of the headers is the plain ingest sequence: the next
//!   header is present exactly when more follow, and the resume header is
//!   present exactly when the scan has a position to resume after.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses.

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use sesslog_core::app::StoredEntry;

use super::body::{
    BodyLimits, NEXT_AFTER_INGEST_SEQ, RESUME_AFTER_INGEST_SEQ, collect_batch, declared_length,
    range_cursors, read_batch, require_ndjson, stream_response, write_stream,
};
use super::dto::{PutsBody, puts_body};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, RangeQuery};
use super::{AppState, Backend};
use crate::auth::{Ingest, Read};

/// `POST /v1/entries:batch`: stores a batch of the stream format in the key's
/// vault and says what became of each entry.
pub(super) async fn batch<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Ingest>,
    headers: HeaderMap,
    request_body: Body,
) -> Result<Json<PutsBody>, ApiError> {
    require_ndjson(&headers)?;
    let limits = BodyLimits::SERVICE;
    let bytes = collect_batch(request_body, declared_length(&headers), &limits).await?;
    let vault = auth.principal().vault();
    let envelopes = read_batch(bytes, vault, &limits).await?;
    let outcome = state.backend.put_batch(vault, envelopes).await?;
    Ok(Json(puts_body(&outcome)))
}

/// `GET /v1/entries/{entry_id}`: the entry of the key's vault with this
/// identifier, as a stream of one record.
pub(super) async fn get<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    entry: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let entry_id = query::entry_id(&query::path(entry)?)?;
    let vault = auth.principal().vault();
    let stored = state
        .backend
        .get_by_id(vault, entry_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let entries: Arc<[StoredEntry]> = Arc::from(vec![stored]);
    let written = write_stream(vault, entries).await?;
    stream_response(written.body, &[])
}

/// `GET /v1/entries`: the entries of the key's vault that arrived after a
/// cursor, in arrival order, with the cursors to go on with in headers.
pub(super) async fn range<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Read>,
    raw: Result<Query<RangeQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let parsed = query::query(raw)?;
    let limit = query::page_limit(parsed.limit.as_deref())?;
    let after = query::range_after(parsed.after_ingest_seq.as_deref())?;
    let filter = query::range_filter(
        parsed.source.as_deref(),
        parsed.since.as_deref(),
        parsed.until.as_deref(),
    )?;
    let vault = auth.principal().vault();
    let page = state
        .backend
        .scan_range(vault, filter, after, limit)
        .await?;
    let whole_next = page.next();
    let whole_resume = page.resume_after(after);
    let entries: Arc<[StoredEntry]> = Arc::from(page.into_entries());
    let written = write_stream(vault, Arc::clone(&entries)).await?;
    let cursors = range_cursors(whole_next, whole_resume, &entries, &written);
    let mut headers = Vec::new();
    if let Some(next) = cursors.next {
        headers.push((NEXT_AFTER_INGEST_SEQ, next.ingest_seq().get().to_string()));
    }
    if let Some(resume) = cursors.resume {
        headers.push((
            RESUME_AFTER_INGEST_SEQ,
            resume.ingest_seq().get().to_string(),
        ));
    }
    stream_response(written.body, &headers)
}
