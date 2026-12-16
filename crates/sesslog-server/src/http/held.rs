//! The handler of `POST /v1/entries:held`: which identifiers of a set the key's
//! vault holds.
//!
//! A collector asks it before it sends, and sends only what the vault does not
//! hold. It differs from a put: a put must carry an entry whole to learn whether
//! it is stored, and stores it when it is not; a question carries identifiers
//! only and changes nothing. A key of the scope `ingest` learns nothing it could
//! not learn by putting, since the outcome of a put says, for each identifier,
//! whether the vault held it. Nothing crosses a vault: the vault answered is the
//! key's, and the index read is keyed by the vault.
//!
//! # Flow
//!
//! ```text
//! POST /v1/entries:held   [ingest]
//!   Authenticated<Ingest> (401/403/429)
//!   ──> Json<HeldQuestionBody> (415 without application/json; 413 over HELD_BODY_LIMIT;
//!       400 for a body that is not the question)
//!   ──> question_from_body (400: not a vault, not identifiers, not a set of 1 to 10000)
//!   ──> the vault of the question == the key's? ── no: 403 wrong_vault
//!   ──> Store::held(vault of the key, &set) ──> answer_body ──> 200 JSON, Cache-Control: no-store
//!                              │ StoreError: 503 / 500
//! ```
//!
//! # Invariants
//!
//! - The vault read is the key's. The question names one so that a client that
//!   asks of the wrong vault is told so, as a batch of another vault is.
//! - The body limit is [`HELD_BODY_LIMIT`], derived from the most identifiers a
//!   question holds and not a setting; a body under it needs none of the memory
//!   budget of the batch route.
//! - The answer is about the moment it is made and is not to be kept by a cache.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use sesslog_core::infra::held::{
    HELD_BODY_LIMIT, HeldQuestionBody, answer_body, question_from_body,
};

use super::error::ApiError;
use super::extract::Authenticated;
use super::{AppState, Backend};
use crate::auth::Ingest;

/// The body limit of the route, for the router's layer.
pub(super) const BODY_LIMIT: usize = HELD_BODY_LIMIT;

/// `POST /v1/entries:held`: the identifiers of the question the key's vault
/// holds, as a bitmap in the order asked.
pub(super) async fn held<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Ingest>,
    body: Result<Json<HeldQuestionBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(body) = body?;
    let (asked, ids) = question_from_body(&body).map_err(ApiError::BadRequest)?;
    let vault = auth.principal().vault();
    if asked != vault {
        return Err(ApiError::WrongVault);
    }
    let holding = state.backend.held(vault, &ids).await?;
    let answer = answer_body(vault, &ids, &holding);
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response())
}
