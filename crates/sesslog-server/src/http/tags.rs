//! The handler of `GET /v1/tags/standing`: where the derived tags of the service
//! stand, and the version of the rules this binary holds for each harness.
//!
//! The task that brings the derived tags in line decides where they stand, and
//! the router reads that by the function of its options
//! ([`StandingOf`](super::StandingOf)). This route tells it, and it is the one
//! way to ask without a search; a search that filters by a tag tells it in a
//! header of its own answer (the module doc of `search`).
//!
//! # Flow
//!
//! ```text
//! GET /v1/tags/standing   [read]
//!   Authenticated<Read> (401/403/429)
//!   ──> (state.standing)() ──> TagsStanding        read from memory; no store call
//!   ──> StandingBody { standing: tags_standing_to_text, rules: { Source::as_str: derive::rules(source).version() } }
//!   ──> 200 JSON, Cache-Control: no-store
//! ```
//!
//! # Invariants
//!
//! - The answer is the standing and the rules' versions, and nothing else: no
//!   count of what is behind, no time and no error. A count would be a
//!   statement on the shared pool for every call, and the value is the task's
//!   alone to decide.
//! - The route reads no store and writes no audit event.
//! - `rules` has one member for each harness of
//!   [`Source::ALL`](sesslog_core::domain::Source::ALL), named by
//!   [`Source::as_str`](sesslog_core::domain::Source::as_str), whose value is the
//!   version of [`derive::rules`](sesslog_core::infra::derive::rules).
//! - The text of `standing` is that of
//!   [`tags_standing_to_text`](sesslog_core::infra::wire::tags_standing_to_text),
//!   the one the header of a search has.
//! - The value is one for the whole service: a key of one vault learns that tags
//!   somewhere in the service are not current.
//! - The answer is about the moment it is made and is not to be kept by a cache.
//!
//! # Errors
//!
//! Each is an [`ApiError`](super::ApiError), whose doc has the table of
//! statuses; the route has none of its own.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use sesslog_core::domain::Source;
use sesslog_core::infra::derive;
use sesslog_core::infra::wire::tags_standing_to_text;

use super::extract::Authenticated;
use super::{AppState, Backend};
use crate::auth::Read;

/// The JSON body of the route.
#[derive(Debug, Serialize)]
struct StandingBody {
    /// The text of the standing, as the header of a search has it.
    standing: &'static str,
    /// The version of the rules of each harness this binary holds.
    rules: BTreeMap<&'static str, u16>,
}

/// `GET /v1/tags/standing`: where the derived tags stand and the rules'
/// versions, from memory.
pub(super) async fn standing<B: Backend>(
    State(state): State<AppState<B>>,
    _auth: Authenticated<Read>,
) -> Response {
    let standing = (state.standing)();
    let rules = Source::ALL
        .into_iter()
        .map(|source| (source.as_str(), derive::rules(source).version()))
        .collect();
    let body = StandingBody {
        standing: tags_standing_to_text(standing),
        rules,
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}
