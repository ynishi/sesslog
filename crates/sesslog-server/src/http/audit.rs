//! The handler of the audit route: the events of the admin key's own vault.
//!
//! # Flow
//!
//! ```text
//! GET /v1/audit-events?before=&limit=                                   [admin]
//!   Authenticated<Admin> ──> VaultReach::of(&principal)      the request names no vault
//!   before ──> audit_before, limit ──> page_limit            400 bad_request on a bad value
//!   AuditLog::list_events(&reach, before, limit) ──> AuditPage
//!   ──> JSON {"events": [...], "next_before": id | null}, newest first
//! ```
//!
//! # Invariants
//!
//! - The reach is the admin key's own vault, made from the principal that was
//!   checked for `admin`; a handler holds no other reach and cannot make one. So
//!   an admin key never sees the event of another vault, nor an event of an
//!   unknown token, which has no vault.
//! - Reading the events is not an event.
//! - `next_before` is present exactly when more events follow: pass it as
//!   `before` to go on. It is the plain event identifier.
//! - The events hold no token, hash or label (the module doc of `audit` says
//!   what they hold).
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses.

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};

use super::dto::{AuditEventsBody, audit_event_body};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query::{self, AuditQuery};
use super::{AppState, Backend};
use crate::auth::Admin;
use crate::keys::VaultReach;

/// `GET /v1/audit-events`: the audit events of the admin key's vault, newest
/// first, a page at a time.
pub(super) async fn list<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Admin>,
    raw: Result<Query<AuditQuery>, QueryRejection>,
) -> Result<Json<AuditEventsBody>, ApiError> {
    let parsed = query::query(raw)?;
    let limit = query::page_limit(parsed.limit.as_deref())?;
    let before = query::audit_before(parsed.before.as_deref())?;
    let reach = VaultReach::of(auth.principal());
    let page = state.backend.list_events(&reach, before, limit).await?;
    Ok(Json(AuditEventsBody {
        events: page.events().iter().map(audit_event_body).collect(),
        next_before: page.next_before().map(|id| id.get()),
    }))
}
