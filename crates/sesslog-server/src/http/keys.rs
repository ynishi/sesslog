//! The handlers of the key routes: issue, list and revoke the API keys of the
//! admin key's own vault.
//!
//! # Flow
//!
//! ```text
//! Authenticated<Admin> ──> VaultReach::of(&principal)       the request names no vault
//!        │
//!        ├─ POST /v1/keys              JSON ──> IssueBody::into_request ──> keys::issue_key ──> 201 with the token
//!        ├─ GET  /v1/keys              KeyStore::list_keys(&reach) ──> 200 {"keys": [...]}
//!        └─ POST /v1/keys/{id}/revoke  KeyStore::revoke_key(&reach, id, now) ──> 200, or 404 when
//!                                      no key of this vault has that identifier
//! ```
//!
//! # Invariants
//!
//! - The reach is the admin key's own vault, made from the principal that was
//!   checked for `admin`; a handler holds no other reach and cannot make one
//!   (the deployment-wide reach is made by `PgStore` alone, which a handler,
//!   generic over the ports, never holds).
//! - A key is issued with the admin key as its issuer, so after an admin key
//!   leaks, the keys it minted can be listed by `issued_by` and revoked.
//!   Revoking an admin key does not cascade.
//! - The token is in the answer to the issue and nowhere else, and that answer
//!   carries `Cache-Control: no-store`, so no cache keeps it.
//!
//! # Errors
//!
//! Each is an [`ApiError`], whose doc has the table of statuses.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderName, StatusCode, header};
use sesslog_core::infra::stream::time_to_text;

use super::dto::{IssueBody, IssuedKeyBody, KeysBody, RevokedBody, issued_key_body, key_body};
use super::error::ApiError;
use super::extract::Authenticated;
use super::query;
use super::{AppState, Backend};
use crate::auth::Admin;
use crate::keys::{RevokeOutcome, VaultReach, issue_key};

/// The answer to an issue: `201`, the cache header, and the key with its token.
type Issued = (
    StatusCode,
    [(HeaderName, &'static str); 1],
    Json<IssuedKeyBody>,
);

/// `POST /v1/keys`: issues a key in the admin key's vault. The `201` answer
/// holds the token, shown this once, so it carries `Cache-Control: no-store`.
pub(super) async fn issue<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Admin>,
    body: Result<Json<IssueBody>, JsonRejection>,
) -> Result<Issued, ApiError> {
    let Json(body) = body?;
    let request = body.into_request()?;
    let reach = VaultReach::of(auth.principal());
    let issued = issue_key(&state.backend, &reach, (state.clock)(), request).await?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(issued_key_body(&issued)),
    ))
}

/// `GET /v1/keys`: the keys of the admin key's vault.
pub(super) async fn list<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Admin>,
) -> Result<Json<KeysBody>, ApiError> {
    let reach = VaultReach::of(auth.principal());
    let keys = state.backend.list_keys(&reach).await?;
    Ok(Json(KeysBody {
        keys: keys.iter().map(key_body).collect(),
    }))
}

/// `POST /v1/keys/{key_id}/revoke`: revokes a key of the admin key's vault.
/// Revoking twice keeps the first time.
pub(super) async fn revoke<B: Backend>(
    State(state): State<AppState<B>>,
    auth: Authenticated<Admin>,
    key: Result<Path<String>, PathRejection>,
) -> Result<Json<RevokedBody>, ApiError> {
    let key_id = query::key_id(&query::path(key)?)?;
    let reach = VaultReach::of(auth.principal());
    let outcome = state
        .backend
        .revoke_key(&reach, key_id, (state.clock)())
        .await?;
    match outcome {
        RevokeOutcome::Revoked(at) | RevokeOutcome::AlreadyRevoked(at) => Ok(Json(RevokedBody {
            key_id: key_id.to_string(),
            revoked_at: time_to_text(at),
        })),
        RevokeOutcome::NotFound => Err(ApiError::NotFound),
    }
}
