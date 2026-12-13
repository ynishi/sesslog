//! The authenticating extractor: [`Authenticated<S>`], the typed scope of every
//! handler, and what comes before a token exists, [`bearer`] and
//! [`CredentialError`].
//!
//! # Flow
//!
//! ```text
//! Authenticated<S>   (an extractor of the request's parts: it runs before any body is read)
//!
//!   Authorization ──> bearer() ──> Token::parse ──> Token::hash
//!        │ CredentialError::{Missing, NotBearer, Malformed}: 401, logged as the variant
//!        ▼
//!   KeyStore::find_key(&hash) ──> Option<ApiKey>, passed on as it came
//!        │ KeyStoreError: 503 / 500
//!        ▼
//!   auth::authenticate::<S>(found, &hash, clock())      the one decision, scope included
//!        │ AuthFailure: Unknown / Revoked / Expired: 401   MissingScope: 403   (the reason goes to
//!        │ the log: the variant's name and the key id the failure names, never the token)
//!        │   FailureGate::admit(&failure)? ── yes ──> tokio::spawn( AuditLog::record_failure(&failure) )
//!        │        not awaited; the write failed: logged at warn with the key id, never the token,
//!        │        FailureGate::forget, and dropped. No: the bucket has its row this minute.
//!        │   the answer is failure.refusal()'s, in every branch
//!        ▼ Principal<S>    its key id and vault are recorded in the request's span
//!   RateGate::admit(key id, now) ── Limited: 429 rate_limited, Retry-After; logged at info with the
//!        │   key id; nothing below happens: no last use, no body, no store call
//!        ▼ Admitted
//!   tokio::spawn( KeyStore::record_use(&principal.used_at(now)) )    not awaited
//!        │ the write failed: logged at warn with the key id, never the token, and dropped
//!        ▼ the handler runs
//! ```
//!
//! # Invariants
//!
//! - The scope a handler needs is the type parameter of `Authenticated<S>` in
//!   its signature, so a route cannot forget it, and the extractor runs before
//!   the body extractor, so no body is read for a request that is not
//!   authorised.
//! - Whether a token that parsed may act is decided by
//!   [`authenticate`] and nowhere else; the extractor
//!   passes it the row as the lookup returned it and the time of the service's
//!   clock, and does not look at the row to decide anything.
//! - The rate of a key is counted after authentication and only for a key that
//!   authenticated: a failed authentication is not counted (the service sees its
//!   proxy and not the client, and an unknown token names no key), so cutting it
//!   is the proxy's job. A request over its rate writes no last use.
//! - A refused request writes no last use: [`Principal::used_at`] is called only
//!   after [`authenticate`] returned a principal and the rate admitted it. It writes at most the audit
//!   event of its failure, once for its bucket and minute (the `audit` module
//!   has the rule).
//! - The use record never delays or fails a request: it is spawned and not
//!   awaited, and its failure is logged and dropped. The write takes a
//!   connection from the same pool as everything else, for one short statement
//!   on each authenticated request, so the pool must be sized for it. It plays
//!   no part in authentication: a revocation is seen by the next request's
//!   lookup.
//! - The event of a failure never changes the answer: the answer is the
//!   refusal's alone, the gate cannot fail, and the write is spawned and not
//!   awaited. A failed write is logged with the key id and dropped, and makes
//!   the gate forget its bucket so the next failure of it tries again. Nothing
//!   is recorded for what goes wrong before a token exists, or when the lookup
//!   itself fails.
//! - The key a refusal is about is the one the failure names; the extractor does
//!   not read the row to find out.
//! - No token is written to a log, an error or a span: the types hold none of
//!   their input, and the only token text is the header, which the router marks
//!   sensitive.
//!
//! # Errors
//!
//! [`CredentialError`] is what goes wrong before a token exists; every
//! variant is `401`. Everything else the extractor returns is
//! [`ApiError`]'s mapping of the error that arose.

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::header;
use axum::http::request::Parts;

use std::sync::Arc;

use super::error::ApiError;
use super::rate::Admission;
use super::{AppState, Backend};
use crate::audit::{AuditLog, FailureGate};
use crate::auth::KeyUse;
use crate::auth::{
    AuthFailure, FailedKey, KeyId, Principal, RequiredScope, Token, TokenError, authenticate,
};
use crate::keys::KeyStore;

/// What goes wrong before a token exists: there is no usable header, or the
/// text of the token does not parse. It holds no part of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// There is no `Authorization` header.
    #[error("there is no Authorization header")]
    Missing,
    /// The header is not `Bearer <token>`: another scheme, a value that is not
    /// text, or more than one header.
    #[error("the Authorization header is not a bearer token")]
    NotBearer,
    /// The token text does not parse.
    #[error("the token does not parse")]
    Malformed(#[source] TokenError),
}

/// The text of the bearer token in the `Authorization` header.
///
/// Exactly one header, whose scheme is `Bearer` (in any case), then a space and
/// the token text. The text is not parsed here; [`Token::parse`] does.
pub fn bearer(headers: &HeaderMap) -> Result<&str, CredentialError> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(CredentialError::Missing);
    };
    if values.next().is_some() {
        return Err(CredentialError::NotBearer);
    }
    let text = value.to_str().map_err(|_| CredentialError::NotBearer)?;
    let (scheme, token) = text.split_once(' ').ok_or(CredentialError::NotBearer)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Ok(token)
    } else {
        Err(CredentialError::NotBearer)
    }
}

/// The token a request presents: [`bearer`] and [`Token::parse`].
fn presented(headers: &HeaderMap) -> Result<Token, CredentialError> {
    Token::parse(bearer(headers)?).map_err(CredentialError::Malformed)
}

/// A request whose key was checked for the scope `S`.
///
/// It wraps the [`Principal<S>`] that [`authenticate`] returned, so the scope a
/// handler's key was checked for is part of the handler's signature.
#[derive(Debug)]
pub struct Authenticated<S: RequiredScope>(Principal<S>);

impl<S: RequiredScope> Authenticated<S> {
    /// The principal: the key, its vault, and the proof of the scope.
    pub fn principal(&self) -> &Principal<S> {
        &self.0
    }
}

impl<S, B> FromRequestParts<AppState<B>> for Authenticated<S>
where
    S: RequiredScope,
    B: Backend,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState<B>) -> Result<Self, ApiError> {
        let token = match presented(&parts.headers) {
            Ok(token) => token,
            Err(error) => {
                tracing::info!(reason = ?error, "a request carried no usable credentials");
                return Err(ApiError::Credential(error));
            }
        };
        let hash = token.hash();
        let found = state.backend.find_key(&hash).await?;
        let now = (state.clock)();
        match authenticate::<S>(found.as_ref(), &hash, now) {
            Ok(principal) => {
                let span = tracing::Span::current();
                span.record("key_id", tracing::field::display(principal.key_id()));
                span.record("vault", tracing::field::display(principal.vault()));
                // The rate of the key is asked after the key is known and before
                // anything else: a request over it reads no body, writes no last
                // use and reaches no store call.
                let admission = state
                    .rate
                    .admit(principal.key_id(), tokio::time::Instant::now());
                if let Admission::Limited { retry_after } = admission {
                    tracing::info!(
                        key_id = %principal.key_id(),
                        retry_after_ms = retry_after.as_millis(),
                        "a request was limited by the rate of its key"
                    );
                    return Err(ApiError::RateLimited { retry_after });
                }
                let backend = state.backend.clone();
                let usage = principal.used_at(now);
                tokio::spawn(record_use(backend, usage));
                Ok(Self(principal))
            }
            Err(failure) => {
                // The failure names a key only when the refusal is about that
                // key; for an unknown token the row, if any, is of another hash.
                let refusal = failure.refusal();
                tracing::info!(
                    reason = ?refusal,
                    key_id = ?failed_key_id(&failure),
                    "a request was refused"
                );
                if state.failures.admit(&failure) {
                    tokio::spawn(record_failure(
                        state.backend.clone(),
                        Arc::clone(&state.failures),
                        failure,
                    ));
                }
                Err(ApiError::Refused(refusal))
            }
        }
    }
}

/// The key a failure names, for the log.
fn failed_key_id(failure: &AuthFailure) -> Option<KeyId> {
    match failure.key() {
        FailedKey::Unknown => None,
        FailedKey::Known { key, .. } => Some(key),
    }
}

/// Records the audit event of a refused request, off the request's path. A
/// failure is logged with the key id, never the token, and dropped, and the gate
/// forgets the bucket so that the next failure of it tries again.
async fn record_failure<B: AuditLog>(backend: B, gate: Arc<FailureGate>, failure: AuthFailure) {
    // arch-lint: allow(no-error-swallowing) reason="a failed audit event of a refusal is logged and dropped by design: it must never delay or change the answer to the request it records, and nothing decides on it"
    if let Err(error) = backend.record_failure(&failure).await {
        gate.forget(&failure);
        // The error's Display is a fixed text and holds no token.
        tracing::warn!(
            key_id = ?failed_key_id(&failure),
            error = %error,
            "the audit event of a refused request could not be recorded"
        );
    }
}

/// Records the use of a key, off the request's path. A failure is logged with
/// the key id, never the token, and dropped.
async fn record_use<B: KeyStore>(backend: B, usage: KeyUse) {
    // arch-lint: allow(no-error-swallowing) reason="a failed record of the last use is logged and dropped by design: it must never delay or fail the request it follows, and nothing decides on it"
    if let Err(error) = backend.record_use(&usage).await {
        // The error's Display is a fixed text and holds no token.
        tracing::warn!(
            key_id = %usage.key_id(),
            error = %error,
            "the last use of a key could not be recorded"
        );
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn with(values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::AUTHORIZATION, HeaderValue::from_static(value));
        }
        headers
    }

    const TOKEN: &str = "slk_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn no_header_is_missing() {
        assert_eq!(bearer(&HeaderMap::new()), Err(CredentialError::Missing));
    }

    #[test]
    fn another_scheme_two_headers_and_a_value_that_is_not_text_are_not_bearer() {
        for values in [
            &["Basic dXNlcjpwYXNz"][..],
            &["Bearer"][..],
            &["slk_live_x"][..],
            &["Bearer a", "Bearer b"][..],
            &["Bearer a", "Basic b"][..],
        ] {
            assert_eq!(
                bearer(&with(values)),
                Err(CredentialError::NotBearer),
                "{values:?}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xFF").unwrap(),
        );
        assert_eq!(bearer(&headers), Err(CredentialError::NotBearer));
    }

    #[test]
    fn a_bearer_header_gives_the_text_after_the_scheme() {
        let header = format!("Bearer {TOKEN}");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&header).unwrap(),
        );
        assert_eq!(bearer(&headers), Ok(TOKEN));
        let mut lower = HeaderMap::new();
        lower.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("bearer {TOKEN}")).unwrap(),
        );
        assert_eq!(bearer(&lower), Ok(TOKEN));
    }

    #[test]
    fn a_token_that_does_not_parse_is_malformed_and_holds_no_part_of_it() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer slk_live_not-a-secret"),
        );
        let error = presented(&headers).unwrap_err();
        assert_eq!(error, CredentialError::Malformed(TokenError::Secret));
        assert!(!format!("{error:?} {error}").contains("not-a-secret"));
        let mut other = HeaderMap::new();
        other.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(
            presented(&other).unwrap_err(),
            CredentialError::Malformed(TokenError::Prefix)
        );
        assert!(
            presented(&with(&[
                "Bearer slk_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ]))
            .is_ok()
        );
    }
}
