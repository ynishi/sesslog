//! Every way a request fails, and its status and code: [`ApiError`].
//!
//! One type, an enum, whose [`IntoResponse`] is the one place a failure becomes
//! an answer; every handler returns `Result<_, ApiError>`. A `From` exists only
//! for an error type that can come from one place with one meaning
//! ([`CredentialError`], [`Refusal`], [`StoreError`], [`KeyStoreError`],
//! [`AdminError`], [`AuditError`], [`CursorError`] and axum's [`JsonRejection`]).
//! An error type whose meaning depends on where it arose has none, and is
//! wrapped where it arises: the request parsers (`query`, `dto`,
//! `body::read_batch`) build [`ApiError::BadRequest`] and [`ApiError::BadStream`] themselves, and
//! `body::write_stream` builds [`ApiError::Internal`], so `?` cannot give an
//! error from stored data the status of a bad request.
//!
//! # Flow
//!
//! ```text
//! a failure ──> ApiError ──> IntoResponse
//!                  │            ├─ status and code (the table on ApiError)
//!                  │            ├─ body {"error": code, "message": fixed text [, "line", "field"]}
//!                  │            ├─ 401: WWW-Authenticate: Bearer
//!                  │            └─ 5xx: the error chain goes to the log, never to the client
//!                  ▼
//!   the reason of a 401 (no header, unknown, revoked, expired) is one answer to
//!   the client and goes to the log as a variant name and a key id
//! ```
//!
//! The table of statuses and codes is the doc of [`ApiError`].
//!
//! # Invariants
//!
//! - The message of an answer is a fixed text chosen by the variant. It never
//!   holds a token, a header, a query value or any part of a body. In
//!   particular the message of `bad_stream` is built from the variant of the
//!   [`StreamError`] and never from its `Display`, whose JSON cause quotes the
//!   keys and values of the input; the log gets the variant's name, the line and
//!   the field key, not the error chain.
//! - A `5xx` is logged with its chain at error level, except `503 timeout` and
//!   `503 server_busy`, which shed load on purpose and are logged at warn. A
//!   read the store stopped at its statement timeout
//!   (`StoreError::TimedOut`) is a `503 timeout` too: the request's time ran
//!   out in the database.
//! - `StoreError::Backend` also carries faults the store reports of itself, for
//!   which a retry returns the same; the HTTP layer cannot tell them apart
//!   without tying itself to the store, so they are `503` too. A `503` that
//!   persists is a fault to report.
//!
//! # Errors
//!
//! This module is where errors end; its own failure mode is none.

use std::error::Error;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sesslog_core::app::StoreError;
use sesslog_core::infra::stream::StreamError;

use super::cursor::CursorError;
use super::dto::ErrorBody;
use super::extract::CredentialError;
use crate::audit::AuditError;
use crate::auth::Refusal;
use crate::keys::{AdminError, KeyStoreError};

/// What is reported of a stream that is not the stream format: the name of the
/// variant, a fixed message, and the line and field key when the error has
/// them. It never holds a part of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamReport {
    variant: &'static str,
    message: &'static str,
    line: Option<u64>,
    field: Option<&'static str>,
}

impl StreamReport {
    /// What to report of this error.
    pub fn of(error: &StreamError) -> Self {
        let (variant, message, line, field) = match error {
            StreamError::Io(_) => ("Io", "the stream could not be read", None, None),
            StreamError::Failed => ("Failed", "the stream could not be read", None, None),
            StreamError::Bom => (
                "Bom",
                "the stream starts with a byte order mark",
                None,
                None,
            ),
            StreamError::LineTooLong { line } => (
                "LineTooLong",
                "a line is longer than the line limit",
                Some(*line),
                None,
            ),
            StreamError::BlankLine { line } => ("BlankLine", "a line is blank", Some(*line), None),
            StreamError::CarriageReturn { line } => (
                "CarriageReturn",
                "a line has a carriage return",
                Some(*line),
                None,
            ),
            StreamError::NotHeader => (
                "NotHeader",
                "the first line is not a stream header",
                None,
                None,
            ),
            StreamError::Json { line, .. } => (
                "Json",
                "a line is not a JSON object of the expected shape",
                Some(*line),
                None,
            ),
            StreamError::UnknownVersion { .. } => (
                "UnknownVersion",
                "the stream names a format version that is not known",
                None,
                None,
            ),
            StreamError::Field { line, field, .. } => (
                "Field",
                "a field breaks its rule",
                Some(*line),
                Some(*field),
            ),
            StreamError::CutShort { .. } => ("CutShort", "the stream was cut short", None, None),
            StreamError::CountMismatch { .. } => (
                "CountMismatch",
                "the footer's count is not the number of records",
                None,
                None,
            ),
            StreamError::AfterFooter { line } => (
                "AfterFooter",
                "a line follows the footer",
                Some(*line),
                None,
            ),
            _ => ("Other", "the stream is not valid", None, None),
        };
        Self {
            variant,
            message,
            line,
            field,
        }
    }

    /// The name of the `StreamError` variant, which is what the log records.
    pub fn variant(&self) -> &'static str {
        self.variant
    }

    /// The fixed message of the answer.
    pub fn message(&self) -> &'static str {
        self.message
    }

    /// The line the error is on, if it has one.
    pub fn line(&self) -> Option<u64> {
        self.line
    }

    /// The key of the field the error is about, if it has one.
    pub fn field(&self) -> Option<&'static str> {
        self.field
    }
}

/// A request failed. [`IntoResponse`] turns it into the answer: a status, and
/// the body `{"error": code, "message": text}` (with `line` and `field` for a
/// bad stream that has them), and for `401` the header
/// `WWW-Authenticate: Bearer`.
///
/// | Cause | Status | `error` |
/// |---|---|---|
/// | no `Authorization`, not `Bearer <token>`, a token that does not parse; an unknown, revoked or expired key | 401 | `unauthorized` |
/// | the key lacks the route's scope | 403 | `insufficient_scope` |
/// | the stream, or the question of `held`, names another vault than the key's | 403 | `wrong_vault` |
/// | a path or query value a parser refuses; admin JSON, or the question of `held`, that does not deserialise; a question that is not a set of 1 to 10,000 identifiers; a label, scope set, `<env>` or expiry that breaks its rule; a request body whose transfer failed while it was read | 400 | `bad_request` |
/// | a cursor that does not decode or is of another scan | 400 | `bad_cursor` |
/// | a body that is not the stream format | 400 | `bad_stream` |
/// | a batch body that did not arrive within the time of a body (`Connection: close`) | 408 | `request_timeout` |
/// | a body over its limit | 413 | `payload_too_large` |
/// | a key over its rate (`Retry-After`, in whole seconds, at least 1) | 429 | `rate_limited` |
/// | a request not answered within the time of a request; a batch sent again is stored once | 503 | `timeout` |
/// | the bodies held at once would pass their memory (`Retry-After: 1`) | 503 | `server_busy` |
/// | the wrong content type | 415 | `unsupported_media_type` |
/// | an unknown entry or key | 404 | `not_found` |
/// | a wrong method | 405 | `method_not_allowed` |
/// | the store, the key store or the audit log failed or could not be reached; a key change whose audit event could not be stored (the change was not made) | 503 | `store_unavailable` |
/// | a stored value is no domain value | 500 | `store_corrupt` |
/// | the store has no ingest sequence left | 507 | `sequence_exhausted` |
/// | the random source failed; a response could not be written; any other failure | 500 | `internal` |
///
/// There is one answer for every `401`: the reason (no header, unknown,
/// revoked, expired) goes to the log as a variant's name and the key id when
/// known, never to the client. The message is a fixed text chosen by the
/// variant. A `503` that persists is a fault to report: the store also reports
/// faults of itself as a backend error, which a retry does not cure.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// There is no usable `Authorization` header: missing, another scheme, or a
    /// token that does not parse.
    #[error("the request carries no usable credentials")]
    Credential(#[from] CredentialError),
    /// The token parsed and is refused: unknown, revoked, expired, or without
    /// the scope the route needs.
    #[error("the key is refused")]
    Refused(#[from] Refusal),
    /// The stream names a vault other than the key's.
    #[error("the stream or the question is for another vault than the key's")]
    WrongVault,
    /// A path, query or JSON value breaks its rule. The text is fixed and holds
    /// none of the input.
    #[error("a request value breaks its rule: {0}")]
    BadRequest(&'static str),
    /// A cursor does not decode or is of another scan.
    #[error("the cursor is refused")]
    BadCursor(#[from] CursorError),
    /// The body is not the stream format.
    #[error("the body is not the stream format ({})", .0.variant())]
    BadStream(StreamReport),
    /// The content type is not the one the route takes.
    #[error("the content type is not supported")]
    UnsupportedMediaType,
    /// The body is over its limit.
    #[error("the body is too large")]
    PayloadTooLarge,
    /// The entry or key is not there.
    #[error("not found")]
    NotFound,
    /// The method is not the route's.
    #[error("the method is not allowed")]
    MethodNotAllowed,
    /// The storage port failed.
    #[error("the store failed")]
    Store(#[from] StoreError),
    /// The key port failed.
    #[error("the key store failed")]
    KeyStore(#[from] KeyStoreError),
    /// Issuing a key was refused or failed.
    #[error("issuing a key failed")]
    Admin(#[from] AdminError),
    /// The audit port failed, when the events of a vault were listed.
    #[error("the audit log failed")]
    Audit(#[from] AuditError),
    /// The service failed in a way that is its own: a response that could not
    /// be written, a task that panicked.
    #[error("the service failed: {0}")]
    Internal(&'static str),
    /// The body of a batch did not arrive within the time of a body.
    #[error("the request body did not arrive in time")]
    RequestTimeout,
    /// The request was not answered within the time of a request.
    #[error("the request was not answered in time")]
    Timeout,
    /// The bodies held at once would pass their memory.
    #[error("the service holds as many bodies as it may")]
    Busy,
    /// The key is over its rate.
    #[error("the key is over its rate")]
    RateLimited {
        /// How long until the key may try again.
        retry_after: Duration,
    },
}

impl From<JsonRejection> for ApiError {
    /// A JSON body (an admin one, or the question of `held`) that axum refused.
    /// Its own text quotes the input, so
    /// the message is fixed: a body that is not JSON of the expected shape is a
    /// bad request, a missing content type is `415`, a body over axum's limit
    /// is `413`.
    fn from(rejection: JsonRejection) -> Self {
        match rejection {
            JsonRejection::MissingJsonContentType(_) => Self::UnsupportedMediaType,
            other if other.status() == StatusCode::PAYLOAD_TOO_LARGE => Self::PayloadTooLarge,
            _ => Self::BadRequest("the body is not the JSON this route takes"),
        }
    }
}

/// How an error is answered.
struct Answer {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    line: Option<u64>,
    field: Option<&'static str>,
    /// The `Retry-After` of the answer, in whole seconds.
    retry_after: Option<u64>,
    /// Whether the answer closes the connection.
    close: bool,
}

impl Answer {
    fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            line: None,
            field: None,
            retry_after: None,
            close: false,
        }
    }
}

/// The seconds of a `Retry-After` for this wait: rounded up, at least one.
fn retry_seconds(wait: Duration) -> u64 {
    let whole = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    whole.max(1)
}

/// The answer to a failure of the audit port, with the status of the same
/// meaning in the key store's.
fn audit_answer(error: &AuditError) -> Answer {
    match error {
        AuditError::Backend(_) => Answer::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "the store is not available; a retry may help",
        ),
        AuditError::Corrupt(_) => Answer::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_corrupt",
            "a stored value is not valid",
        ),
    }
}

/// The answer to a failure of the key store.
fn key_store_answer(error: &KeyStoreError) -> Answer {
    match error {
        KeyStoreError::Backend(_) => Answer::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "the store is not available; a retry may help",
        ),
        KeyStoreError::Corrupt(_) => Answer::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_corrupt",
            "a stored value is not valid",
        ),
    }
}

impl ApiError {
    fn answer(&self) -> Answer {
        match self {
            Self::Credential(_)
            | Self::Refused(Refusal::Unknown | Refusal::Revoked | Refusal::Expired) => Answer::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "the credentials are missing, malformed or not valid",
            ),
            Self::Refused(Refusal::MissingScope(_)) => Answer::new(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "the key lacks the scope this route needs",
            ),
            Self::WrongVault => Answer::new(
                StatusCode::FORBIDDEN,
                "wrong_vault",
                "the stream or the question is for another vault than the key's",
            ),
            Self::BadRequest(message) => {
                Answer::new(StatusCode::BAD_REQUEST, "bad_request", message)
            }
            Self::BadCursor(_) => Answer::new(
                StatusCode::BAD_REQUEST,
                "bad_cursor",
                "the cursor is malformed or is not of this scan",
            ),
            Self::BadStream(report) => Answer {
                line: report.line(),
                field: report.field(),
                ..Answer::new(StatusCode::BAD_REQUEST, "bad_stream", report.message())
            },
            Self::UnsupportedMediaType => Answer::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "the content type is not the one this route takes",
            ),
            Self::PayloadTooLarge => Answer::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "the body is over the limit of this route",
            ),
            Self::NotFound => {
                Answer::new(StatusCode::NOT_FOUND, "not_found", "there is nothing here")
            }
            Self::MethodNotAllowed => Answer::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "this route does not take this method",
            ),
            Self::Store(error) => store_answer(error),
            Self::KeyStore(error) => key_store_answer(error),
            Self::Audit(error) => audit_answer(error),
            Self::Admin(AdminError::ExpiryInPast) => Answer::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "the expiry is not in the future",
            ),
            Self::Admin(AdminError::Random) | Self::Internal(_) => internal(),
            Self::Admin(AdminError::Store(error)) => key_store_answer(error),
            Self::RequestTimeout => Answer {
                close: true,
                ..Answer::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "request_timeout",
                    "the request body did not arrive in time",
                )
            },
            Self::Timeout => Answer::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "timeout",
                "the request was not answered in time; sending a batch again is safe, an entry already stored is answered already_stored",
            ),
            Self::Busy => Answer {
                retry_after: Some(1),
                ..Answer::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "server_busy",
                    "the service holds as many request bodies as it may; try again shortly",
                )
            },
            Self::RateLimited { retry_after } => Answer {
                retry_after: Some(retry_seconds(*retry_after)),
                ..Answer::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "the key is over its rate; try again after the time of Retry-After",
                )
            },
        }
    }

    /// The status of the answer.
    pub fn status(&self) -> StatusCode {
        self.answer().status
    }

    /// The code of the answer: the `error` of its body.
    pub fn code(&self) -> &'static str {
        self.answer().code
    }

    /// The answer to a body that is not the stream format, for the reader that
    /// found it. It logs the variant's name, the line and the field key, and
    /// never the error chain, which quotes the input.
    pub fn bad_stream(error: &StreamError) -> Self {
        let report = StreamReport::of(error);
        tracing::debug!(
            variant = report.variant(),
            line = ?report.line(),
            field = ?report.field(),
            "the body is not the stream format"
        );
        Self::BadStream(report)
    }
}

/// The answer to a failure of the storage port.
fn store_answer(error: &StoreError) -> Answer {
    match error {
        StoreError::Backend(_) => Answer::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "the store is not available; a retry may help",
        ),
        StoreError::Corrupt(_) => Answer::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_corrupt",
            "a stored value is not valid",
        ),
        StoreError::SequenceExhausted => Answer::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "sequence_exhausted",
            "the store has no ingest sequence left; do not retry",
        ),
        StoreError::TimedOut => ApiError::Timeout.answer(),
        _ => internal(),
    }
}

/// The answer to a failure that is the service's own.
fn internal() -> Answer {
    Answer::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "the service failed",
    )
}

/// An error and the errors under it, as one line for the log.
fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let answer = self.answer();
        if matches!(
            self,
            Self::Busy | Self::Timeout | Self::Store(StoreError::TimedOut)
        ) {
            // A load shed on purpose, not a fault of the service.
            tracing::warn!(
                status = answer.status.as_u16(),
                code = answer.code,
                "the request was shed"
            );
        } else if answer.status.is_server_error() {
            tracing::error!(
                status = answer.status.as_u16(),
                code = answer.code,
                error = %chain(&self),
                "the request failed"
            );
        } else {
            tracing::debug!(
                status = answer.status.as_u16(),
                code = answer.code,
                "the request was refused"
            );
        }
        let body = ErrorBody {
            error: answer.code,
            message: answer.message,
            line: answer.line,
            field: answer.field,
        };
        let mut response = (answer.status, Json(body)).into_response();
        if answer.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(seconds) = answer.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        if answer.close {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use axum::body::Body;
    use axum::extract::{FromRequest, Request};
    use serde::Deserialize;
    use sesslog_core::domain::{DomainError, ValueKind};
    use sesslog_core::infra::stream::{FieldError, StreamReader};

    use super::*;
    use crate::auth::Scope;

    fn backend() -> Box<dyn Error + Send + Sync> {
        "a database fault".into()
    }

    fn corrupt() -> DomainError {
        DomainError::Empty {
            what: ValueKind::EntryId,
        }
    }

    /// Each error and the status and code its answer must have.
    fn table() -> Vec<(ApiError, StatusCode, &'static str)> {
        let unauthorized = (StatusCode::UNAUTHORIZED, "unauthorized");
        let unavailable = (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
        let corrupt_store = (StatusCode::INTERNAL_SERVER_ERROR, "store_corrupt");
        let internal = (StatusCode::INTERNAL_SERVER_ERROR, "internal");
        let bad_request = (StatusCode::BAD_REQUEST, "bad_request");
        let mut rows = vec![
            (
                ApiError::from(CredentialError::Missing),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(CredentialError::NotBearer),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(CredentialError::Malformed(crate::auth::TokenError::Secret)),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(Refusal::Unknown),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(Refusal::Revoked),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(Refusal::Expired),
                unauthorized.0,
                unauthorized.1,
            ),
            (
                ApiError::from(Refusal::MissingScope(Scope::Read)),
                StatusCode::FORBIDDEN,
                "insufficient_scope",
            ),
            (ApiError::WrongVault, StatusCode::FORBIDDEN, "wrong_vault"),
            (
                ApiError::BadRequest("a value"),
                bad_request.0,
                bad_request.1,
            ),
            (
                ApiError::UnsupportedMediaType,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
            ),
            (
                ApiError::PayloadTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
            ),
            (ApiError::NotFound, StatusCode::NOT_FOUND, "not_found"),
            (
                ApiError::MethodNotAllowed,
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
            ),
            (
                ApiError::from(StoreError::Backend(backend())),
                unavailable.0,
                unavailable.1,
            ),
            (
                ApiError::from(StoreError::Corrupt(corrupt())),
                corrupt_store.0,
                corrupt_store.1,
            ),
            (
                ApiError::from(StoreError::SequenceExhausted),
                StatusCode::INSUFFICIENT_STORAGE,
                "sequence_exhausted",
            ),
            (
                ApiError::from(StoreError::TimedOut),
                StatusCode::SERVICE_UNAVAILABLE,
                "timeout",
            ),
            (
                ApiError::from(KeyStoreError::Backend(backend())),
                unavailable.0,
                unavailable.1,
            ),
            (
                ApiError::from(KeyStoreError::Corrupt(backend())),
                corrupt_store.0,
                corrupt_store.1,
            ),
            (
                ApiError::from(AdminError::ExpiryInPast),
                bad_request.0,
                bad_request.1,
            ),
            (ApiError::from(AdminError::Random), internal.0, internal.1),
            (
                ApiError::from(AdminError::Store(KeyStoreError::Backend(backend()))),
                unavailable.0,
                unavailable.1,
            ),
            (
                ApiError::from(AdminError::Store(KeyStoreError::Corrupt(backend()))),
                corrupt_store.0,
                corrupt_store.1,
            ),
            (
                ApiError::from(AuditError::Backend(backend())),
                unavailable.0,
                unavailable.1,
            ),
            (
                ApiError::from(AuditError::Corrupt(backend())),
                corrupt_store.0,
                corrupt_store.1,
            ),
            (ApiError::Internal("a response"), internal.0, internal.1),
            (
                ApiError::RequestTimeout,
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
            ),
            (
                ApiError::Timeout,
                StatusCode::SERVICE_UNAVAILABLE,
                "timeout",
            ),
            (
                ApiError::Busy,
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
            ),
            (
                ApiError::RateLimited {
                    retry_after: Duration::from_millis(1),
                },
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
            ),
        ];
        for cursor in [
            CursorError::Text,
            CursorError::Kind,
            CursorError::Length,
            CursorError::Value,
            CursorError::OtherScan,
        ] {
            rows.push((
                ApiError::from(cursor),
                StatusCode::BAD_REQUEST,
                "bad_cursor",
            ));
        }
        rows
    }

    #[test]
    fn every_error_has_its_status_and_code() {
        for (error, status, code) in table() {
            assert_eq!(error.status(), status, "{error:?}");
            assert_eq!(error.code(), code, "{error:?}");
        }
    }

    #[test]
    fn a_response_has_the_error_body_and_a_401_asks_for_a_bearer_token() {
        for (error, status, code) in table() {
            let response = error.into_response();
            assert_eq!(response.status(), status);
            let challenge = response.headers().get(header::WWW_AUTHENTICATE);
            if status == StatusCode::UNAUTHORIZED {
                assert_eq!(
                    challenge,
                    Some(&HeaderValue::from_static("Bearer")),
                    "{code}"
                );
            } else {
                assert_eq!(challenge, None, "{code}");
            }
            let content_type = response.headers().get(header::CONTENT_TYPE).unwrap();
            assert_eq!(content_type, "application/json");
        }
    }

    #[test]
    fn the_refusals_of_the_limits_carry_their_headers() {
        let timeout = ApiError::RequestTimeout.into_response();
        assert_eq!(timeout.headers()[header::CONNECTION], "close");
        assert_eq!(timeout.headers().get(header::RETRY_AFTER), None);

        let busy = ApiError::Busy.into_response();
        assert_eq!(busy.headers()[header::RETRY_AFTER], "1");
        assert_eq!(busy.headers().get(header::CONNECTION), None);

        let late = ApiError::Timeout.into_response();
        assert_eq!(late.headers().get(header::RETRY_AFTER), None);

        for (wait, seconds) in [
            (Duration::ZERO, "1"),
            (Duration::from_millis(1), "1"),
            (Duration::from_secs(1), "1"),
            (Duration::from_millis(1001), "2"),
            (Duration::from_secs(7), "7"),
        ] {
            let limited = ApiError::RateLimited { retry_after: wait }.into_response();
            assert_eq!(limited.headers()[header::RETRY_AFTER], seconds, "{wait:?}");
        }
    }

    #[test]
    fn a_refusal_of_a_limit_has_a_fixed_message_and_the_error_body() {
        for error in [
            ApiError::RequestTimeout,
            ApiError::Timeout,
            ApiError::Busy,
            ApiError::RateLimited {
                retry_after: Duration::from_secs(3),
            },
        ] {
            let answer = error.answer();
            assert!(!answer.message.is_empty());
            // The message is chosen by the variant: the same for any wait.
            assert!(!answer.message.contains('3'), "{}", answer.message);
            assert_eq!((answer.line, answer.field), (None, None));
            let response = error.into_response();
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        }
    }

    /// The marker the tests below plant in an input and look for in an answer.
    const MARKER: &str = "zz-marker-zz";

    fn stream_with(record: &str) -> Result<(), StreamError> {
        let text = format!(
            "{{\"sesslog_stream\":1,\"vault_id\":\"11111111-1111-1111-1111-111111111111\"}}\n{record}\n"
        );
        let mut reader = StreamReader::new(text.as_bytes())?;
        reader.next_record().map(|_| ())
    }

    #[test]
    fn a_bad_stream_is_reported_by_its_variant_and_never_quotes_the_input() {
        // A JSON error quotes the key it refused; the report does not.
        let json = stream_with(&format!("{{\"{MARKER}\": 1}}")).unwrap_err();
        assert!(
            json.to_string().contains(MARKER),
            "the premise: the error quotes it"
        );
        let error = ApiError::bad_stream(&json);
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let report = StreamReport::of(&json);
        assert_eq!(report.variant(), "Json");
        assert_eq!(report.line(), Some(2));
        assert_eq!(report.field(), None);
        assert!(!report.message().contains(MARKER));
    }

    #[tokio::test]
    async fn a_bad_stream_answer_holds_no_part_of_the_input() {
        let json = stream_with(&format!("{{\"{MARKER}\": 1}}")).unwrap_err();
        let response = ApiError::bad_stream(&json).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains(MARKER), "{text}");
        assert!(text.contains("\"error\":\"bad_stream\""), "{text}");
        assert!(text.contains("\"line\":2"), "{text}");
    }

    #[test]
    fn every_stream_error_variant_is_a_bad_stream_with_its_line_and_field() {
        let json = stream_with("[]").unwrap_err();
        let errors = [
            (StreamError::Io(io::Error::other("disk")), None, None),
            (StreamError::Failed, None, None),
            (StreamError::Bom, None, None),
            (StreamError::LineTooLong { line: 7 }, Some(7), None),
            (StreamError::BlankLine { line: 7 }, Some(7), None),
            (StreamError::CarriageReturn { line: 7 }, Some(7), None),
            (StreamError::NotHeader, None, None),
            (json, Some(2), None),
            (StreamError::UnknownVersion { found: 2 }, None, None),
            (
                StreamError::Field {
                    line: 7,
                    field: "seq",
                    cause: FieldError::Base64,
                },
                Some(7),
                Some("seq"),
            ),
            (StreamError::CutShort { records: 3 }, None, None),
            (
                StreamError::CountMismatch {
                    declared: 4,
                    read: 3,
                },
                None,
                None,
            ),
            (StreamError::AfterFooter { line: 7 }, Some(7), None),
        ];
        let mut messages = std::collections::HashSet::new();
        for (error, line, field) in errors {
            let wrapped = ApiError::bad_stream(&error);
            assert_eq!(wrapped.status(), StatusCode::BAD_REQUEST, "{error:?}");
            assert_eq!(wrapped.code(), "bad_stream", "{error:?}");
            let ApiError::BadStream(report) = wrapped else {
                panic!("not a bad stream: {error:?}");
            };
            assert_eq!(report.line(), line, "{error:?}");
            assert_eq!(report.field(), field, "{error:?}");
            messages.insert(report.message());
        }
        assert!(
            messages.len() >= 10,
            "the messages are told apart: {messages:?}"
        );
    }

    #[derive(Debug, Deserialize)]
    struct Probe {
        #[allow(dead_code)]
        label: String,
    }

    async fn extract(content_type: Option<&str>, body: &str) -> Result<Probe, JsonRejection> {
        let mut builder = Request::builder().method("POST").uri("/probe");
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let request = builder.body(Body::from(body.to_owned())).unwrap();
        Json::<Probe>::from_request(request, &())
            .await
            .map(|Json(probe)| probe)
    }

    #[tokio::test]
    async fn a_json_rejection_is_415_without_a_content_type_and_400_otherwise() {
        let missing = extract(None, r#"{"label": "x"}"#).await.unwrap_err();
        let error = ApiError::from(missing);
        assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(error.code(), "unsupported_media_type");

        let wrong_type = extract(Some("text/plain"), r#"{"label": "x"}"#)
            .await
            .unwrap_err();
        assert_eq!(
            ApiError::from(wrong_type).status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        let syntax = extract(Some("application/json"), &format!("{{\"label\": {MARKER}")).await;
        let data = extract(Some("application/json"), &format!("{{\"{MARKER}\": 1}}")).await;
        for rejection in [syntax.unwrap_err(), data.unwrap_err()] {
            let error = ApiError::from(rejection);
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert_eq!(error.code(), "bad_request");
            let response = error.into_response();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.contains(MARKER), "{text}");
        }
    }

    #[test]
    fn the_chain_of_a_server_error_goes_to_the_log_and_not_to_the_answer() {
        let error = ApiError::from(StoreError::Backend(
            "connection to db.example failed".into(),
        ));
        let logged = chain(&error);
        assert!(logged.contains("db.example"), "{logged}");
        let answer = error.answer();
        assert!(!answer.message.contains("db.example"));
    }
}
