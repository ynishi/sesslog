//! The errors of the client, and the codes of the service's error body.
//!
//! One enum, [`ClientError`], is every failure of [`HttpStore`](super::HttpStore).
//! Through the storage port it is carried inside
//! [`StoreError::Backend`], except the
//! service's `507 sequence_exhausted`, which is
//! [`StoreError::SequenceExhausted`]; `key_vault` and `list_sessions` return it
//! as it is. A caller that wants the variant takes it back with
//! `downcast_ref::<ClientError>()` on the backend's cause.
//!
//! # Errors
//!
//! What each variant means and what to do:
//!
//! - `Url`: the URL of the service is refused ([`UrlError`] says why). Give an
//!   `https` URL, or `http` to an IP loopback address such as `127.0.0.1`, with
//!   no user information, query or fragment.
//! - `Roots`: an `https` store needs the system's root certificates and none
//!   could be loaded. Install the system's certificate bundle, or point the
//!   loader at one (the variables `SSL_CERT_FILE` and `SSL_CERT_DIR`, which the
//!   loader reads).
//! - `Connect`: no connection could be made, after the retries of the policy.
//!   Check the address, the port and the network.
//! - `Closed`: the connection closed before the service answered, after the
//!   retries. The service may have restarted; try again.
//! - `Tls`: the TLS handshake or the certificate of the service failed. This is
//!   not retried. A private authority is added to the system's roots, not
//!   skipped.
//! - `Transport`: another failure of the connection or of reading the answer.
//! - `Deadline`: an attempt did not finish within the time given in
//!   [`Timeouts`](super::Timeouts). It is not retried.
//! - `Status`: the service answered with a status that is an error. `code` is
//!   the code of its error body; `retry_after` is the seconds it asked to wait.
//!   `unauthorized` is a token that is unknown, revoked or expired,
//!   `insufficient_scope` a token without the scope the call needs and
//!   `wrong_vault` a batch, or a question of `held`, of a vault that is not the
//!   token's: a collect run asks `held` first, so its first refusal of a key of
//!   another vault is that question's. A `retry_after`
//!   past 60 seconds ended the retries at once: try again after that time.
//! - `Stream`: the stream of a batch could not be written, or the stream of an
//!   answer is not the stream format or is not of stored entries. The service
//!   or a proxy in front of it is not what this client speaks to.
//! - `Answer`: a JSON answer is not what the API gives.
//! - `TooLarge`: an answer is larger than the service sends.
//! - `OtherVault`: the stream of an answer, or the answer of `held`, is of
//!   another vault than the call named. The API key is of another vault than
//!   the configured one: use the vault the key was issued for.
//! - `BatchTooLarge`: a batch is over the service's limit. It was not sent;
//!   [`BatchPlan`](super::BatchPlan) fills batches that fit.
//! - `OlderService`: the route that says where the derived tags stand answered
//!   `404`, so the service is older than this client. Its searches by a tag say
//!   nothing of it either; there is nothing to wait for.

use std::time::Duration;

use sesslog_core::app::StoreError;
use sesslog_core::domain::VaultId;
use sesslog_core::infra::stream::StreamError;

use super::config::UrlError;

/// A cause that crosses the library boundary without naming its type.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The code of an error body of the service, which a client may match on.
///
/// A code this client does not know is [`ApiCode::Other`], so a service newer
/// than the client still gives an error that reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApiCode {
    /// `unauthorized`: the token is missing, unknown, revoked or expired.
    Unauthorized,
    /// `insufficient_scope`: the token lacks the scope of the route.
    InsufficientScope,
    /// `wrong_vault`: the batch, or the question of `held`, is of a vault that
    /// is not the token's.
    WrongVault,
    /// `bad_request`: a request value is refused.
    BadRequest,
    /// `bad_cursor`: a cursor is malformed or not of this scan.
    BadCursor,
    /// `bad_stream`: the body is not the stream format.
    BadStream,
    /// `unsupported_media_type`.
    UnsupportedMediaType,
    /// `payload_too_large`: the body is over the limit.
    PayloadTooLarge,
    /// `not_found`.
    NotFound,
    /// `method_not_allowed`.
    MethodNotAllowed,
    /// `request_timeout`: the service did not get the body in time.
    RequestTimeout,
    /// `timeout`: the service did not answer in its own time limit.
    Timeout,
    /// `server_busy`: the service holds as many bodies as it may.
    ServerBusy,
    /// `rate_limited`: the key is over its rate.
    RateLimited,
    /// `store_unavailable`: the service's store failed or cannot be reached.
    StoreUnavailable,
    /// `store_corrupt`: a stored value does not read back.
    StoreCorrupt,
    /// `sequence_exhausted`: the store has no ingest sequence left.
    SequenceExhausted,
    /// `internal`: a fault of the service.
    Internal,
    /// A code this client does not know, or an answer with no error body.
    Other,
}

impl ApiCode {
    /// The code of a name in the error body.
    pub fn from_name(name: &str) -> Self {
        match name {
            "unauthorized" => Self::Unauthorized,
            "insufficient_scope" => Self::InsufficientScope,
            "wrong_vault" => Self::WrongVault,
            "bad_request" => Self::BadRequest,
            "bad_cursor" => Self::BadCursor,
            "bad_stream" => Self::BadStream,
            "unsupported_media_type" => Self::UnsupportedMediaType,
            "payload_too_large" => Self::PayloadTooLarge,
            "not_found" => Self::NotFound,
            "method_not_allowed" => Self::MethodNotAllowed,
            "request_timeout" => Self::RequestTimeout,
            "timeout" => Self::Timeout,
            "server_busy" => Self::ServerBusy,
            "rate_limited" => Self::RateLimited,
            "store_unavailable" => Self::StoreUnavailable,
            "store_corrupt" => Self::StoreCorrupt,
            "sequence_exhausted" => Self::SequenceExhausted,
            "internal" => Self::Internal,
            _ => Self::Other,
        }
    }

    /// The name of the code, as the service writes it; `unknown` for
    /// [`ApiCode::Other`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::InsufficientScope => "insufficient_scope",
            Self::WrongVault => "wrong_vault",
            Self::BadRequest => "bad_request",
            Self::BadCursor => "bad_cursor",
            Self::BadStream => "bad_stream",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::PayloadTooLarge => "payload_too_large",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::RequestTimeout => "request_timeout",
            Self::Timeout => "timeout",
            Self::ServerBusy => "server_busy",
            Self::RateLimited => "rate_limited",
            Self::StoreUnavailable => "store_unavailable",
            Self::StoreCorrupt => "store_corrupt",
            Self::SequenceExhausted => "sequence_exhausted",
            Self::Internal => "internal",
            Self::Other => "unknown",
        }
    }
}

impl std::fmt::Display for ApiCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The hint that ends a [`ClientError::Status`] message.
fn retry_hint(retry_after: &Option<u64>) -> String {
    match *retry_after {
        Some(seconds) => format!("; the service asks to try again after {seconds} seconds"),
        None => String::new(),
    }
}

/// Why a call of the client failed. The module doc says what each variant means
/// and what to do. No variant holds the token.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The URL of the service is refused.
    #[error("the service URL is refused")]
    Url(#[from] UrlError),
    /// No root certificate could be loaded for an `https` store.
    #[error("no root certificate of the system could be used: {0}")]
    Roots(String),
    /// No connection could be made.
    #[error("could not connect to the service")]
    Connect(#[source] BoxError),
    /// The connection closed before the service answered.
    #[error("the connection closed before the service answered")]
    Closed(#[source] BoxError),
    /// The TLS handshake or the certificate failed.
    #[error("the TLS connection to the service failed")]
    Tls(#[source] BoxError),
    /// Another failure of the connection or of reading the answer.
    #[error("the connection to the service failed")]
    Transport(#[source] BoxError),
    /// An attempt did not finish in time.
    #[error("the service did not answer within {limit:?}")]
    Deadline {
        /// The time an attempt had.
        limit: Duration,
    },
    /// The service answered with an error status.
    #[error("the service answered {status} ({code}){}", retry_hint(.retry_after))]
    Status {
        /// The HTTP status.
        status: u16,
        /// The code of the error body.
        code: ApiCode,
        /// The seconds the service asked to wait, when it said so in seconds.
        retry_after: Option<u64>,
    },
    /// A stream could not be written, or the stream of an answer is not valid.
    #[error("the stream is not valid")]
    Stream(#[from] StreamError),
    /// A JSON answer is not what the API gives.
    #[error("the answer is not what the API gives: {0}")]
    Answer(String),
    /// An answer is larger than the service sends.
    #[error("the answer is larger than the {limit} bytes the service sends")]
    TooLarge {
        /// The most bytes an answer may have.
        limit: usize,
    },
    /// The vault of an answer is not the vault of the call.
    #[error("the key is of vault {answered}, and the call is of vault {asked}")]
    OtherVault {
        /// The vault the call named.
        asked: VaultId,
        /// The vault the answer names, which is the key's.
        answered: VaultId,
    },
    /// A batch is over the service's limit, so it was not sent.
    #[error("the batch is {size} bytes, over the limit of {limit} bytes; it was not sent")]
    BatchTooLarge {
        /// The bytes of the whole body of the batch.
        size: usize,
        /// The most the service takes for it.
        limit: usize,
    },
    /// The service has no route that says where the derived tags stand.
    #[error(
        "the service has no route that says where its derived tags stand; it is older than this client"
    )]
    OlderService,
}

impl ClientError {
    /// The status code of the service's error answer, when this is one.
    pub fn api_code(&self) -> Option<ApiCode> {
        match self {
            Self::Status { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl From<ClientError> for StoreError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Status {
                code: ApiCode::SequenceExhausted,
                ..
            } => StoreError::SequenceExhausted,
            other => StoreError::Backend(Box::new(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::error::Error;

    use super::*;

    const CODES: [ApiCode; 19] = [
        ApiCode::Unauthorized,
        ApiCode::InsufficientScope,
        ApiCode::WrongVault,
        ApiCode::BadRequest,
        ApiCode::BadCursor,
        ApiCode::BadStream,
        ApiCode::UnsupportedMediaType,
        ApiCode::PayloadTooLarge,
        ApiCode::NotFound,
        ApiCode::MethodNotAllowed,
        ApiCode::RequestTimeout,
        ApiCode::Timeout,
        ApiCode::ServerBusy,
        ApiCode::RateLimited,
        ApiCode::StoreUnavailable,
        ApiCode::StoreCorrupt,
        ApiCode::SequenceExhausted,
        ApiCode::Internal,
        ApiCode::Other,
    ];

    #[test]
    fn a_code_round_trips_through_its_name_and_an_unknown_one_is_other() {
        for code in CODES {
            if code != ApiCode::Other {
                assert_eq!(ApiCode::from_name(code.as_str()), code);
            }
        }
        assert_eq!(ApiCode::from_name("something_new"), ApiCode::Other);
        assert_eq!(ApiCode::from_name(""), ApiCode::Other);
        let names: HashSet<&str> = CODES.iter().map(|code| code.as_str()).collect();
        assert_eq!(names.len(), CODES.len());
    }

    #[test]
    fn a_status_error_names_the_code_and_the_wait() {
        let plain = ClientError::Status {
            status: 401,
            code: ApiCode::Unauthorized,
            retry_after: None,
        }
        .to_string();
        assert!(
            plain.contains("401") && plain.contains("unauthorized"),
            "{plain}"
        );
        assert!(!plain.contains("try again"), "{plain}");
        let waiting = ClientError::Status {
            status: 429,
            code: ApiCode::RateLimited,
            retry_after: Some(3600),
        }
        .to_string();
        assert!(waiting.contains("3600"), "{waiting}");
    }

    #[test]
    fn sequence_exhausted_is_the_ports_own_error_and_the_rest_are_backend_faults() {
        let exhausted = ClientError::Status {
            status: 507,
            code: ApiCode::SequenceExhausted,
            retry_after: None,
        };
        assert!(matches!(
            StoreError::from(exhausted),
            StoreError::SequenceExhausted
        ));
        let busy = ClientError::Status {
            status: 503,
            code: ApiCode::ServerBusy,
            retry_after: Some(1),
        };
        let StoreError::Backend(cause) = StoreError::from(busy) else {
            panic!("a backend error");
        };
        let client = cause
            .downcast_ref::<ClientError>()
            .expect("the cause is the client's error");
        assert_eq!(client.api_code(), Some(ApiCode::ServerBusy));
    }

    #[test]
    fn a_variant_that_wraps_a_cause_has_it_as_its_source() {
        let error = ClientError::Connect("refused".into());
        assert!(error.source().is_some());
        assert!(
            ClientError::Deadline {
                limit: Duration::from_secs(1)
            }
            .source()
            .is_none()
        );
    }
}
