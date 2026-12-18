//! The HTTP client of the adapter: one request with its deadline, the TLS under
//! it, the retries around it, and the bound of an answer's body.
//!
//! The client is `hyper-util`'s legacy client over HTTP/1.1 with
//! `hyper-rustls`, on tokio. This module is the only place that sleeps, and the
//! only place that talks to the network; whether to retry is decided by the pure
//! [`RetryPolicy`](super::retry::RetryPolicy).
//!
//! # Flow
//!
//! ```text
//! send(call) ──> once ──> timeout(attempt) { request ──> head ──> body, bounded }
//!                  │            │ Ok(reply) with a success status ───────────────> return it
//!                  │            │ Ok(reply) with another status ──> Failure::Status
//!                  │            └ Err(error) ──> Failure of the error
//!                  ▼
//!              RetryPolicy::decide(attempt, failure, Retry-After, jitter)
//!                  │ Stop ──> the reply or the error, as it came
//!                  └ After(wait) ──> sleep ──> next attempt
//! ```
//!
//! # Invariants
//!
//! - The TLS configuration is built with `ClientConfig::builder_with_provider`
//!   and the `ring` provider named: no process default is installed or read.
//!   Its roots are those `rustls-native-certs` loads from the system, loaded when
//!   an `https` store is built; a load that gives no root fails then, naming the
//!   cause. A store of `http` to a loopback address loads none.
//! - The token is in the `Authorization` header value, which is marked
//!   sensitive, and in no error.
//! - An attempt is bounded in time by [`Timeouts::attempt`](super::Timeouts), from
//!   sending to the last byte of the answer, and the connection by
//!   [`Timeouts::connect`](super::Timeouts).
//! - An answer's body is read frame by frame and refused past
//!   [`RESPONSE_LIMIT`], the most the service sends: [`RESPONSE_BUDGET`] plus one
//!   record of the largest size. The body of an error answer is read to
//!   [`ERROR_BODY_LIMIT`] and, past it, dropped: its code is then
//!   [`ApiCode::Other`](super::ApiCode::Other).
//! - A `Retry-After` is read as whole seconds; a date is read as absent.
//!
//! # Errors
//!
//! A request that could not be made or whose answer could not be read is a
//! [`ClientError`]: `Connect`, `Closed`, `Tls`, `Transport`, `Deadline` or
//! `TooLarge`. An answer with an error status is returned as a [`Reply`] for
//! the caller to turn into `ClientError::Status`, since `404` of a get is not a
//! failure. The module doc of [`super::error`] says what each means.

use std::error::Error;
use std::io;
use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes};
use hyper::header::{self, HeaderMap};
use hyper::{Method, Request, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{self, Client};
use hyper_util::rt::TokioExecutor;
use ring::rand::{SecureRandom, SystemRandom};
use sesslog_core::infra::stream::MAX_SINGLE_RECORD_STREAM_LEN;
use sesslog_core::infra::wire::RESPONSE_BUDGET;

use super::config::{ApiToken, ServiceUrl, Timeouts};
use super::error::{BoxError, ClientError};
use super::retry::{Failure, Retry, RetryPolicy};

/// The most bytes an answer's body has: the service cuts a page at
/// [`RESPONSE_BUDGET`] after the record that passes it, which is at most one
/// record of the largest size.
pub(super) const RESPONSE_LIMIT: usize = RESPONSE_BUDGET + MAX_SINGLE_RECORD_STREAM_LEN;

/// The most bytes of an error answer's body that are read: its body is a line
/// of JSON.
pub(super) const ERROR_BODY_LIMIT: usize = 64 * 1024;

/// A request: a method, the route with its query, and the body of a `POST`.
pub(super) struct Call {
    pub(super) method: Method,
    /// The path of the route, from the first `/`, with its query.
    pub(super) target: String,
    /// The body a `POST` sends, with its content type: a stream as
    /// `application/x-ndjson`, a question as `application/json`.
    pub(super) body: Option<(&'static str, Bytes)>,
}

impl Call {
    /// A `GET` of a route.
    pub(super) fn get(target: String) -> Self {
        Self {
            method: Method::GET,
            target,
            body: None,
        }
    }

    /// A `POST` of a route that takes no body.
    pub(super) fn post(target: String) -> Self {
        Self {
            method: Method::POST,
            target,
            body: None,
        }
    }

    /// A `POST` of a stream to a route.
    pub(super) fn post_stream(target: String, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            target,
            body: Some(("application/x-ndjson", body)),
        }
    }

    /// A `POST` of a JSON document to a route.
    pub(super) fn post_json(target: String, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            target,
            body: Some(("application/json", body)),
        }
    }
}

/// What the service answered: the status, the headers and the body, bounded.
pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Bytes,
}

impl Reply {
    /// The `Retry-After` of the answer in whole seconds. A date, or anything
    /// that is not a number of seconds, is absent.
    pub(super) fn retry_after(&self) -> Option<u64> {
        let value = self.headers.get(header::RETRY_AFTER)?;
        // A value that is not text, or not a number of seconds, is not a wait
        // the client can use, so it is the same as none.
        match value.to_str().map(|text| text.trim().parse::<u64>()) {
            Ok(Ok(seconds)) => Some(seconds),
            Ok(Err(_)) | Err(_) => None,
        }
    }
}

/// The connection to one service: its client, its URL, its token and its time
/// limits.
pub(super) struct Transport {
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
    url: ServiceUrl,
    token: ApiToken,
    timeouts: Timeouts,
}

impl Transport {
    /// Builds the client. An `https` URL loads the system's roots here.
    pub(super) fn new(
        url: ServiceUrl,
        token: ApiToken,
        timeouts: Timeouts,
    ) -> Result<Self, ClientError> {
        let tls = tls_config(url.is_https())?;
        let mut http = HttpConnector::new();
        // The scheme is `https` or loopback `http`, as `ServiceUrl` decided; the
        // connector under the TLS one must not refuse `https` itself.
        http.enforce_http(false);
        http.set_connect_timeout(Some(timeouts.connect));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            client,
            url,
            token,
            timeouts,
        })
    }

    /// The URL of the service.
    pub(super) fn url(&self) -> &ServiceUrl {
        &self.url
    }

    /// Sends the call, trying again as the policy says, and returns the last
    /// reply or error.
    pub(super) async fn send(&self, call: &Call) -> Result<Reply, ClientError> {
        let mut attempt = 1;
        loop {
            let result = self.once(call).await;
            let (failure, retry_after) = match &result {
                Ok(reply) if reply.status.is_success() => return result,
                Ok(reply) => (Failure::Status(reply.status.as_u16()), reply.retry_after()),
                Err(error) => (failure_of(error), None),
            };
            match RetryPolicy::decide(attempt, failure, retry_after, jitter()) {
                Retry::Stop => return result,
                Retry::After(wait) => {
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                }
            }
        }
    }

    /// The call sent once, within the time of an attempt, and never again by
    /// the retry rule: for the one request that is not safe to send twice,
    /// issuing a key.
    pub(super) async fn send_once(&self, call: &Call) -> Result<Reply, ClientError> {
        self.once(call).await
    }

    /// One attempt, within its time.
    async fn once(&self, call: &Call) -> Result<Reply, ClientError> {
        let limit = self.timeouts.attempt;
        match tokio::time::timeout(limit, self.exchange(call)).await {
            Ok(result) => result,
            Err(_) => Err(ClientError::Deadline { limit }),
        }
    }

    /// Sends the request, reads the head and then the body.
    async fn exchange(&self, call: &Call) -> Result<Reply, ClientError> {
        let mut builder = Request::builder()
            .method(call.method.clone())
            .uri(self.url.join(&call.target))
            .header(header::AUTHORIZATION, self.token.authorization());
        let body = match &call.body {
            Some((content_type, body)) => {
                builder = builder.header(header::CONTENT_TYPE, *content_type);
                body.clone()
            }
            None => Bytes::new(),
        };
        let request = builder
            .body(Full::new(body))
            .map_err(|error| ClientError::Transport(Box::new(error)))?;
        let response = self.client.request(request).await.map_err(request_error)?;
        let (parts, body) = response.into_parts();
        let success = parts.status.is_success();
        let cap = if success {
            RESPONSE_LIMIT
        } else {
            ERROR_BODY_LIMIT
        };
        let body = match collect_bounded(body, cap).await {
            Ok(body) => body,
            Err(BodyFailure::TooLarge) if !success => Bytes::new(),
            Err(BodyFailure::TooLarge) => return Err(ClientError::TooLarge { limit: cap }),
            Err(BodyFailure::Read(error)) => return Err(ClientError::Transport(error)),
        };
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }
}

/// How the retry rule sees an error.
fn failure_of(error: &ClientError) -> Failure {
    match error {
        ClientError::Connect(_) => Failure::Connect,
        ClientError::Closed(_) => Failure::ClosedBeforeHead,
        ClientError::Tls(_) => Failure::Tls,
        ClientError::Deadline { .. } => Failure::Deadline,
        ClientError::Transport(_) | ClientError::TooLarge { .. } => Failure::Body,
        _ => Failure::Other,
    }
}

/// A fraction from 0 up to 1 (not including it) from the system's random
/// source. A source that fails gives 1, the longest wait of the range.
fn jitter() -> f64 {
    let mut bytes = [0_u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 1.0;
    }
    // The top 53 bits, which an `f64` holds exactly.
    (u64::from_be_bytes(bytes) >> 11) as f64 / (1_u64 << 53) as f64
}

/// The errors of a source chain, from the error itself.
fn chain<'a>(error: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
    std::iter::successors(Some(error), |&error| error.source())
}

/// Whether the error, or something under it, is a failure of TLS: a
/// `rustls::Error`, bare or inside the `io::Error` the connector wraps it in
/// (which hides it from `source`).
fn is_tls(error: &(dyn Error + 'static)) -> bool {
    chain(error).any(|error| {
        error.is::<rustls::Error>() || error.downcast_ref::<io::Error>().is_some_and(io_holds_tls)
    })
}

/// Whether an `io::Error` wraps a `rustls::Error`, however many `io::Error`
/// layers lie between (a handshake failure is one `io::Error` in another, and
/// `io::Error::source` skips the inner one, so `get_ref` is followed down).
fn io_holds_tls(error: &io::Error) -> bool {
    let mut current = error;
    while let Some(inner) = current.get_ref() {
        if inner.is::<rustls::Error>() {
            return true;
        }
        match inner.downcast_ref::<io::Error>() {
            Some(next) => current = next,
            None => return false,
        }
    }
    false
}

/// Whether the error is a connection that closed before the head of the
/// answer.
fn is_closed_before_head(error: &(dyn Error + 'static)) -> bool {
    chain(error).any(|error| {
        error.downcast_ref::<hyper::Error>().is_some_and(|error| {
            error.is_incomplete_message() || error.is_closed() || error.is_canceled()
        })
    })
}

/// The client's error for a request that got no answer.
fn request_error(error: legacy::Error) -> ClientError {
    if is_tls(&error) {
        ClientError::Tls(Box::new(error))
    } else if error.is_connect() {
        ClientError::Connect(Box::new(error))
    } else if is_closed_before_head(&error) {
        ClientError::Closed(Box::new(error))
    } else {
        ClientError::Transport(Box::new(error))
    }
}

/// The TLS configuration: the `ring` provider named, the system's roots when
/// the store is `https`, no client certificate.
fn tls_config(load_roots: bool) -> Result<rustls::ClientConfig, ClientError> {
    let mut roots = rustls::RootCertStore::empty();
    if load_roots {
        let loaded = rustls_native_certs::load_native_certs();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            let cause = loaded.errors.first().map_or_else(
                || "the system holds no root certificate".to_owned(),
                ToString::to_string,
            );
            return Err(ClientError::Roots(cause));
        }
    }
    let provider = Arc::new(ring_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ClientError::Tls(Box::new(error)))?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

/// The `ring` provider of `rustls`, named rather than taken from a process
/// default.
///
/// `rustls` 0.23.48 deprecated `rustls::crypto::ring::default_provider` because
/// `ring` has no post-quantum key exchange, and offers no other constructor of a
/// `ring` provider: the providers with one are on `aws-lc-rs`, whose licence
/// `deny.toml` does not allow and which would be a second cryptographic library
/// beside `ring`. `rustls` itself calls this function under the same `allow`
/// when its `ring` feature is the one chosen. The key exchange is therefore a
/// classical one, listed in the crate doc's Limitations.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Why a body was not collected.
enum BodyFailure {
    TooLarge,
    Read(BoxError),
}

/// Collects a body frame by frame, refusing it as soon as it passes `cap`.
async fn collect_bounded<B>(mut body: B, cap: usize) -> Result<Bytes, BodyFailure>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    // A length that does not fit a `usize` is more than any cap.
    let declared_over = match usize::try_from(body.size_hint().lower()) {
        Ok(lower) => lower > cap,
        Err(_) => true,
    };
    if declared_over {
        return Err(BodyFailure::TooLarge);
    }
    let mut collected: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| BodyFailure::Read(error.into()))?;
        if let Ok(data) = frame.into_data() {
            if collected.len().saturating_add(data.len()) > cap {
                return Err(BodyFailure::TooLarge);
            }
            collected.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(collected))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::Frame;

    use super::*;

    /// A body of frames, each of the given bytes, that counts nothing.
    struct Frames(VecDeque<Bytes>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Ready(self.0.pop_front().map(|bytes| Ok(Frame::data(bytes))))
        }
    }

    fn frames(sizes: &[usize]) -> Frames {
        Frames(
            sizes
                .iter()
                .map(|&size| Bytes::from(vec![7_u8; size]))
                .collect(),
        )
    }

    async fn collected(sizes: &[usize], cap: usize) -> Result<usize, ()> {
        match collect_bounded(frames(sizes), cap).await {
            Ok(bytes) => Ok(bytes.len()),
            Err(BodyFailure::TooLarge) => Err(()),
            Err(BodyFailure::Read(error)) => panic!("a read error: {error}"),
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn the_limit_of_an_answer_is_the_budget_plus_the_largest_single_record() {
        assert_eq!(
            RESPONSE_LIMIT,
            RESPONSE_BUDGET + MAX_SINGLE_RECORD_STREAM_LEN
        );
        const { assert!(ERROR_BODY_LIMIT < RESPONSE_LIMIT) };
    }

    #[test]
    fn a_body_up_to_the_cap_is_collected_and_one_byte_past_it_is_refused() {
        block_on(async {
            assert_eq!(collected(&[], 10).await, Ok(0));
            assert_eq!(collected(&[4, 6], 10).await, Ok(10));
            assert_eq!(collected(&[10], 10).await, Ok(10));
            assert_eq!(collected(&[4, 7], 10).await, Err(()));
            assert_eq!(collected(&[11], 10).await, Err(()));
            assert_eq!(collected(&[5, 5, 1], 10).await, Err(()));
        });
    }

    #[test]
    fn a_body_that_declares_more_than_the_cap_is_refused_before_it_is_read() {
        block_on(async {
            let body = Full::new(Bytes::from(vec![1_u8; 11]));
            assert!(matches!(
                collect_bounded(body, 10).await,
                Err(BodyFailure::TooLarge)
            ));
            let body = Full::new(Bytes::from(vec![1_u8; 10]));
            assert_eq!(
                collect_bounded(body, 10).await.ok().map(|b| b.len()),
                Some(10)
            );
        });
    }

    fn reply_with(retry_after: Option<&str>) -> Reply {
        let mut headers = HeaderMap::new();
        if let Some(value) = retry_after {
            headers.insert(header::RETRY_AFTER, value.parse().unwrap());
        }
        Reply {
            status: StatusCode::TOO_MANY_REQUESTS,
            headers,
            body: Bytes::new(),
        }
    }

    #[test]
    fn retry_after_is_whole_seconds_and_a_date_is_absent() {
        assert_eq!(reply_with(Some("1")).retry_after(), Some(1));
        assert_eq!(reply_with(Some(" 30 ")).retry_after(), Some(30));
        assert_eq!(reply_with(Some("0")).retry_after(), Some(0));
        assert_eq!(
            reply_with(Some("Wed, 21 Oct 2026 07:28:00 GMT")).retry_after(),
            None
        );
        assert_eq!(reply_with(Some("-1")).retry_after(), None);
        assert_eq!(reply_with(Some("1.5")).retry_after(), None);
        assert_eq!(reply_with(None).retry_after(), None);
    }

    #[test]
    fn a_tls_error_is_found_bare_and_inside_an_io_error() {
        let bare = rustls::Error::General("x".to_owned());
        assert!(is_tls(&bare));
        let wrapped = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("x".to_owned()),
        );
        assert!(is_tls(&wrapped));
        let inner = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("x".to_owned()),
        );
        let layered = io::Error::other(inner);
        assert!(is_tls(&layered));
        let plain = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert!(!is_tls(&plain));
        assert!(!is_closed_before_head(&plain));
    }

    #[test]
    fn the_jitter_is_a_fraction_below_one() {
        for _ in 0..64 {
            let fraction = jitter();
            assert!(
                (0.0..1.0).contains(&fraction) || fraction == 1.0,
                "{fraction}"
            );
        }
    }

    #[test]
    fn every_error_has_a_failure_for_the_retry_rule() {
        assert_eq!(
            failure_of(&ClientError::Connect("x".into())),
            Failure::Connect
        );
        assert_eq!(
            failure_of(&ClientError::Closed("x".into())),
            Failure::ClosedBeforeHead
        );
        assert_eq!(failure_of(&ClientError::Tls("x".into())), Failure::Tls);
        assert_eq!(
            failure_of(&ClientError::Deadline {
                limit: std::time::Duration::from_secs(1)
            }),
            Failure::Deadline
        );
        assert_eq!(
            failure_of(&ClientError::Transport("x".into())),
            Failure::Body
        );
        assert_eq!(failure_of(&ClientError::Answer("x".into())), Failure::Other);
    }
}
