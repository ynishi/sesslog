//! The HTTP layer: [`router`] serves the storage port, the key port and the
//! session list over HTTP.
//!
//! The router is generic over the ports ([`Backend`]), never over a database:
//! the handlers hold `B: Store + KeyStore + SessionList + AuditLog` and reach
//! the database only through them, so they cannot make the deployment-wide reach
//! of the key store (`arch-lint.toml` also denies `crate::PgStore`,
//! `crate::postgres` and the adapters `crate::keys::pg` and `crate::audit::pg`
//! in this module, as a second line). The service speaks plain HTTP/1.1, for a
//! proxy that terminates TLS; the crate doc says how it is deployed.
//! [`router`] returns an `axum::Router`, which ties this crate's semver to
//! axum's; the binary and the tests are its users.
//!
//! The submodules decide one thing each: `extract` who the request is
//! (`Authenticated<S>`), `body` how the bodies of the stream routes are limited,
//! read and written, `cursor` the cursors of the wire, `query` the values of a
//! path and a query, `dto` the JSON bodies, `error` every failure and its
//! status, `limits` the [`Limits`] and their checks, `budget` the memory of the
//! bodies held at once, `rate` the rate of a key and `serve` the accept loop;
//! `entries`, `search`, `sessions`, `tags`, `keys` and `audit` are the handlers.
//!
//! # Limits
//!
//! A request is limited in time, in memory and in rate, by the [`Limits`] of the
//! [`ServiceOptions`]; the module doc of `limits` has the defaults and ranges.
//!
//! - **Time.** The head of a request, by [`serve()`], which the binary uses in place
//!   of `axum::serve` so that hyper's head timeout is on: a connection that does
//!   not send its head in time is closed, with no answer. The body of a batch, by
//!   one deadline from the start of the handler: past it `408 request_timeout`
//!   with `Connection: close`. The answer, by a layer of the router inside the
//!   tracing layer: a request not answered in time is `503 timeout`.
//! - **Memory.** The bodies of batches held at once are counted in a budget of
//!   bytes, tried and never waited for: `503 server_busy` with `Retry-After: 1`.
//!   A body is counted from before its first byte until its batch is stored,
//!   which is after its request was answered when the answer's time passed.
//! - **Rate.** Each key has a rate, asked of the rate gate after authentication
//!   and before anything is read: `429 rate_limited` with `Retry-After`.
//! - **A batch whole or not at all.** The put runs in a task of its own, spawned
//!   with the entries and the reservation. The deadline of a request drops the
//!   handler and so the handle of that task, never the put: the task runs
//!   `put_batch` to its end, which stores the batch whole or not at all as the
//!   storage port says, and then releases the reservation. So the router relies
//!   on nothing a backend does when its future is dropped. A task that panics or
//!   is cancelled is `500 internal`. A put that is still running when the
//!   process stops on a signal is cut with the runtime, and its transaction is
//!   rolled back, so a resend stores the batch.
//!
//! # Flow
//!
//! ```text
//! every request
//!   SetSensitiveRequestHeaders(Authorization) ──> TraceLayer: a span of the request (method,
//!        route template, and key id and vault once known), and in it an event of the
//!        response (status, latency); no header, query or body
//!   ──> deadline layer: not answered within the time of a request: 503 timeout
//!   ──> router: 404 / 405, or the handler
//!
//! GET /healthz   (no key; HEAD too)
//!   health ──> 200, empty body       reads no header, key, state or store
//!
//! Authenticated<S> (runs before any body is read)
//!   Authorization ──> bearer() ──> Token::parse ──> Token::hash
//!        │ CredentialError (Missing / NotBearer / Malformed): 401
//!        ▼
//!   KeyStore::find_key(hash) ──> Option<ApiKey>, passed on as it came
//!        │ KeyStoreError: 503
//!        ▼
//!   auth::authenticate::<S>(found, hash, clock())     (the one decision, scope included)
//!        │ AuthFailure: Unknown / Revoked / Expired: 401   MissingScope: 403
//!        │   the log line as before, then FailureGate::admit ──> tokio::spawn( AuditLog::record_failure )
//!        │   not awaited: the answer is the refusal's alone, whatever becomes of the event
//!        ▼ Principal<S> { key_id, vault, scopes }
//!        │ RateGate::admit(key id, now) over the rate of the key: 429 rate_limited, Retry-After
//!        ▼ (no body read, no last use written)
//!   tokio::spawn( KeyStore::record_use(&principal.used_at(now)) )   not awaited
//!        │ the write failed: logged at warn with the key id, without the token, dropped
//!        ▼ the handler
//!
//! POST /v1/entries:batch   [ingest]
//!   Content-Type ndjson? ── no: 415
//!   Content-Length > single? ── yes: 413
//!   collect_batch, under the deadline of the body: reserve Content-Length or 1 MiB (503 server_busy),
//!       frame by frame count bytes and line feeds, grow the reservation before the buffer grows
//!       │ past the deadline: 408 request_timeout
//!       │ over single: 413
//!       │ over batch and more than the footer's length after the second line feed: 413
//!       ▼ Bytes + Reservation, grown by the bound of the decoded batch (503 server_busy)
//!   spawn_blocking: StreamReader::new ──> header vault == principal.vault? ── no: 403
//!                   next_record* ── StreamError: 400 (variant, line, field; never its text);
//!                       │            the reader computes each entry's identifier from its
//!                       │            content: one that differs from `entry_id` is 400, field `entry_id`
//!                       ▼  len > batch and records != 1: 413
//!                   Vec<Entry>
//!   tokio::spawn( Store::put_batch(principal.vault, entries), then drop the Reservation )
//!        ──> PutOutcome ──> JSON 200       the handle is awaited; the deadline of the request drops it, not the put
//!                        │ StoreError: 503 / 500 / 507      a task that failed: 500
//!
//! POST /v1/entries:held   [ingest]
//!   Json<HeldQuestionBody> under HELD_BODY_LIMIT (415 / 413 / 400) ──> question_from_body (400)
//!   ──> question's vault == principal.vault? ── no: 403 wrong_vault
//!   ──> Store::held(principal.vault, &set): one read, no vault lock ──> JSON bitmap 200,
//!       Cache-Control: no-store        │ StoreError: 503 / 500   (the module `held` has its flow)
//!
//! GET /v1/entries/{entry_id}   [read]
//!   entry_id ── bad: 400 ──> get_by_id ──> None: 404 │ Some ──> write_stream ──> 200
//!
//! GET /v1/entries?...   [read]
//!   page_limit, range_after, range_filter ── bad: 400
//!   scan_range ──> Page ──> write_stream (8 MiB budget) ──> Written { body, count }
//!        ──> range_cursors: cut? the last written's cursor : page.next() / page.resume_after(after)
//!        ──> stream + Sesslog-Next-After-Ingest-Seq / Sesslog-Resume-After-Ingest-Seq
//!
//! GET /v1/sessions/{source}/{session}/entries?stream=&cursor=&limit=   [read]
//!   Source, SessionId, StreamId (plain text) ──> SessionScan; decode_session(text, &scan) ── bad: 400
//!   scan_session ──> Page ──> write_stream (8 MiB budget) ──> Written
//!        ──> session_next: cut? the last written's cursor : page.next()
//!        ──> stream + Sesslog-Next-Cursor = encode_session(&scan, &next)
//!
//! GET /v1/search?q=&source=&host=&profile=&session=&since=&until=&tag=&session_tag=&order=&limit=&before=   [read]
//!   search_tags, search_query, page_limit, search_order ── bad: 400
//!   order arrival: decode_search ── bad: 400 ──> Store::search          (newest first by arrival)
//!   order time:    decode_time   ── bad: 400 ──> Store::search_by_time  (newest first by time)
//!   ──> Page ──> write_stream (8 MiB budget) ──> Written
//!        ──> search_next / time_next: cut? the last written's cursor : page.next()
//!        ──> stream + Sesslog-Next-Before = encode_search(next) / encode_time(next)
//!        ──> + Sesslog-Tags-Standing: (options.standing)() before the store call, iff the query
//!            filters by a tag (SearchQuery::tag_filters, the one question about a query)
//!
//! GET /v1/tags/standing   [read]
//!   (options.standing)() ──> JSON {"standing": "not-through" | "changing" | "current",
//!   "rules": {harness: version of derive::rules}}, Cache-Control: no-store; no store call
//!
//! GET /v1/sessions?...   [read]
//!   decode_list, page_limit ──> SessionList::list_sessions ──> JSON, next_cursor = encode_list(next)
//!
//! /v1/keys...   [admin]
//!   Authenticated<Admin> ──> VaultReach::of(&principal) ──> issue_key / KeyStore::{list_keys,
//!   revoke_key}(&reach, ..) ──> JSON      (the request names no vault; the key store
//!   stores each change with its audit event)
//!
//! GET /v1/audit-events?before=&limit=   [admin]
//!   Authenticated<Admin> ──> VaultReach::of(&principal), event id, page_limit (400)
//!   ──> AuditLog::list_events(&reach, before, limit) ──> JSON {"events": [...], "next_before": id | null}
//!   newest first; only the admin key's own vault's events
//! ```
//!
//! # Invariants
//!
//! - The vault of every request is the vault of its key, never a value of the
//!   request.
//! - The scope a route needs is the type parameter of `Authenticated<S>` in the
//!   handler's signature, and authentication runs before any body is read.
//! - The handlers reach the database only through the ports, and the audit port
//!   has no method that writes an event of the caller's choosing: the extractor
//!   can record the failure it was given by `authenticate` and nothing else.
//! - The router knows neither the task that brings the derived tags in line nor
//!   the channel it writes: where the tags stand is the function
//!   [`ServiceOptions::standing`], which the binary gives (`arch-lint.toml`
//!   keeps `crate::reconcile` out of this module). Nothing here acts on the
//!   value; it is told in a header of a search by a tag and by one route.
//! - The router reads no wall clock: the time of now is [`ServiceOptions::clock`],
//!   and only the binary reads the system clock. The time a limit measures is
//!   tokio's monotonic clock, which tests pause and advance; the wall clock stays
//!   the one for `created_at`, expiry and the audit events.
//! - Rate and budget refuse before any store call, and a limit never stores part
//!   of a batch: a batch a limit ends is stored whole or not at all, and the
//!   answer of `503 timeout` says a resend is safe.
//! - `Authorization` is marked sensitive on every request, so any `Debug` of a
//!   header map prints it as `Sensitive`; the request's span records the method,
//!   the matched route template (not the URI), the key id and the vault, and the
//!   event of the response inside it records the status and the latency; neither
//!   records a header, a query or a body.
//! - `GET /healthz` is the one route without a key. It reads no header, key,
//!   state or store, so authentication, the rate, the audit events and the last
//!   use are not reached by it, whatever the request carries.
//! - An unknown path is `404`, a wrong method is `405`, both with the error
//!   body. There is no CORS: this is not a browser API.
//!
//! # Errors
//!
//! [`ApiError`] is every failure of a request; its doc has the table of statuses
//! and codes.

mod audit;
mod body;
mod budget;
mod cursor;
mod dto;
mod entries;
mod error;
mod extract;
mod held;
mod keys;
mod limits;
mod query;
mod rate;
mod search;
mod serve;
mod sessions;
mod tags;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use sesslog_core::app::{Store, TagsStanding};
use sesslog_core::domain::Timestamp;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::{Level, Span};

pub use self::body::{BATCH_LIMIT, RESPONSE_BUDGET};
use self::budget::BodyBudget;
pub use self::cursor::CursorError;
pub use self::error::{ApiError, StreamReport};
pub use self::extract::{Authenticated, CredentialError, bearer};
pub use self::limits::{
    ByteSize, DEFAULT_BODY_MEMORY_MIB, DEFAULT_BODY_READ_SECS, DEFAULT_HEADER_READ_SECS,
    DEFAULT_KEY_BURST, DEFAULT_KEY_RATE_PER_SECOND, DEFAULT_REQUEST_SECS, KeyRate, Limits,
    LimitsError, MAX_BODY_MEMORY_MIB, TimeoutSetting,
};
pub use self::query::MAX_LIMIT;
use self::rate::RateGate;
pub use self::serve::serve;
use crate::audit::{AuditLog, FailureGate};
use crate::keys::KeyStore;
use crate::sessions::SessionList;

/// What the router needs of its backend: the storage port, the key port, the
/// session list and the audit port, in a type that can be cloned into the tasks
/// the service spawns. [`PgStore`](crate::PgStore) is one; a test's fake is
/// another.
pub trait Backend:
    Store + KeyStore + SessionList + AuditLog + Clone + Send + Sync + 'static
{
}

impl<T> Backend for T where
    T: Store + KeyStore + SessionList + AuditLog + Clone + Send + Sync + 'static
{
}

/// The service's clock: the time of now, as a [`Timestamp`]. It is the clock
/// that writes `created_at` and that expiry is compared with.
pub type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Where the derived tags stand, as the router reads it: a function the binary
/// gives, which answers the value the task that brings the tags in line last
/// decided. The router does not know the task or how the value is kept; it
/// reads the function and tells what it answers.
pub type StandingOf = Arc<dyn Fn() -> TagsStanding + Send + Sync>;

/// What a router is given beside its backend.
///
/// The limits of a body are the stream format's and the issue's, and fixed. The
/// limits of time, of the memory of bodies and of the rate of a key are the
/// [`Limits`], [`Limits::DEFAULT`] unless [`ServiceOptions::with_limits`] says
/// otherwise. Where the derived tags stand is [`TagsStanding::NotThrough`]
/// unless [`ServiceOptions::with_standing`] says otherwise, so a router that no
/// task stands behind never says the tags are current.
#[derive(Clone)]
pub struct ServiceOptions {
    /// The time of now. Only the binary reads the system clock; a test gives a
    /// settable one.
    pub clock: Clock,
    /// The limits of time, memory and rate.
    pub limits: Limits,
    /// Where the derived tags stand.
    pub standing: StandingOf,
}

impl ServiceOptions {
    /// Options with this clock, the default limits, and a standing that is
    /// always [`TagsStanding::NotThrough`].
    pub fn new(clock: impl Fn() -> Timestamp + Send + Sync + 'static) -> Self {
        Self {
            clock: Arc::new(clock),
            limits: Limits::DEFAULT,
            standing: Arc::new(|| TagsStanding::NotThrough),
        }
    }

    /// These options with these limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// These options with this function for where the derived tags stand.
    #[must_use]
    pub fn with_standing(
        mut self,
        standing: impl Fn() -> TagsStanding + Send + Sync + 'static,
    ) -> Self {
        self.standing = Arc::new(standing);
        self
    }
}

/// The state of the router: the backend, the clock, the limits with the budget of
/// bodies and the gate of the rate, and the gate that saves a database call for
/// a failure event whose bucket already has its row this minute. It is made by
/// [`router`] and given to every handler; it has no public constructor.
pub struct AppState<B> {
    pub(crate) backend: B,
    pub(crate) clock: Clock,
    pub(crate) standing: StandingOf,
    pub(crate) failures: Arc<FailureGate>,
    pub(crate) limits: Limits,
    pub(crate) budget: BodyBudget,
    pub(crate) rate: Arc<RateGate>,
}

impl<B: Clone> Clone for AppState<B> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            clock: Arc::clone(&self.clock),
            standing: Arc::clone(&self.standing),
            failures: Arc::clone(&self.failures),
            limits: self.limits,
            budget: self.budget.clone(),
            rate: Arc::clone(&self.rate),
        }
    }
}

/// The router of the service over this backend.
///
/// It serves the routes of the crate doc: those under `/v1`, each with the scope
/// its handler's signature names, and `/healthz`, which needs no key. It layers,
/// outermost first, the marking of the `Authorization` header as sensitive and
/// the tracing of each request, and inside them the deadline of the answer
/// ([`Limits::request`]). The head timeout is that of [`serve()`], not the
/// router's.
pub fn router<B: Backend>(backend: B, options: ServiceOptions) -> Router {
    let limits = options.limits;
    let state = AppState {
        backend,
        clock: options.clock,
        standing: options.standing,
        failures: Arc::new(FailureGate::new()),
        limits,
        budget: BodyBudget::new(limits.body_memory()),
        rate: Arc::new(RateGate::new(limits.key_rate())),
    };
    Router::new()
        .route(
            "/v1/entries:batch",
            post(entries::batch::<B>).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/entries:held",
            post(held::held::<B>).layer(DefaultBodyLimit::max(held::BODY_LIMIT)),
        )
        .route("/v1/entries/{entry_id}", get(entries::get::<B>))
        .route("/v1/entries", get(entries::range::<B>))
        .route("/v1/search", get(search::search::<B>))
        .route("/v1/sessions", get(sessions::list::<B>))
        .route(
            "/v1/sessions/{source}/{session}/entries",
            get(sessions::scan::<B>),
        )
        .route("/v1/tags/standing", get(tags::standing::<B>))
        .route("/v1/keys", post(keys::issue::<B>).get(keys::list::<B>))
        .route("/v1/keys/{key_id}/revoke", post(keys::revoke::<B>))
        .route("/v1/audit-events", get(audit::list::<B>))
        .route("/healthz", get(health))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(from_fn_with_state(limits.request(), answer_in_time))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(request_span)
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
        ]))
        .with_state(state)
}

/// Ends a request that has not answered within `limit` with `503 timeout`. The
/// handler is dropped, and so is the handle of a batch's put, never the put,
/// which runs on in its own task.
async fn answer_in_time(State(limit): State<Duration>, request: Request, next: Next) -> Response {
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => ApiError::Timeout.into_response(),
    }
}

/// The span of a request: the method and the matched route template, and the
/// key id and vault, which the extractor records once the key is known. The URI
/// (and so the query) and the headers are not recorded.
fn request_span(request: &Request) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    tracing::info_span!(
        "request",
        method = %request.method(),
        route = %route,
        key_id = tracing::field::Empty,
        vault = tracing::field::Empty,
    )
}

/// Whether the process is up: `200` with an empty body. It reads no header, key,
/// state or store, and lies outside `/v1`. It does not ask the database: a check
/// that did would put an unauthenticated query on the shared pool at every call,
/// and one database outage would fail every machine's check at once.
async fn health() -> StatusCode {
    StatusCode::OK
}

/// An unknown path.
async fn not_found() -> ApiError {
    ApiError::NotFound
}

/// A known path with a method it does not take.
async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}
