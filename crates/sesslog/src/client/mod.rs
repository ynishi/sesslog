//! The client of the hosted service: the storage port over HTTP.
//!
//! [`HttpStore`] implements [`Store`] against a `sesslog-server`, so anything
//! written for the port (the contract suite, a collector, the commands of the
//! binary) runs against a service the way it runs against the in-memory store.
//! It builds nothing of an entry's content: it sends [`Entry`] values in the
//! stream format and reads them back as they were stored. The module is behind
//! the `client` feature, which the `cli` feature enables.
//!
//! The parts, one decision each: [`config`] the URL, the token and the time
//! limits as values; `transport` the HTTP client, TLS, one request with its
//! deadline and the bound of an answer; [`retry`] the pure rule of trying again;
//! `wire` the JSON of the error body, the outcome of a batch and the session
//! list; [`batch`] how a caller fills batches that fit; [`error`] the errors.
//!
//! # Flow
//!
//! ```text
//! put_batch(vault, batch)
//!   PutPlan::from_batch ──> the first entry of each identifier
//!   StreamWriter ──> one stream of the vault the call names
//!      │ whole body over the limit ──> BatchTooLarge, nothing sent
//!      ▼
//!   POST /v1/entries:batch ──> JSON outcome ──> checked against the entries sent
//!   ──> PutPlan::finish ──> PutOutcome
//!
//! get_by_id(vault, id)          GET /v1/entries/{id} ──> 404: None │ stream of one entry
//!
//! scan_session / scan_range / search (vault, ..., limit)
//!   want = limit + 1
//!   loop: GET with the cursor of the last entry held and limit min(want - held, 1000)
//!         ──> stream ──> vault of its header is the vault asked? ──> next_stored
//!         held >= want, or the answer names no next page ──> stop
//!   Page::from_overfetch(held, limit)
//!
//!   scan_session   GET /v1/sessions/{source}/{session}/entries?stream=&cursor=&limit=
//!   scan_range     GET /v1/entries?after_ingest_seq=&source=&since=&until=&limit=
//!   search         GET /v1/search?q=&source=&host=&profile=&session=&since=&until=
//!                      &tag=&session_tag=&before=&limit=            (q only when the query has a text,
//!                                                                   a tag= for each tag it wants)
//!   search_by_time the same, with order=time and the cursor of a search by time
//!
//! key_vault()      GET /v1/entries?limit=1 ──> the vault of the stream's header
//! list_sessions()  GET /v1/sessions?cursor=&limit= ──> SessionListPage
//!
//! tags_standing()  GET /v1/tags/standing ──> TagsReport { standing: TagsTold, rules }
//!                    │ 404: ClientError::OlderService
//! search_tags_told()  what the answers of the searches by a tag said, the weakest
//!                    (None: no search by a tag; no header: NotSaid)
//!
//! issue_key(&IssueKeyRequest)   POST /v1/keys {label, scopes, expires_at, env} ──> IssuedKey (the token, once)
//!                                 sent once, never again by the retry rule
//! list_keys()                   GET  /v1/keys ──> Vec<KeyRecord>
//! revoke_key(key_id)            POST /v1/keys/{key_id}/revoke ──> RevokedKey
//! list_audit_events(before, limit)   GET /v1/audit-events?before=&limit= ──> AuditEventsPage
//!                                 (the four need the scope `admin` and reach the key's own vault)
//!
//! every request: Transport::send ──> attempt within its deadline ──> RetryPolicy
//! ```
//!
//! # Invariants
//!
//! - **The vault is checked on every answer that carries entries.** A request
//!   names no vault: the service takes it from the key. The vault the caller
//!   means comes from the store configuration, so the vault of an answer's
//!   stream header must be the vault the call named, or the call fails with
//!   [`ClientError::OtherVault`] before a record is handed out. Without the
//!   check a key of another vault would read as "no such entry" or "no
//!   entries".
//! - **The page rule is the core's.** The port's page is built by
//!   `Page::from_overfetch` from up to `limit + 1` entries. The adapter follows
//!   the service's pages (it asks for at most 1000 at a time, and the service
//!   may cut a page at its response budget) until it holds `limit + 1` entries
//!   or the service names no next page, and reads only whether
//!   `Sesslog-Next-Cursor` (a session scan), `Sesslog-Next-After-Ingest-Seq` (a
//!   range scan) or `Sesslog-Next-Before` (a search) is present. It sends the
//!   cursor of the last entry it holds, in the core's text. So a page the
//!   service cut is not read as the end. A page holds up to `limit + 1` entries
//!   in memory.
//! - **A search keeps to what it asked.** A search with a tag filter or the
//!   order by time needs the service to say, in `Sesslog-Search-Honours`, that
//!   it honours them: the header is a list separated by commas, and it must hold
//!   each of `tag`, `session_tag` and `order` the search uses, whatever else it
//!   holds. A service older than the tags would ignore them and answer other
//!   entries, so an answer without them is [`ClientError::Answer`]. Every page of a search must fall newest first in
//!   the order asked for, below the cursor it was asked with, or it is
//!   [`ClientError::Answer`] too.
//! - **What a search by a tag was told is kept, and nothing acts on it.** The
//!   answer of a search that filters by a tag
//!   ([`SearchQuery::tag_filters`](sesslog_core::app::SearchQuery::tag_filters),
//!   the one question about a query) carries `Sesslog-Tags-Standing` when the
//!   service is of this version. The store keeps the weakest of what its
//!   searches by a tag were told, in the order `NotSaid`, `not-through`,
//!   `changing`, `current` ([`TagsTold`]), and [`HttpStore::search_tags_told`]
//!   answers it; an answer with no header, or with a text this client does not
//!   know, is `NotSaid`. The entries a search returns are the same whatever it
//!   was told, and the port does not change: the command that searches reads
//!   the record afterwards.
//! - **No batch is split.** `put_batch` sends one stream in one request or
//!   refuses it before sending, so the port's "whole or not at all" holds over
//!   HTTP. [`BatchPlan`] fills batches that fit.
//! - **Every request but one is safe to send again**, which is what the retry
//!   rule relies on: the reads, `put_batch`, which is idempotent, `held`, which
//!   changes nothing, the list of keys and of audit events, and a revoke, which
//!   keeps the first time. The one that is not is `issue_key`: it is sent once,
//!   since a second `POST` after the service stored the key would issue another
//!   and lose the first token.
//! - **A key's token is shown once and wiped.** [`IssuedKey`] holds it in a
//!   `Zeroizing` string and its `Debug` shows none; the key and event records
//!   hold no token and no hash. A scope, a key id, an event id, a label and an
//!   environment label are text the client passes on: the service checks them
//!   and its refusal is the error, so the client holds no second copy of those
//!   rules.
//! - **`held` is answered against what was asked.** The question names the
//!   configured vault, and the answer is read against the set that was sent
//!   (`sesslog_core::infra::held::holding_from_answer`): an answer of another
//!   vault is [`ClientError::OtherVault`], and one of another count or bitmap is
//!   [`ClientError::Answer`].
//! - **An entry is what was written.** The entries sent and read are plain: the
//!   raw bytes as the harness wrote them, and the labels that say where they
//!   came from. The service recomputes each entry identifier from the content,
//!   and this client does the same when it reads a stream.
//! - **The token is in a sensitive header value and in no error.**
//! - The answers' values are the core's: the limits of a body and the text of the
//!   cursors are [`sesslog_core::infra::wire`], and a stored record is read by
//!   the stream format's `next_stored`.
//!
//! # Errors
//!
//! [`ClientError`] says which and what to do; through the port it is inside
//! `StoreError::Backend`, except `507 sequence_exhausted`, which is
//! `StoreError::SequenceExhausted`. A `404` on `get_by_id` is `None`.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use std::num::NonZeroU32;
//!
//! use sesslog::app::{SearchFilter, SearchQuery, SearchText, Store};
//! use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
//! use sesslog::domain::VaultId;
//! use zeroize::Zeroizing;
//!
//! let url = ServiceUrl::parse("https://sesslog.example")?;
//! let token = ApiToken::new(Zeroizing::new("the token of a key".to_owned()))?;
//! let store = HttpStore::new(url, token, Timeouts::DEFAULT)?;
//! let vault: VaultId = "2f0c9e1a-77b4-4c1d-9a3e-5b6d8f102c47".parse()?;
//! let query = SearchQuery::new(SearchText::new("cargo test")?, SearchFilter::default());
//! let page = store.search(vault, &query, NonZeroU32::MIN, None).await?;
//! # let _ = page;
//! # Ok(())
//! # }
//! ```

pub mod batch;
pub mod config;
pub mod error;
pub mod retry;
mod transport;
mod wire;

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Mutex, PoisonError};

use hyper::body::Bytes;
use hyper::header::HeaderMap;
use sesslog_core::app::{
    EntryIdSet, Holding, Page, PutOutcome, PutPlan, RangeFilter, SearchQuery, SessionScan, Store,
    StoreError, StoredEntry, TagFilters, TagsTold,
};
use sesslog_core::domain::{
    Entry, EntryId, Host, IngestSeq, Profile, RangeCursor, SearchCursor, SessionCursor, SessionId,
    Source, Tags, TimeCursor, Timestamp, VaultId,
};
use sesslog_core::infra::held::{HeldAnswerBody, holding_from_answer, question_body};
use sesslog_core::infra::stream::{StreamReader, StreamWriter, binary_to_text, time_to_text};
use sesslog_core::infra::wire::{
    SEARCH_HONOURS, TAGS_STANDING, search_cursor_to_text, session_cursor_to_text, tags_told,
    time_cursor_to_text,
};
use url::form_urlencoded::Serializer;
use zeroize::Zeroizing;

pub use self::batch::BatchPlan;
pub use self::config::{ApiToken, ServiceUrl, Timeouts, TokenRefused, UrlError};
pub use self::error::{ApiCode, ClientError};
pub use self::retry::RetryPolicy;
use self::transport::{Call, Reply, Transport};

/// The header with the cursor of the next page of a session scan.
const NEXT_CURSOR: &str = "sesslog-next-cursor";

/// The header with the cursor of the next page of a search, present when more
/// follow.
const NEXT_BEFORE: &str = "sesslog-next-before";

/// The header with the ingest sequence a reader of a range goes on after, when
/// more follow.
const NEXT_AFTER_INGEST_SEQ: &str = "sesslog-next-after-ingest-seq";

/// The most entries the service gives in one answer.
const MAX_PAGE: u32 = 1_000;

/// The cursor of the next page of the session list: the service's opaque text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionListCursor(String);

impl SessionListCursor {
    /// Wraps the text the service gave.
    pub fn new(text: String) -> Self {
        Self(text)
    }

    /// The text, to give back to the service.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One session of the session list, as the service gives it: which session it
/// is, where it came from, and what the store counted of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHead {
    /// The harness the session came from.
    pub source: Source,
    /// What the harness calls the session.
    pub session: SessionId,
    /// The machine of the latest entry of the session.
    pub host: Host,
    /// The profile of the latest entry of the session, if it has one.
    pub profile: Option<Profile>,
    /// The earliest event time of its entries, if any has one.
    pub first_event_time: Option<Timestamp>,
    /// The latest event time of its entries, if any has one.
    pub last_event_time: Option<Timestamp>,
    /// When the first entry was taken in.
    pub first_ingested_at: Timestamp,
    /// When the last entry was taken in.
    pub last_ingested_at: Timestamp,
    /// How many entries the session has.
    pub entry_count: u64,
    /// The sum of the raw sizes of its entries.
    pub raw_bytes_total: u64,
    /// The ingest sequence of its last entry.
    pub last_ingest_seq: IngestSeq,
    /// The tags of the session, every origin merged: its title, the directory
    /// it started in, the paths it touched and the others the service derives
    /// or was given. A service that sends none gives no tags. Of a
    /// many-valued name the service shows a bounded part.
    pub tags: Tags,
    /// How many values of its many-valued tags the service did not show.
    pub tags_omitted: u64,
}

/// One page of the session list, newest session first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionListPage {
    /// The sessions of the page.
    pub heads: Vec<SessionHead>,
    /// The cursor of the next page, or `None` at the end.
    pub next: Option<SessionListCursor>,
}

/// A key as the service lists it: no hash and no token. The ids, the scopes and
/// the prefix are the service's text, passed on as it gave them; the times are
/// read with the stream format's one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// The identifier of the key.
    pub key_id: String,
    /// The vault of the key.
    pub vault_id: String,
    /// What tells the key apart: its label and the first characters of its
    /// secret.
    pub prefix: String,
    /// What a person calls the key.
    pub label: String,
    /// What the key may do, as names.
    pub scopes: Vec<String>,
    /// When the key was made.
    pub created_at: Timestamp,
    /// When the key stops working, if it does.
    pub expires_at: Option<Timestamp>,
    /// When the key was revoked, if it was.
    pub revoked_at: Option<Timestamp>,
    /// The time of the last request that authenticated with the key.
    pub last_used_at: Option<Timestamp>,
    /// The admin key that issued this key, or `None` when a job did.
    pub issued_by: Option<String>,
}

/// A key just issued, with its token: the only time the service shows it. The
/// token is wiped from memory when this is dropped, and `Debug` shows none of
/// it.
pub struct IssuedKey {
    /// The key as stored.
    pub key: KeyRecord,
    token: Zeroizing<String>,
}

impl IssuedKey {
    /// A key and the token its answer held.
    fn new(key: KeyRecord, token: String) -> Self {
        Self {
            key,
            token: Zeroizing::new(token),
        }
    }

    /// The token, to show once.
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for IssuedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedKey")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// What the service asks to issue a key. A scope, a label and an environment
/// label are text the client passes on: the service checks each, and its
/// refusal is the client's error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueKeyRequest {
    /// What a person calls the key.
    pub label: String,
    /// The names of what the key may do.
    pub scopes: Vec<String>,
    /// When the key stops working; `None` for a key that does not expire.
    pub expires_at: Option<Timestamp>,
    /// The environment label of its token; `None` for the service's default.
    pub env: Option<String>,
}

/// What a revoke answered: the key, and when it was revoked (the first time,
/// when it had been revoked before).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedKey {
    /// The key that was revoked.
    pub key_id: String,
    /// When it was revoked.
    pub revoked_at: Timestamp,
}

/// An audit event as the service lists it: every field, `None` where the kind
/// of event has none. It holds no token, no hash and no label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventRecord {
    /// The identifier of the event, which rises with every event added.
    pub event_id: i64,
    /// When it happened.
    pub occurred_at: Timestamp,
    /// What kind of event it is.
    pub kind: String,
    /// What became of it.
    pub outcome: String,
    /// The vault, if the event has one.
    pub vault_id: Option<String>,
    /// Who acted: `key`, `command` or `unidentified`.
    pub actor: String,
    /// The key that acted.
    pub actor_key_id: Option<String>,
    /// The key that was issued or revoked.
    pub target_key_id: Option<String>,
    /// The scope a refusal is about.
    pub scope: Option<String>,
    /// The scopes an issued key was granted.
    pub granted_scopes: Option<Vec<String>>,
    /// The start of the minute a failure was coalesced in.
    pub window_start: Option<Timestamp>,
}

/// One page of the audit events of the key's vault, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventsPage {
    /// The events of the page.
    pub events: Vec<AuditEventRecord>,
    /// The identifier to ask `before` for the next page, or `None` at the end.
    pub next_before: Option<i64>,
}

/// How a search of one order is asked for and paged: the value of `order` in
/// its query (none for arrival), the text of its cursor, and the cursor of an
/// entry.
#[derive(Clone, Copy)]
struct SearchWay<C> {
    order: Option<&'static str>,
    to_text: fn(C) -> String,
    of: fn(&StoredEntry) -> C,
}

/// A search newest first by arrival.
const BY_ARRIVAL: SearchWay<SearchCursor> = SearchWay {
    order: None,
    to_text: search_cursor_to_text,
    of: StoredEntry::search_cursor,
};

/// A search newest first by time.
const BY_TIME: SearchWay<TimeCursor> = SearchWay {
    order: Some("time"),
    to_text: time_cursor_to_text,
    of: StoredEntry::time_cursor,
};

/// What a search asks for that only a service that honours the tags gives, as
/// the members of [`SEARCH_HONOURS`] it needs: `tag` for a tag of the entry,
/// `session_tag` for a tag of its session, `order` for an order other than
/// arrival. Empty for a search any service answers alike.
fn needs_honours(query: &SearchQuery, order: Option<&str>) -> Vec<&'static str> {
    let mut needed = Vec::new();
    let filters = query.tag_filters();
    if matches!(filters, TagFilters::Entry | TagFilters::Both) {
        needed.push("tag");
    }
    if matches!(filters, TagFilters::Session | TagFilters::Both) {
        needed.push("session_tag");
    }
    if order.is_some() {
        needed.push("order");
    }
    needed
}

/// Whether the value of [`SEARCH_HONOURS`], a list of members separated by
/// commas, holds every member in `needed`. A member this client does not know
/// is no harm: a later service may honour more than it asks.
fn honoured(value: Option<&str>, needed: &[&str]) -> bool {
    if needed.is_empty() {
        return true;
    }
    let Some(value) = value else {
        return false;
    };
    let members: Vec<&str> = value.split(',').map(str::trim).collect();
    needed.iter().all(|member| members.contains(member))
}

/// Whether `entries` fall strictly in the order `of` gives, each below the one
/// before it and the first below `before`: newest first, as a search lists.
fn falls<C: Ord + Copy>(
    entries: &[StoredEntry],
    before: Option<C>,
    of: fn(&StoredEntry) -> C,
) -> bool {
    let mut previous = before;
    for entry in entries {
        let cursor = of(entry);
        if previous.is_some_and(|previous| cursor >= previous) {
            return false;
        }
        previous = Some(cursor);
    }
    true
}

/// What `GET /v1/tags/standing` answered: where the service says its derived
/// tags stand, and the version of the rules its binary holds for each harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagsReport {
    /// What the answer said of where the tags stand. A text this client does
    /// not know is [`TagsTold::NotSaid`], as an absent header is.
    pub standing: TagsTold,
    /// The version of the rules of each harness, by the harness's name.
    pub rules: BTreeMap<String, u16>,
}

/// The weakest thing the answers of the searches by a tag said of where the
/// derived tags stand, kept for the life of one [`HttpStore`].
///
/// A search takes `&self`, so the record is behind a `Mutex`; a poisoned lock
/// is taken as it is, since the record is one value that is never half written.
#[derive(Default)]
struct Told(Mutex<Option<TagsTold>>);

impl Told {
    /// Keeps `told` when it is weaker than what was kept, or when nothing was.
    fn keep(&self, told: TagsTold) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *kept = Some(kept.map_or(told, |before| before.min(told)));
    }

    /// The weakest kept, or `None` when nothing was.
    fn weakest(&self) -> Option<TagsTold> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the headers of an answer of a search said of where the derived tags
/// stand: an absent header, one that is not text and a text that is not one of
/// the three are [`TagsTold::NotSaid`].
fn told_by(headers: &HeaderMap) -> TagsTold {
    let text = headers
        .get(TAGS_STANDING)
        // arch-lint: allow(no-silent-result-drop) reason="a header value that is not text says nothing, which is NotSaid, by design"
        .and_then(|value| value.to_str().ok());
    tags_told(text)
}

/// The storage port over HTTP. See the module doc.
pub struct HttpStore {
    transport: Transport,
    told: Told,
}

impl fmt::Debug for HttpStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpStore")
            .field("url", &self.transport.url().to_string())
            .finish_non_exhaustive()
    }
}

/// What a stream of an answer held.
#[derive(Debug)]
struct Parsed {
    vault: VaultId,
    entries: Vec<StoredEntry>,
}

/// The error of a reply with an error status.
fn status_error(reply: &Reply) -> ClientError {
    ClientError::Status {
        status: reply.status.as_u16(),
        code: wire::error_code(&reply.body),
        retry_after: reply.retry_after(),
    }
}

/// Reads a stream of stored entries, and checks its vault when one is asked.
fn read_stored(bytes: &[u8], asked: Option<VaultId>) -> Result<Parsed, ClientError> {
    let mut reader = StreamReader::new(bytes)?;
    let vault = reader.vault_id();
    if let Some(asked) = asked
        && asked != vault
    {
        return Err(ClientError::OtherVault {
            asked,
            answered: vault,
        });
    }
    let mut entries = Vec::new();
    while let Some(entry) = reader.next_stored()? {
        entries.push(entry);
    }
    Ok(Parsed { vault, entries })
}

/// Reads the stream of an answer in a blocking task, as the service does.
async fn parse_stored(body: Bytes, asked: Option<VaultId>) -> Result<Parsed, ClientError> {
    tokio::task::spawn_blocking(move || read_stored(&body, asked))
        .await
        .map_err(|error| ClientError::Transport(Box::new(error)))?
}

/// The stream of a batch, written in a blocking task.
async fn write_batch(vault: VaultId, batch: Vec<Entry>) -> Result<Vec<u8>, ClientError> {
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, ClientError> {
        let mut writer = StreamWriter::new(Vec::new(), vault)?;
        for entry in &batch {
            writer.write_entry(entry)?;
        }
        Ok(writer.finish()?)
    })
    .await
    .map_err(|error| ClientError::Transport(Box::new(error)))?
}

/// The size of the next request of a scan that wants `remaining` more entries.
fn ask_for(remaining: usize) -> u32 {
    u32::try_from(remaining).map_or(MAX_PAGE, |remaining| remaining.min(MAX_PAGE))
}

/// The most entries a scan of this limit wants before it builds its page:
/// `limit + 1`.
fn wanted(limit: NonZeroU32) -> usize {
    usize::try_from(limit.get()).map_or(usize::MAX, |limit| limit.saturating_add(1))
}

/// A route with a query of these pairs.
fn target(path: &str, pairs: &[(&str, String)]) -> String {
    let mut query = Serializer::new(String::new());
    for (key, value) in pairs {
        query.append_pair(key, value);
    }
    format!("{path}?{}", query.finish())
}

/// A text as one segment of a path: every byte but the unreserved ones of RFC
/// 3986 (letters, digits, `-`, `.`, `_`, `~`) is written as `%` and two upper
/// case hex digits, so a `/` or a `?` of a label stays inside its segment.
fn path_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The body of the request to issue a key: the four fields of the service's
/// `IssueBody`, the time in the stream format's one text, and `null` for what
/// the request leaves to the service.
fn issue_body(request: &IssueKeyRequest) -> Result<Vec<u8>, ClientError> {
    let body = serde_json::json!({
        "label": request.label,
        "scopes": request.scopes,
        "expires_at": request.expires_at.map(time_to_text),
        "env": request.env,
    });
    serde_json::to_vec(&body).map_err(|error| ClientError::Transport(Box::new(error)))
}

impl HttpStore {
    /// A store over the service at `url`, with the token of a key.
    ///
    /// An `https` URL loads the system's root certificates here.
    ///
    /// # Errors
    ///
    /// [`ClientError::Roots`] when an `https` store finds no root certificate
    /// on the system.
    pub fn new(url: ServiceUrl, token: ApiToken, timeouts: Timeouts) -> Result<Self, ClientError> {
        Ok(Self {
            transport: Transport::new(url, token, timeouts)?,
            told: Told::default(),
        })
    }

    /// The weakest thing the answers of this store's searches by a tag said of
    /// where the service's derived tags stand, from the making of the store on:
    /// `None` when no such search was made. An answer with no header counts as
    /// [`TagsTold::NotSaid`], the weakest. A search with no tag filter is not
    /// counted, since the service says nothing of the tags to it.
    pub fn search_tags_told(&self) -> Option<TagsTold> {
        self.told.weakest()
    }

    /// Asks the route that says where the service's derived tags stand. It
    /// needs the scope `read`.
    ///
    /// # Errors
    ///
    /// [`ClientError::OlderService`] when the service answers `404`, since it
    /// is older than the route; [`ClientError`] as for a scan otherwise.
    pub async fn tags_standing(&self) -> Result<TagsReport, ClientError> {
        let call = Call::get("/v1/tags/standing".to_owned());
        let reply = self.transport.send(&call).await?;
        if reply.status == hyper::StatusCode::NOT_FOUND {
            return Err(ClientError::OlderService);
        }
        if !reply.status.is_success() {
            return Err(status_error(&reply));
        }
        wire::tags_report_in(&reply.body)
    }

    /// A reply with a success status, or the error of its status.
    async fn succeeded(&self, call: &Call) -> Result<Reply, ClientError> {
        let reply = self.transport.send(call).await?;
        if reply.status.is_success() {
            Ok(reply)
        } else {
            Err(status_error(&reply))
        }
    }

    /// The vault the key is of: the vault of the stream header of a range page
    /// of one record. It needs the scope `read`.
    ///
    /// A `404` of `get_by_id` carries no stream, so a key of another vault reads
    /// as "no such entry" there; a caller that must tell the two apart asks
    /// this first.
    ///
    /// # Errors
    ///
    /// [`ClientError`], as for a scan.
    pub async fn key_vault(&self) -> Result<VaultId, ClientError> {
        let call = Call::get(target("/v1/entries", &[("limit", "1".to_owned())]));
        let reply = self.succeeded(&call).await?;
        Ok(parse_stored(reply.body, None).await?.vault)
    }

    /// One page of the session list, newest session first, at most `limit`
    /// sessions, after `cursor` when given. It needs the scope `read`.
    ///
    /// # Errors
    ///
    /// [`ClientError`], as for a scan.
    pub async fn list_sessions(
        &self,
        cursor: Option<SessionListCursor>,
        limit: NonZeroU32,
    ) -> Result<SessionListPage, ClientError> {
        let mut pairs = vec![("limit", limit.get().to_string())];
        if let Some(cursor) = cursor {
            pairs.push(("cursor", cursor.0));
        }
        let reply = self
            .succeeded(&Call::get(target("/v1/sessions", &pairs)))
            .await?;
        wire::sessions_in(&reply.body)
    }

    /// Issues a key in the vault of this store's key: `POST /v1/keys`. It needs
    /// the scope `admin`. The token of the key is in the answer, which is the
    /// only time the service shows it.
    ///
    /// The request is sent once and never again by the retry rule, unlike every
    /// other call of this store: a second `POST` after a failure that came
    /// after the service stored the key would issue a second key and lose the
    /// first token.
    ///
    /// # Errors
    ///
    /// [`ClientError::Status`] with `insufficient_scope` for a key without the
    /// scope `admin`, and with `bad_request` for a label, a scope, an expiry or
    /// an environment label the service refuses; [`ClientError`] as for a scan
    /// otherwise.
    pub async fn issue_key(&self, request: &IssueKeyRequest) -> Result<IssuedKey, ClientError> {
        let call = Call::post_json("/v1/keys".to_owned(), Bytes::from(issue_body(request)?));
        let reply = self.transport.send_once(&call).await?;
        if !reply.status.is_success() {
            return Err(status_error(&reply));
        }
        wire::issued_in(&reply.body)
    }

    /// The keys of the vault of this store's key, in the order they were made:
    /// `GET /v1/keys`. It needs the scope `admin`.
    ///
    /// # Errors
    ///
    /// [`ClientError`], as for a scan.
    pub async fn list_keys(&self) -> Result<Vec<KeyRecord>, ClientError> {
        let reply = self.succeeded(&Call::get("/v1/keys".to_owned())).await?;
        wire::keys_in(&reply.body)
    }

    /// Revokes a key of the vault of this store's key: `POST
    /// /v1/keys/{key_id}/revoke`. It needs the scope `admin`. Revoking twice
    /// keeps the first time. The key id is text the client passes on.
    ///
    /// # Errors
    ///
    /// [`ClientError::Status`] with `not_found` when no key of the vault has
    /// that identifier, and with `bad_request` when it is not an identifier;
    /// [`ClientError`] as for a scan otherwise.
    pub async fn revoke_key(&self, key_id: &str) -> Result<RevokedKey, ClientError> {
        let call = Call::post(format!("/v1/keys/{}/revoke", path_segment(key_id)));
        let reply = self.succeeded(&call).await?;
        wire::revoked_in(&reply.body)
    }

    /// One page of the audit events of the vault of this store's key, newest
    /// first: `GET /v1/audit-events`. It needs the scope `admin`. `before` (an
    /// event identifier, as the service printed it) and `limit` are passed on
    /// as given, and the service checks them.
    ///
    /// # Errors
    ///
    /// [`ClientError`], as for a scan; a `before` or a `limit` the service
    /// refuses is `Status` with `bad_request`.
    pub async fn list_audit_events(
        &self,
        before: Option<&str>,
        limit: Option<u32>,
    ) -> Result<AuditEventsPage, ClientError> {
        let mut pairs = Vec::new();
        if let Some(before) = before {
            pairs.push(("before", before.to_owned()));
        }
        if let Some(limit) = limit {
            pairs.push(("limit", limit.to_string()));
        }
        let path = "/v1/audit-events";
        let route = if pairs.is_empty() {
            path.to_owned()
        } else {
            target(path, &pairs)
        };
        let reply = self.succeeded(&Call::get(route)).await?;
        wire::events_in(&reply.body)
    }

    /// Reads one answer of entries of `vault`, and whether the service names a
    /// next page by `header`.
    async fn read_page(
        &self,
        vault: VaultId,
        call: Call,
        header: &str,
    ) -> Result<(Vec<StoredEntry>, bool), ClientError> {
        let reply = self.succeeded(&call).await?;
        let more = reply.headers.contains_key(header);
        let parsed = parse_stored(reply.body, Some(vault)).await?;
        Ok((parsed.entries, more))
    }

    /// The entries a session scan wants, at most `limit + 1`, following the
    /// service's pages.
    async fn session_rows(
        &self,
        vault: VaultId,
        scan: &SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Vec<StoredEntry>, ClientError> {
        let want = wanted(limit);
        let path = format!(
            "/v1/sessions/{}/{}/entries",
            scan.source.as_str(),
            path_segment(scan.session.as_str())
        );
        let mut rows: Vec<StoredEntry> = Vec::new();
        let mut cursor = after;
        loop {
            let mut pairs = vec![("limit", ask_for(want - rows.len()).to_string())];
            if let Some(stream) = &scan.stream {
                pairs.push(("stream", stream.as_str().to_owned()));
            }
            if let Some(cursor) = &cursor {
                pairs.push(("cursor", session_cursor_to_text(scan, cursor)));
            }
            let (entries, more) = self
                .read_page(vault, Call::get(target(&path, &pairs)), NEXT_CURSOR)
                .await?;
            let got = entries.len();
            rows.extend(entries);
            if rows.len() >= want || !more {
                return Ok(rows);
            }
            if got == 0 {
                return Err(ClientError::Answer(
                    "the service says more entries follow and gave none".to_owned(),
                ));
            }
            cursor = rows.last().map(StoredEntry::session_cursor);
        }
    }

    /// The entries a range scan wants, at most `limit + 1`, following the
    /// service's pages.
    async fn range_rows(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Vec<StoredEntry>, ClientError> {
        let want = wanted(limit);
        let mut rows: Vec<StoredEntry> = Vec::new();
        let mut cursor = after;
        loop {
            let mut pairs = vec![("limit", ask_for(want - rows.len()).to_string())];
            if let Some(cursor) = cursor {
                pairs.push(("after_ingest_seq", cursor.ingest_seq().get().to_string()));
            }
            if let Some(source) = filter.source() {
                pairs.push(("source", source.as_str().to_owned()));
            }
            if let Some(since) = filter.since() {
                pairs.push(("since", time_to_text(since)));
            }
            if let Some(until) = filter.until() {
                pairs.push(("until", time_to_text(until)));
            }
            let (entries, more) = self
                .read_page(
                    vault,
                    Call::get(target("/v1/entries", &pairs)),
                    NEXT_AFTER_INGEST_SEQ,
                )
                .await?;
            let got = entries.len();
            rows.extend(entries);
            if rows.len() >= want || !more {
                return Ok(rows);
            }
            if got == 0 {
                return Err(ClientError::Answer(
                    "the service says more entries follow and gave none".to_owned(),
                ));
            }
            cursor = rows.last().map(StoredEntry::range_cursor);
        }
    }

    /// The entries a search wants, at most `limit + 1`, newest first in its
    /// order, following the service's pages: `order` is the value of the query's
    /// `order` (none for arrival), `to_text` the text of its cursor and `of` the
    /// cursor of an entry.
    async fn search_rows<C: Copy + Ord>(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        before: Option<C>,
        limit: NonZeroU32,
        order: SearchWay<C>,
    ) -> Result<Vec<StoredEntry>, ClientError> {
        let want = wanted(limit);
        let filter = query.filter();
        let mut rows: Vec<StoredEntry> = Vec::new();
        let mut cursor = before;
        loop {
            let mut pairs = vec![("limit", ask_for(want - rows.len()).to_string())];
            if let Some(text) = query.text() {
                pairs.push(("q", text.as_str().to_owned()));
            }
            for (name, value) in query.tags().pairs() {
                pairs.push(("tag", format!("{name}={value}")));
            }
            for (name, value) in query.session_tags().pairs() {
                pairs.push(("session_tag", format!("{name}={value}")));
            }
            if let Some(order) = order.order {
                pairs.push(("order", order.to_owned()));
            }
            if let Some(source) = filter.source() {
                pairs.push(("source", source.as_str().to_owned()));
            }
            if let Some(host) = filter.host() {
                pairs.push(("host", host.as_str().to_owned()));
            }
            if let Some(profile) = filter.profile() {
                pairs.push(("profile", profile.as_str().to_owned()));
            }
            if let Some(session) = filter.session() {
                pairs.push(("session", session.as_str().to_owned()));
            }
            if let Some(since) = filter.since() {
                pairs.push(("since", time_to_text(since)));
            }
            if let Some(until) = filter.until() {
                pairs.push(("until", time_to_text(until)));
            }
            if let Some(cursor) = cursor {
                pairs.push(("before", (order.to_text)(cursor)));
            }
            let reply = self
                .succeeded(&Call::get(target("/v1/search", &pairs)))
                .await?;
            let honours = reply
                .headers
                .get(SEARCH_HONOURS)
                // arch-lint: allow(no-silent-result-drop) reason="a header value that is not text is no claim to honour anything, by design"
                .and_then(|value| value.to_str().ok());
            if !honoured(honours, &needs_honours(query, order.order)) {
                return Err(ClientError::Answer(
                    "the service does not say that it honours tag filters and the order by \
                     time; it is older than this client, and its answer would not keep to them"
                        .to_owned(),
                ));
            }
            if query.tag_filters() != TagFilters::None {
                self.told.keep(told_by(&reply.headers));
            }
            let more = reply.headers.contains_key(NEXT_BEFORE);
            let entries = parse_stored(reply.body, Some(vault)).await?.entries;
            let got = entries.len();
            if !falls(&entries, cursor, order.of) {
                return Err(ClientError::Answer(
                    "the entries of a search are not newest first in the order asked for"
                        .to_owned(),
                ));
            }
            rows.extend(entries);
            if rows.len() >= want || !more {
                return Ok(rows);
            }
            if got == 0 {
                return Err(ClientError::Answer(
                    "the service says more entries follow and gave none".to_owned(),
                ));
            }
            cursor = rows.last().map(order.of);
        }
    }

    /// `put_batch` with the adapter's own error.
    async fn put(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        let (plan, to_store) = PutPlan::from_batch(batch);
        if to_store.is_empty() {
            return plan.finish(std::iter::empty());
        }
        let sent: Vec<EntryId> = to_store.iter().map(Entry::entry_id).collect();
        let body = write_batch(vault, to_store).await?;
        if !batch::fits(sent.len(), body.len()) {
            return Err(ClientError::BatchTooLarge {
                size: body.len(),
                limit: batch::limit_of(sent.len()),
            }
            .into());
        }
        let call = Call::post_stream("/v1/entries:batch".to_owned(), Bytes::from(body));
        let reply = self.succeeded(&call).await?;
        let stored = wire::stored_in(&reply.body, &sent)?;
        plan.finish(stored)
    }

    /// `held` with the adapter's own error: one question, answered against the
    /// set that was sent.
    async fn ask(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, ClientError> {
        let body = serde_json::to_vec(&question_body(vault, ids))
            .map_err(|error| ClientError::Transport(Box::new(error)))?;
        let call = Call::post_json("/v1/entries:held".to_owned(), Bytes::from(body));
        let reply = self.succeeded(&call).await?;
        let answer: HeldAnswerBody = serde_json::from_slice(&reply.body).map_err(|_| {
            ClientError::Answer("the answer of held is not JSON of the API".to_owned())
        })?;
        if answer.vault != vault.to_string() {
            let answered = answer.vault.parse().map_err(|_| {
                ClientError::Answer("the vault of the answer of held is not one".to_owned())
            })?;
            return Err(ClientError::OtherVault {
                asked: vault,
                answered,
            });
        }
        holding_from_answer(&answer, vault, ids).map_err(|why| ClientError::Answer(why.to_owned()))
    }

    /// `get_by_id` with the adapter's own error.
    async fn get(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, ClientError> {
        let path = format!("/v1/entries/{}", binary_to_text(entry_id.as_array()));
        let reply = self.transport.send(&Call::get(path)).await?;
        if reply.status == hyper::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !reply.status.is_success() {
            return Err(status_error(&reply));
        }
        let mut entries = parse_stored(reply.body, Some(vault)).await?.entries;
        match (entries.pop(), entries.is_empty()) {
            (Some(entry), true) if entry.entry().entry_id() == entry_id => Ok(Some(entry)),
            _ => Err(ClientError::Answer(
                "the answer is not the one entry that was asked for".to_owned(),
            )),
        }
    }
}

impl Store for HttpStore {
    async fn put_batch(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        self.put(vault, batch).await
    }

    async fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, StoreError> {
        Ok(self.get(vault, entry_id).await?)
    }

    async fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<SessionCursor>, StoreError> {
        let rows = self.session_rows(vault, &scan, after, limit).await?;
        Ok(Page::from_overfetch(rows, limit))
    }

    async fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<RangeCursor>, StoreError> {
        let rows = self.range_rows(vault, filter, after, limit).await?;
        Ok(Page::from_overfetch(rows, limit))
    }

    async fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        let rows = self
            .search_rows(vault, query, before, limit, BY_ARRIVAL)
            .await?;
        Ok(Page::from_overfetch(rows, limit))
    }

    async fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        let rows = self
            .search_rows(vault, query, before, limit, BY_TIME)
            .await?;
        Ok(Page::from_overfetch(rows, limit))
    }

    async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
        Ok(self.ask(vault, ids).await?)
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::infra::wire::SEARCH_HONOURS_VALUE;

    use super::*;

    #[test]
    fn a_scan_wants_one_more_than_its_limit_and_asks_for_at_most_a_thousand() {
        let limit = |n: u32| NonZeroU32::new(n).unwrap();
        assert_eq!(wanted(limit(1)), 2);
        assert_eq!(wanted(limit(999)), 1_000);
        assert_eq!(
            wanted(limit(u32::MAX)),
            usize::try_from(u32::MAX).unwrap() + 1
        );
        assert_eq!(ask_for(1), 1);
        assert_eq!(ask_for(1_000), 1_000);
        assert_eq!(ask_for(1_001), 1_000);
        assert_eq!(ask_for(usize::MAX), 1_000);
    }

    fn stored_at(seq: i64, event: i64) -> StoredEntry {
        let entry = Entry::new(sesslog_core::domain::EntryParts {
            schema_version: sesslog_core::domain::SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("h").unwrap(),
            profile: None,
            session: SessionId::new("s").unwrap(),
            parent_session: None,
            stream: sesslog_core::domain::StreamId::new("main").unwrap(),
            slot: sesslog_core::domain::SlotId::new(format!("line:{seq}")).unwrap(),
            seq: sesslog_core::domain::Sequence::new(seq),
            workspace_hint: None,
            source_updated_at: None,
            event_time: Some(Timestamp::from_unix_micros(event).unwrap()),
            observed_at: Timestamp::from_unix_micros(0).unwrap(),
            raw: sesslog_core::domain::Raw::new(b"x".to_vec()).unwrap(),
        });
        StoredEntry::new(
            entry,
            IngestSeq::new(seq).unwrap(),
            Timestamp::from_unix_micros(0).unwrap(),
        )
    }

    #[test]
    fn a_page_of_a_search_must_fall_in_the_order_asked_for() {
        // Arrived 3, 2, 1; placed at times 100, 300, 200.
        let page = [stored_at(3, 100), stored_at(2, 300), stored_at(1, 200)];
        assert!(falls(&page, None, StoredEntry::search_cursor));
        assert!(!falls(&page, None, StoredEntry::time_cursor));
        let by_time = [stored_at(2, 300), stored_at(1, 200), stored_at(3, 100)];
        assert!(falls(&by_time, None, StoredEntry::time_cursor));
        // Below the cursor of the page before, or not.
        let before = stored_at(2, 300).time_cursor();
        assert!(falls(&by_time[1..], Some(before), StoredEntry::time_cursor));
        assert!(!falls(&by_time, Some(before), StoredEntry::time_cursor));
        assert!(falls(&[], Some(before), StoredEntry::time_cursor));
    }

    #[test]
    fn an_answer_must_say_it_honours_the_tags_when_they_were_asked_for() {
        use sesslog_core::app::{SearchFilter, SearchText};
        let plain = SearchQuery::new(SearchText::new("x").unwrap(), SearchFilter::default());
        assert!(needs_honours(&plain, None).is_empty());
        assert_eq!(needs_honours(&plain, Some("time")), ["order"]);
        let tagged = SearchQuery::tagged(
            None,
            SearchFilter::default(),
            ["layer=api".parse().unwrap()].into_iter().collect(),
            sesslog_core::domain::TagFilter::new(),
        )
        .unwrap();
        assert_eq!(needs_honours(&tagged, None), ["tag"]);
        let all = ["tag", "session_tag", "order"];
        assert!(honoured(Some(SEARCH_HONOURS_VALUE), &all));
        assert!(!honoured(None, &["tag"]));
        assert!(honoured(None, &[]));
        assert!(honoured(Some("tag"), &["tag"]));
        assert!(!honoured(Some("tag"), &["tag", "order"]));
    }

    #[test]
    fn what_searches_by_a_tag_were_told_is_kept_as_the_weakest_of_it() {
        use sesslog_core::app::TagsStanding;
        let told = Told::default();
        assert_eq!(told.weakest(), None, "before any search");
        told.keep(TagsTold::Said(TagsStanding::Current));
        assert_eq!(told.weakest(), Some(TagsTold::Said(TagsStanding::Current)));
        told.keep(TagsTold::Said(TagsStanding::Changing));
        assert_eq!(told.weakest(), Some(TagsTold::Said(TagsStanding::Changing)));
        // A stronger answer after does not raise it.
        told.keep(TagsTold::Said(TagsStanding::Current));
        assert_eq!(told.weakest(), Some(TagsTold::Said(TagsStanding::Changing)));
        told.keep(TagsTold::NotSaid);
        assert_eq!(told.weakest(), Some(TagsTold::NotSaid));
        told.keep(TagsTold::Said(TagsStanding::NotThrough));
        assert_eq!(told.weakest(), Some(TagsTold::NotSaid));
    }

    #[test]
    fn an_answer_with_no_header_or_one_that_is_not_known_says_nothing() {
        use hyper::header::HeaderValue;
        use sesslog_core::app::TagsStanding;
        let mut headers = HeaderMap::new();
        assert_eq!(told_by(&headers), TagsTold::NotSaid, "an older service");
        for (text, told) in [
            ("not-through", TagsTold::Said(TagsStanding::NotThrough)),
            ("changing", TagsTold::Said(TagsStanding::Changing)),
            ("current", TagsTold::Said(TagsStanding::Current)),
            ("paused", TagsTold::NotSaid),
        ] {
            headers.insert(TAGS_STANDING, HeaderValue::from_static(text));
            assert_eq!(told_by(&headers), told, "{text}");
        }
        headers.insert(
            TAGS_STANDING,
            HeaderValue::from_bytes(b"cur\xFFrent").unwrap(),
        );
        assert_eq!(told_by(&headers), TagsTold::NotSaid, "not text");
    }

    #[test]
    fn a_search_needs_the_honours_of_the_kinds_of_tag_it_filters_by() {
        use sesslog_core::app::{SearchFilter, SearchText};
        use sesslog_core::domain::TagFilter;
        let by = |tag: &str| -> TagFilter { [tag.parse().unwrap()].into_iter().collect() };
        let query = |tags: TagFilter, session_tags: TagFilter| {
            SearchQuery::tagged(
                Some(SearchText::new("x").unwrap()),
                SearchFilter::default(),
                tags,
                session_tags,
            )
            .unwrap()
        };
        let entry = query(by("layer=api"), TagFilter::new());
        let session = query(TagFilter::new(), by("driver=person"));
        let both = query(by("layer=api"), by("driver=person"));
        assert_eq!(needs_honours(&entry, None), ["tag"]);
        assert_eq!(needs_honours(&session, None), ["session_tag"]);
        assert_eq!(
            needs_honours(&both, Some("time")),
            ["tag", "session_tag", "order"]
        );
    }

    #[test]
    fn an_answer_that_honours_more_than_asked_is_taken() {
        // A later service may name a member this client does not know; what it
        // asked for is still there, so the answer keeps to it.
        let later = "tag, session_tag,order,prefix";
        assert!(honoured(Some(later), &["tag", "session_tag", "order"]));
        assert!(honoured(Some("prefix,order"), &["order"]));
        assert!(!honoured(Some("prefix,orders"), &["order"]));
    }

    #[test]
    fn a_query_is_encoded_and_the_routes_are_joined() {
        assert_eq!(
            target("/v1/entries", &[("limit", "5".to_owned())]),
            "/v1/entries?limit=5"
        );
        let text = target(
            "/v1/entries",
            &[
                ("since", "2023-11-14T22:13:20.000000Z".to_owned()),
                ("cursor", "a b&c=d".to_owned()),
            ],
        );
        assert!(
            text.contains("since=2023-11-14T22%3A13%3A20.000000Z"),
            "{text}"
        );
        assert!(text.ends_with("cursor=a+b%26c%3Dd"), "{text}");
    }

    #[test]
    fn a_label_in_a_path_keeps_to_its_segment() {
        assert_eq!(path_segment("abc-1.2_3~"), "abc-1.2_3~");
        assert_eq!(path_segment("a/b?c#d e%f"), "a%2Fb%3Fc%23d%20e%25f");
        assert_eq!(path_segment("日本"), "%E6%97%A5%E6%9C%AC");
        assert_eq!(path_segment("line:1"), "line%3A1");
    }

    #[test]
    fn the_stream_of_an_answer_is_read_to_stored_entries_in_the_vault_asked() {
        let vault = VaultId::from_array([7; VaultId::LEN]);
        let other = VaultId::from_array([8; VaultId::LEN]);
        let writer = StreamWriter::new(Vec::new(), vault).unwrap();
        let empty = writer.finish().unwrap();
        let parsed = read_stored(&empty, Some(vault)).unwrap();
        assert_eq!(parsed.vault, vault);
        assert!(parsed.entries.is_empty());
        assert_eq!(read_stored(&empty, None).unwrap().vault, vault);
        match read_stored(&empty, Some(other)) {
            Err(ClientError::OtherVault { asked, answered }) => {
                assert_eq!((asked, answered), (other, vault));
            }
            other => panic!("not OtherVault: {other:?}"),
        }
        assert!(matches!(
            read_stored(b"not a stream\n", None),
            Err(ClientError::Stream(_))
        ));
    }

    #[test]
    fn the_request_to_issue_a_key_is_the_four_fields_of_the_service_as_text() {
        let request = IssueKeyRequest {
            label: "ci".to_owned(),
            // A scope the service would refuse is sent as it is.
            scopes: vec!["ingest".to_owned(), "root".to_owned()],
            expires_at: Some(Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap()),
            env: Some("Test".to_owned()),
        };
        let body: serde_json::Value =
            serde_json::from_slice(&issue_body(&request).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "label": "ci",
                "scopes": ["ingest", "root"],
                "expires_at": time_to_text(request.expires_at.unwrap()),
                "env": "Test",
            })
        );
        let bare = IssueKeyRequest {
            label: String::new(),
            scopes: Vec::new(),
            expires_at: None,
            env: None,
        };
        let body: serde_json::Value = serde_json::from_slice(&issue_body(&bare).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"label": "", "scopes": [], "expires_at": null, "env": null}),
            "what the client does not know is the service's to refuse"
        );
    }

    #[test]
    fn a_key_id_stays_inside_its_segment_of_the_revoke_route() {
        assert_eq!(
            path_segment("01010101-0101-7101-8101-010101010101"),
            "01010101-0101-7101-8101-010101010101"
        );
        assert_eq!(path_segment("a/b?c"), "a%2Fb%3Fc");
    }
}
