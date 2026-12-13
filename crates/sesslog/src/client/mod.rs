//! The client of the hosted service: the storage port over HTTP.
//!
//! [`HttpStore`] implements [`Store`] against a `sesslog-server`, so anything
//! written for the port (the contract suite, a collector, the commands of the
//! binary) runs against a service the way it runs against the in-memory store.
//! It is the store's side of the wire: it carries sealed envelopes and holds no
//! key, and `arch-lint.toml` keeps `sesslog_crypto` out of this module. The
//! module is behind the `client` feature, which the `cli` feature enables.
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
//! scan_session / scan_range (vault, scan, after, limit)
//!   want = limit + 1
//!   loop: GET with the cursor of the last entry held and limit min(want - held, 1000)
//!         ──> stream ──> vault of its header is the vault asked? ──> next_stored
//!         held >= want, or the answer names no next page ──> stop
//!   Page::from_overfetch(held, limit)
//!
//! key_vault()      GET /v1/entries?limit=1 ──> the vault of the stream's header
//! list_sessions()  GET /v1/sessions        ──> SessionListPage
//!
//! every request: Transport::send ──> attempt within its deadline ──> RetryPolicy
//! ```
//!
//! # Invariants
//!
//! - **The vault is checked on every answer that carries entries.** A request
//!   names no vault: the service takes it from the key. So the vault of an
//!   answer's stream header must be the vault the call named, or the call fails
//!   with [`ClientError::OtherVault`] before a record is handed out. Without
//!   the check a key of another vault would read as "no such entry" or "no
//!   entries". [`HttpStore::key_vault`] says which vault the key is of.
//! - **The page rule is the core's.** The port's page is built by
//!   `Page::from_overfetch` from up to `limit + 1` entries. The adapter follows
//!   the service's pages (it asks for at most 1000 at a time, and the service
//!   may cut a page at its response budget) until it holds `limit + 1` entries
//!   or the service names no next page, and reads only whether
//!   `Sesslog-Next-Cursor` or `Sesslog-Next-After-Ingest-Seq` is present. It
//!   sends the cursor of the last entry it holds, in the core's text. So a page
//!   the service cut is not read as the end. A page holds up to `limit + 1`
//!   entries in memory.
//! - **No batch is split.** `put_batch` sends one stream in one request or
//!   refuses it before sending, so the port's "whole or not at all" holds over
//!   HTTP. [`BatchPlan`] fills batches that fit.
//! - **Every request is safe to send again**, which is what the retry rule
//!   relies on: the reads, and `put_batch`, which is idempotent.
//! - **No key.** The adapter holds the API token, which authorises requests,
//!   and nothing that opens an entry. The token is in a sensitive header value
//!   and in no error.
//! - The answers' values are the core's: the limits of a body and the text of a
//!   session cursor are [`sesslog_core::infra::wire`], and a stored record is
//!   read by the stream format's `next_stored`.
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
//! use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
//! use zeroize::Zeroizing;
//!
//! let url = ServiceUrl::parse("https://sesslog.example")?;
//! let token = ApiToken::new(Zeroizing::new("the token of a key".to_owned()))?;
//! let store = HttpStore::new(url, token, Timeouts::DEFAULT)?;
//! let vault = store.key_vault().await?;
//! # let _ = vault;
//! # Ok(())
//! # }
//! ```

pub mod batch;
pub mod config;
pub mod error;
pub mod retry;
mod transport;
mod wire;

use std::fmt;
use std::num::NonZeroU32;

use hyper::body::Bytes;
use sesslog_core::app::{
    Page, PutOutcome, PutPlan, RangeFilter, SessionScan, Store, StoreError, StoredEntry,
};
use sesslog_core::domain::{
    EntryId, Envelope, IngestSeq, RangeCursor, SessionCursor, SessionKey, Source, Timestamp,
    VaultId,
};
use sesslog_core::infra::stream::{StreamReader, StreamWriter, binary_to_text, time_to_text};
use sesslog_core::infra::wire::session_cursor_to_text;
use url::form_urlencoded::Serializer;

pub use self::batch::BatchPlan;
pub use self::config::{ApiToken, ServiceUrl, Timeouts, TokenRefused, UrlError};
pub use self::error::{ApiCode, ClientError};
pub use self::retry::RetryPolicy;
use self::transport::{Call, Reply, Transport};

/// The header with the cursor of the next page of a session scan.
const NEXT_CURSOR: &str = "sesslog-next-cursor";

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

/// One session of the session list, as the service gives it: what the store can
/// see of it and nothing of its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHead {
    /// The harness the session came from.
    pub source: Source,
    /// The blind key of the session.
    pub session_key: SessionKey,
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
}

/// One page of the session list, newest session first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionListPage {
    /// The sessions of the page.
    pub heads: Vec<SessionHead>,
    /// The cursor of the next page, or `None` at the end.
    pub next: Option<SessionListCursor>,
}

/// The storage port over HTTP. See the module doc.
pub struct HttpStore {
    transport: Transport,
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
async fn write_batch(vault: VaultId, batch: Vec<Envelope>) -> Result<Vec<u8>, ClientError> {
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, ClientError> {
        let mut writer = StreamWriter::new(Vec::new(), vault)?;
        for envelope in &batch {
            writer.write_envelope(envelope)?;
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
        })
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
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Vec<StoredEntry>, ClientError> {
        let want = wanted(limit);
        let path = format!(
            "/v1/sessions/{}/{}/entries",
            scan.source.as_str(),
            binary_to_text(scan.session_key.as_array())
        );
        let mut rows: Vec<StoredEntry> = Vec::new();
        let mut cursor = after;
        loop {
            let mut pairs = vec![("limit", ask_for(want - rows.len()).to_string())];
            if let Some(stream) = scan.stream_key {
                pairs.push(("stream_key", binary_to_text(stream.as_array())));
            }
            if let Some(cursor) = cursor {
                pairs.push(("cursor", session_cursor_to_text(&scan, cursor)));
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

    /// `put_batch` with the adapter's own error.
    async fn put(&self, vault: VaultId, batch: Vec<Envelope>) -> Result<PutOutcome, StoreError> {
        let (plan, to_store) = PutPlan::from_batch(batch);
        if to_store.is_empty() {
            return plan.finish(std::iter::empty());
        }
        let sent: Vec<EntryId> = to_store.iter().map(Envelope::entry_id).collect();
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
            (Some(entry), true) if entry.envelope().entry_id() == entry_id => Ok(Some(entry)),
            _ => Err(ClientError::Answer(
                "the answer is not the one entry that was asked for".to_owned(),
            )),
        }
    }
}

impl Store for HttpStore {
    async fn put_batch(
        &self,
        vault: VaultId,
        batch: Vec<Envelope>,
    ) -> Result<PutOutcome, StoreError> {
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
        let rows = self.session_rows(vault, scan, after, limit).await?;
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
}

#[cfg(test)]
mod tests {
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
}
