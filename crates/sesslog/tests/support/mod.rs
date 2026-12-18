//! What the tests of the client and of the store commands share: the service,
//! started in the test process.
//!
//! [`Service`] serves `sesslog_server::http::router` over a backend written for
//! these tests, on a listener bound to `127.0.0.1:0` (so the port is whatever
//! the system gives, and no test uses a fixed one), on a multi-thread runtime of
//! its own. The backend has the four ports the router needs and no database:
//! the in-memory store of `sesslog-core` as the storage port, a list of key rows
//! built from the public fields of `auth::ApiKey` as the key port (a key change
//! is kept in that list, as the router asks it, bounded by the reach it is
//! given), a session list computed from the in-memory store, and an
//! audit log that keeps its events in memory. It reads no file and no
//! variable.
//!
//! Faults a test can set: `scan_range` fails as a backend error (answered
//! `503 store_unavailable`) from its Nth call on, and `get_by_id` is held until
//! the test releases it. The handle, when dropped, releases every held call
//! before it shuts the service down, so a test that leaves a call held (as the
//! deadline test does) cannot make the graceful shutdown wait.
//!
//! Every entry a test builds from here is synthetic: short text written for the
//! test, never a real session log.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sesslog_core::app::{
    EntryIdSet, Holding, Page, PutOutcome, RangeFilter, SearchQuery, SessionScan, Store,
    StoreError, StoredEntry, TagsStanding,
};
use sesslog_core::domain::{
    Entry, EntryId, EntryParts, Host, Profile, RangeCursor, Raw, SchemaVersion, SearchCursor,
    Sequence, SessionCursor, SessionId, SlotId, Source, StreamId, Tags, TimeCursor, Timestamp,
    VaultId,
};
use sesslog_core::infra::InMemoryStore;
use sesslog_server::audit::{
    AuditError, AuditEvent, AuditEventId, AuditLog, AuditPage, RecordedEvent,
};
use sesslog_server::auth::{
    ApiKey, AuthFailure, KeyId, KeyLabel, KeyUse, Scope, Scopes, Token, TokenEnv, TokenHash,
};
use sesslog_server::http::{
    ByteSize, DEFAULT_BODY_MEMORY_MIB, DEFAULT_BODY_READ_SECS, DEFAULT_HEADER_READ_SECS,
    DEFAULT_REQUEST_SECS, KeyRate, Limits, ServiceOptions, router, serve,
};
use sesslog_server::keys::{
    KeyStore, KeyStoreError, NewKey, Reach, ReachScope, RevokeOutcome, VaultReach,
};
use sesslog_server::sessions::{
    SessionHead, SessionHeadCursor, SessionHeadPage, SessionList, shown,
};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{oneshot, watch};

/// The time the tests start at: 2023-11-14, in microseconds since the epoch.
pub const START: i64 = 1_700_000_000_000_000;

/// A time of the domain.
pub fn at(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).expect("a time inside the range")
}

/// A vault identifier of this number.
pub fn vault(n: u8) -> VaultId {
    VaultId::from_array([n; VaultId::LEN])
}

/// The hosts of every entry of the vault, read through `reader`.
pub fn hosts(
    runtime: &Runtime,
    reader: &sesslog::client::HttpStore,
    vault: VaultId,
) -> std::collections::BTreeSet<String> {
    let limit = NonZeroU32::new(500).expect("a limit");
    let mut found = std::collections::BTreeSet::new();
    let mut after = None;
    loop {
        let page = runtime
            .block_on(reader.scan_range(vault, RangeFilter::default(), after, limit))
            .expect("a range page");
        for stored in page.entries() {
            found.insert(stored.entry().host().as_str().to_owned());
        }
        after = page.next();
        if after.is_none() {
            return found;
        }
    }
}

/// A key the service holds, and the token that presents it.
#[derive(Debug, Clone)]
pub struct Issued {
    /// The identifier of the key.
    pub key_id: KeyId,
    /// The text of its token.
    pub token: String,
}

/// The key rows of the backend.
#[derive(Default)]
struct Keys {
    rows: Mutex<Vec<ApiKey>>,
    next: AtomicU32,
    finds: AtomicUsize,
}

impl Keys {
    fn rows(&self) -> MutexGuard<'_, Vec<ApiKey>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The faults a test sets, and the counts it reads.
struct Faults {
    /// The call of `scan_range` from which every call fails; 0 for never.
    fail_range_from: AtomicUsize,
    range_calls: AtomicUsize,
    /// The calls of `put_batch` and of `held`.
    put_calls: AtomicUsize,
    held_calls: AtomicUsize,
    /// Whether every `held` fails as a backend error.
    fail_held: AtomicBool,
    /// While true, `get_by_id` waits.
    hold: watch::Sender<bool>,
    /// Set when the service is stopping: no call is held after it.
    released: AtomicBool,
}

impl Faults {
    fn new() -> Self {
        Self {
            fail_range_from: AtomicUsize::new(0),
            range_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
            held_calls: AtomicUsize::new(0),
            fail_held: AtomicBool::new(false),
            hold: watch::channel(false).0,
            released: AtomicBool::new(false),
        }
    }

    /// Waits while a hold is set.
    async fn pass(&self) {
        let mut gate = self.hold.subscribe();
        gate.wait_for(|held| !*held)
            .await
            .expect("the gate lives as long as the backend");
    }

    /// Releases every held call, and holds none from now on.
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.hold.send_replace(false);
    }
}

/// The backend: the four ports over the in-memory store.
#[derive(Clone)]
struct Backend {
    store: Arc<InMemoryStore>,
    keys: Arc<Keys>,
    faults: Arc<Faults>,
    /// The audit events of refused requests, kept in memory.
    events: Arc<Mutex<Vec<RecordedEvent>>>,
}

impl Store for Backend {
    async fn put_batch(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        self.faults.put_calls.fetch_add(1, Ordering::SeqCst);
        self.store.put_batch(vault, batch).await
    }

    async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
        self.faults.held_calls.fetch_add(1, Ordering::SeqCst);
        if self.faults.fail_held.load(Ordering::SeqCst) {
            return Err(StoreError::Backend("a fault set by the test".into()));
        }
        self.store.held(vault, ids).await
    }

    async fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, StoreError> {
        self.faults.pass().await;
        self.store.get_by_id(vault, entry_id).await
    }

    async fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<SessionCursor>, StoreError> {
        self.store.scan_session(vault, scan, after, limit).await
    }

    async fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<RangeCursor>, StoreError> {
        let call = self.faults.range_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let from = self.faults.fail_range_from.load(Ordering::SeqCst);
        if from != 0 && call >= from {
            return Err(StoreError::Backend("a fault set by the test".into()));
        }
        self.store.scan_range(vault, filter, after, limit).await
    }

    async fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        self.store.search(vault, query, limit, before).await
    }

    async fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        self.store.search_by_time(vault, query, limit, before).await
    }
}

/// The tags of an entry's session as the list shows them: its single-valued
/// tags and the shown part of its many-valued ones, with the number left out.
fn listed_tags(store: &InMemoryStore, vault: VaultId, entry: &Entry) -> (Tags, u64) {
    let (single, values) = store.session_tags(vault, entry.source(), entry.session());
    let (mut tags, omitted) = shown(&values);
    tags.merge(&single);
    (tags, omitted)
}

impl SessionList for Backend {
    async fn list_sessions(
        &self,
        vault: VaultId,
        before: Option<SessionHeadCursor>,
        limit: NonZeroU32,
    ) -> Result<SessionHeadPage, StoreError> {
        let everything = NonZeroU32::new(1_000).expect("a page size");
        let mut entries = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .store
                .scan_range(vault, RangeFilter::default(), after, everything)
                .await?;
            let next = page.next();
            entries.extend(page.into_entries());
            match next {
                Some(cursor) => after = Some(cursor),
                None => break,
            }
        }
        // The entries are in arrival order, so the last one of a session is the
        // one whose host and profile its head shows.
        let mut heads: BTreeMap<(&'static str, String), SessionHead> = BTreeMap::new();
        for stored in &entries {
            let entry = stored.entry();
            let key = (entry.source().as_str(), entry.session().as_str().to_owned());
            let event = entry.event_time();
            let head = heads.entry(key).or_insert_with(|| SessionHead {
                source: entry.source(),
                session: entry.session().clone(),
                host: entry.host().clone(),
                profile: entry.profile().cloned(),
                first_event_time: event,
                last_event_time: event,
                first_ingested_at: stored.ingested_at(),
                last_ingested_at: stored.ingested_at(),
                entry_count: 0,
                raw_bytes_total: 0,
                last_ingest_seq: stored.ingest_seq(),
                tags: listed_tags(&self.store, vault, entry).0,
                tags_omitted: listed_tags(&self.store, vault, entry).1,
            });
            head.host = entry.host().clone();
            head.profile = entry.profile().cloned();
            head.first_event_time = [head.first_event_time, event].into_iter().flatten().min();
            head.last_event_time = [head.last_event_time, event].into_iter().flatten().max();
            head.first_ingested_at = head.first_ingested_at.min(stored.ingested_at());
            head.last_ingested_at = head.last_ingested_at.max(stored.ingested_at());
            head.entry_count += 1;
            head.raw_bytes_total += u64::from(entry.raw_size().get());
            head.last_ingest_seq = head.last_ingest_seq.max(stored.ingest_seq());
        }
        let mut heads: Vec<SessionHead> = heads.into_values().collect();
        heads.sort_by_key(|head| std::cmp::Reverse(head.last_ingest_seq));
        let keep = usize::try_from(limit.get()).expect("a page size") + 1;
        let rows = heads
            .into_iter()
            .filter(|head| before.is_none_or(|before| head.last_ingest_seq < before.ingest_seq()))
            .take(keep)
            .collect();
        Ok(SessionHeadPage::from_overfetch(rows, limit))
    }
}

impl KeyStore for Backend {
    async fn find_key(&self, hash: &TokenHash) -> Result<Option<ApiKey>, KeyStoreError> {
        self.keys.finds.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .keys
            .rows()
            .iter()
            .find(|key| key.secret_hash == *hash)
            .cloned())
    }

    async fn record_use(&self, _usage: &KeyUse) -> Result<(), KeyStoreError> {
        Ok(())
    }

    async fn insert_key(&self, reach: &VaultReach, key: NewKey) -> Result<(), KeyStoreError> {
        self.keys.rows().push(ApiKey {
            key_id: key.key_id(),
            vault: reach.vault(),
            prefix: key.prefix().clone(),
            secret_hash: *key.secret_hash(),
            label: key.label().clone(),
            scopes: key.scopes(),
            created_at: key.created_at(),
            expires_at: key.expires_at(),
            revoked_at: None,
            last_used_at: None,
            issued_by: reach.issuer(),
        });
        Ok(())
    }

    async fn list_keys(&self, reach: &impl Reach) -> Result<Vec<ApiKey>, KeyStoreError> {
        let scope = reach.scope();
        Ok(self
            .keys
            .rows()
            .iter()
            .filter(|key| match scope {
                ReachScope::Vault(vault) => key.vault == vault,
                ReachScope::Deployment => true,
            })
            .cloned()
            .collect())
    }

    async fn revoke_key(
        &self,
        reach: &impl Reach,
        key_id: KeyId,
        now: Timestamp,
    ) -> Result<RevokeOutcome, KeyStoreError> {
        let scope = reach.scope();
        let mut rows = self.keys.rows();
        let Some(key) = rows.iter_mut().find(|key| {
            key.key_id == key_id
                && match scope {
                    ReachScope::Vault(vault) => key.vault == vault,
                    ReachScope::Deployment => true,
                }
        }) else {
            return Ok(RevokeOutcome::NotFound);
        };
        Ok(match key.revoked_at {
            Some(at) => RevokeOutcome::AlreadyRevoked(at),
            None => {
                key.revoked_at = Some(now);
                RevokeOutcome::Revoked(now)
            }
        })
    }
}

impl AuditLog for Backend {
    async fn record_failure(&self, failure: &AuthFailure) -> Result<(), AuditError> {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let id = i64::try_from(events.len()).expect("a count") + 1;
        events.push(RecordedEvent::new(
            AuditEventId::new(id).expect("an identifier"),
            AuditEvent::of_failure(failure),
        ));
        Ok(())
    }

    async fn list_events(
        &self,
        _reach: &impl Reach,
        before: Option<AuditEventId>,
        limit: NonZeroU32,
    ) -> Result<AuditPage, AuditError> {
        let keep = usize::try_from(limit.get()).expect("a page size") + 1;
        let rows: Vec<RecordedEvent> = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .filter(|recorded| before.is_none_or(|before| recorded.id() < before))
            .take(keep)
            .copied()
            .collect();
        Ok(AuditPage::from_overfetch(rows, limit))
    }
}

/// The limits of the service: the service's own, with a key rate that no case
/// meets unless it asks for one.
fn limits(per_second: u32, burst: u32) -> Limits {
    Limits::new(
        Duration::from_secs(DEFAULT_HEADER_READ_SECS),
        Duration::from_secs(DEFAULT_BODY_READ_SECS),
        Duration::from_secs(DEFAULT_REQUEST_SECS),
        ByteSize::from_mib(DEFAULT_BODY_MEMORY_MIB).expect("a memory size"),
        KeyRate::PerKey {
            per_second: NonZeroU32::new(per_second).expect("a rate"),
            burst: NonZeroU32::new(burst).expect("a burst"),
        },
    )
    .expect("limits in range")
}

/// The service, started in this process. Dropping it releases every held call
/// and stops it.
pub struct Service {
    url: String,
    backend: Backend,
    standing: Arc<Mutex<TagsStanding>>,
    runtime: Option<Runtime>,
    stop: Option<oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Service {
    /// A service whose key rate no case meets.
    pub fn start() -> Self {
        Self::start_with_rate(1_000_000, 1_000_000)
    }

    /// A service whose key rate is this many requests a second, with this
    /// burst.
    pub fn start_with_rate(per_second: u32, burst: u32) -> Self {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("a listener on a port the system gives");
        let address = listener.local_addr().expect("the address of the listener");
        let clock_counter = Arc::new(AtomicI64::new(START));
        let store_counter = Arc::clone(&clock_counter);
        let backend = Backend {
            store: Arc::new(InMemoryStore::new(move || {
                at(store_counter.fetch_add(1, Ordering::SeqCst))
            })),
            keys: Arc::new(Keys::default()),
            faults: Arc::new(Faults::new()),
            events: Arc::new(Mutex::new(Vec::new())),
        };
        let service_limits = limits(per_second, burst);
        let standing = Arc::new(Mutex::new(TagsStanding::NotThrough));
        let told = Arc::clone(&standing);
        let options = ServiceOptions::new(move || at(START))
            .with_limits(service_limits)
            .with_standing(move || *told.lock().unwrap_or_else(PoisonError::into_inner));
        let app = router(backend.clone(), options);
        let (stop, stopped) = oneshot::channel::<()>();
        let server = runtime.spawn(async move {
            let limits = service_limits;
            serve(listener, app, &limits, async move {
                match stopped.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await
        });
        Self {
            url: format!("http://{address}"),
            backend,
            standing,
            runtime: Some(runtime),
            stop: Some(stop),
            server: Some(server),
        }
    }

    /// The URL of the service, `http` to its loopback address.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Sets where the service says its derived tags stand. It begins as
    /// `not-through`, as a router no task stands behind does.
    pub fn set_standing(&self, standing: TagsStanding) {
        *self.standing.lock().unwrap_or_else(PoisonError::into_inner) = standing;
    }

    /// The same as [`Service::set_standing`], as a function a thread of the
    /// test can take.
    pub fn standing_setter(&self) -> impl Fn(TagsStanding) + Send + 'static {
        let standing = Arc::clone(&self.standing);
        move |value| *standing.lock().unwrap_or_else(PoisonError::into_inner) = value
    }

    /// Adds a key of `vault` with these scopes that does not expire.
    pub fn issue(&self, vault: VaultId, scopes: &[Scope]) -> Issued {
        let n = self.backend.keys.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut secret = [0x42_u8; 32];
        secret[..4].copy_from_slice(&n.to_be_bytes());
        let token = Token::generate(&TokenEnv::default(), secret);
        let key_id: KeyId = format!("{n:08x}-0000-4000-8000-000000000000")
            .parse()
            .expect("a key identifier");
        self.backend.keys.rows().push(ApiKey {
            key_id,
            vault,
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new(format!("key {n}")).expect("a label"),
            scopes: Scopes::new(scopes.iter().copied()).expect("a scope"),
            created_at: at(START),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        });
        Issued {
            key_id,
            token: token.expose(),
        }
    }

    /// Revokes a key, as an administrator would.
    pub fn revoke(&self, key_id: KeyId) {
        for key in self
            .backend
            .keys
            .rows()
            .iter_mut()
            .filter(|key| key.key_id == key_id)
        {
            key.revoked_at = Some(at(START));
        }
    }

    /// Puts entries straight into the backend's store, as a writer with a key
    /// the test does not hold would have.
    pub fn put_direct(&self, vault: VaultId, batch: Vec<Entry>) {
        let runtime = self.runtime.as_ref().expect("the runtime lives until drop");
        runtime
            .block_on(self.backend.store.put_batch(vault, batch))
            .expect("the entries are stored");
    }

    /// Makes every `scan_range` from the Nth call on (counting from 1) fail as a
    /// backend error; 0 stops it.
    pub fn fail_range_from(&self, call: usize) {
        self.backend
            .faults
            .fail_range_from
            .store(call, Ordering::SeqCst);
    }

    /// How many times `scan_range` was called, those that failed included.
    pub fn range_calls(&self) -> usize {
        self.backend.faults.range_calls.load(Ordering::SeqCst)
    }

    /// Makes every `held` fail as a backend error (answered `503
    /// store_unavailable`).
    pub fn fail_held(&self) {
        self.backend.faults.fail_held.store(true, Ordering::SeqCst);
    }

    /// How many times `put_batch` and `held` were called.
    pub fn put_and_held_calls(&self) -> (usize, usize) {
        (
            self.backend.faults.put_calls.load(Ordering::SeqCst),
            self.backend.faults.held_calls.load(Ordering::SeqCst),
        )
    }

    /// How many requests with a well-formed token looked a key up.
    pub fn key_lookups(&self) -> usize {
        self.backend.keys.finds.load(Ordering::SeqCst)
    }

    /// Holds every `get_by_id` until the service is dropped.
    pub fn hold_gets(&self) {
        if !self.backend.faults.released.load(Ordering::SeqCst) {
            self.backend.faults.hold.send_replace(true);
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.backend.faults.release();
        if let Some(stop) = self.stop.take() {
            match stop.send(()) {
                Ok(()) | Err(()) => {}
            }
        }
        if let (Some(runtime), Some(server)) = (self.runtime.take(), self.server.take()) {
            match runtime.block_on(server) {
                Ok(Ok(())) | Ok(Err(_)) | Err(_) => {}
            }
            runtime.shutdown_timeout(Duration::from_secs(5));
        }
    }
}

/// Where an entry sits, what it says, and how long it is.
///
/// The session is `ses-<n>`, the stream `stream-<n>` and the slot `slot-<tag>`,
/// so two specs with the same tag, session and stream and the same raw are one
/// entry. The raw is a small JSON line that holds the tag and `pad` bytes of
/// filler, unless a text is given.
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub tag: u8,
    pub source: Source,
    pub session: u8,
    pub stream: u8,
    pub seq: i64,
    pub pad: usize,
    pub host: &'static str,
    pub profile: Option<&'static str>,
    pub text: Option<&'static str>,
}

impl Spec {
    /// An entry of claude-code on `host-a`, session 1, stream 1, with a small
    /// raw.
    pub fn new(tag: u8) -> Self {
        Self {
            tag,
            source: Source::ClaudeCode,
            session: 1,
            stream: 1,
            seq: i64::from(tag),
            pad: 16,
            host: "host-a",
            profile: None,
            text: None,
        }
    }

    pub fn session(self, session: u8) -> Self {
        Self { session, ..self }
    }

    pub fn stream(self, stream: u8) -> Self {
        Self { stream, ..self }
    }

    pub fn pad(self, pad: usize) -> Self {
        Self { pad, ..self }
    }

    pub fn host(self, host: &'static str) -> Self {
        Self { host, ..self }
    }

    pub fn profile(self, profile: &'static str) -> Self {
        Self {
            profile: Some(profile),
            ..self
        }
    }

    pub fn source(self, source: Source) -> Self {
        Self { source, ..self }
    }

    /// The raw is exactly this text.
    pub fn text(self, text: &'static str) -> Self {
        Self {
            text: Some(text),
            ..self
        }
    }

    /// The raw bytes.
    pub fn raw(self) -> Vec<u8> {
        match self.text {
            Some(text) => text.as_bytes().to_vec(),
            None => {
                format!(r#"{{"tag":{},"pad":"{}"}}"#, self.tag, "x".repeat(self.pad)).into_bytes()
            }
        }
    }

    /// The entry.
    pub fn entry(self) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: self.source,
            source_version: None,
            host: Host::new(self.host).expect("a host"),
            profile: self
                .profile
                .map(|profile| Profile::new(profile).expect("a profile")),
            session: SessionId::new(format!("ses-{}", self.session)).expect("a session"),
            parent_session: None,
            stream: StreamId::new(format!("stream-{}", self.stream)).expect("a stream"),
            slot: SlotId::new(format!("slot-{}", self.tag)).expect("a slot"),
            seq: Sequence::new(self.seq),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: at(START),
            raw: Raw::new(self.raw()).expect("a raw of a size"),
        })
    }

    /// The identifier of the entry.
    pub fn id(self) -> EntryId {
        self.entry().entry_id()
    }

    /// The scan of the whole session of this spec.
    pub fn scan(self) -> SessionScan {
        let entry = self.entry();
        SessionScan {
            source: entry.source(),
            session: entry.session().clone(),
            stream: None,
        }
    }
}
