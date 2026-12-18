//! What the tests of the HTTP routes share: a fake backend, a settable clock, and
//! helpers to send a request to the router and read the answer.
//!
//! The fake backend has the four ports the router needs and no database. The
//! storage port is the in-memory store of `sesslog-core`; the key port is an
//! in-memory list that records every use it is told of and can be set to fail
//! it; the session list is computed from the in-memory store; the audit log is
//! an in-memory list of events that applies the coalescing rule of a minute
//! itself, appends the event of a key change through the public constructors,
//! counts the failure writes it is asked for, and can be set to fail them or to
//! fail the writes of key events (which makes the key change fail too, as the
//! real store's transaction does). The clock is settable, and is the clock of
//! the store too, so the time of ingest and the time of a request agree.
//!
//! The tests drive the router with `tower::ServiceExt::oneshot`, so no socket
//! is opened.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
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
use sesslog_core::infra::stream::{StreamReader, StreamWriter};
use sesslog_server::audit::{
    AuditError, AuditEvent, AuditEventId, AuditLog, AuditPage, RecordedEvent,
};
use sesslog_server::auth::{
    ApiKey, AuthFailure, KeyId, KeyLabel, KeyUse, Scope, Scopes, Token, TokenEnv, TokenHash,
};
use sesslog_server::http::{Limits, ServiceOptions, router};
use sesslog_server::keys::{
    KeyStore, KeyStoreError, NewKey, Reach, ReachScope, RevokeOutcome, VaultReach,
};
use sesslog_server::sessions::{
    SessionHead, SessionHeadCursor, SessionHeadPage, SessionList, shown,
};
use tokio::sync::Notify;
use tower::ServiceExt;
use uuid::Uuid;

/// The time the tests start at: 2023-11-14, in microseconds since the epoch.
pub const START: i64 = 1_700_000_000_000_000;

/// The vault the tests use unless they say otherwise.
pub const VAULT: VaultId = VaultId::from_array([0xA1; VaultId::LEN]);

/// Another vault.
pub const OTHER_VAULT: VaultId = VaultId::from_array([0xB2; VaultId::LEN]);

/// A time of the domain.
pub fn at(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).expect("a time inside the range")
}

/// The clock of the tests, which a test moves.
#[derive(Debug, Clone)]
pub struct Clock(Arc<AtomicI64>);

impl Clock {
    /// A clock that reads `micros`.
    pub fn new(micros: i64) -> Self {
        Self(Arc::new(AtomicI64::new(micros)))
    }

    /// Moves the clock.
    pub fn set(&self, micros: i64) {
        self.0.store(micros, Ordering::SeqCst);
    }

    /// The microseconds the clock reads.
    pub fn micros(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    /// The time the clock reads.
    pub fn now(&self) -> Timestamp {
        at(self.micros())
    }
}

/// The keys of the fake: a list of rows, a count of the use records it was
/// asked for, and a switch that makes them fail.
#[derive(Default)]
pub struct Keys {
    rows: Mutex<Vec<ApiKey>>,
    calls: AtomicUsize,
    fail_uses: AtomicBool,
    next: AtomicU32,
    finished: Notify,
}

impl Keys {
    fn rows(&self) -> MutexGuard<'_, Vec<ApiKey>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many times a use was recorded or tried.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Makes every use record fail, or stop failing.
    pub fn fail_uses(&self, fail: bool) {
        self.fail_uses.store(fail, Ordering::SeqCst);
    }

    /// The last use the fake holds for a key.
    pub fn last_used(&self, key_id: KeyId) -> Option<Timestamp> {
        self.rows()
            .iter()
            .find(|key| key.key_id == key_id)
            .and_then(|key| key.last_used_at)
    }

    /// The row of a key.
    pub fn row(&self, key_id: KeyId) -> Option<ApiKey> {
        self.rows().iter().find(|key| key.key_id == key_id).cloned()
    }

    /// Revokes a key at a time, as a command would.
    pub fn revoke(&self, key_id: KeyId, micros: i64) {
        for key in self.rows().iter_mut().filter(|key| key.key_id == key_id) {
            key.revoked_at = Some(at(micros));
        }
    }

    /// Waits until a use was recorded or tried, up to a few seconds.
    pub async fn wait_for_use(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.finished.notified())
            .await
            .expect("a use record was tried within five seconds");
    }

    /// Waits until at least `calls` use records were tried, up to a few
    /// seconds, for a test that sends several requests before it looks.
    pub async fn wait_for_calls(&self, calls: usize) {
        let waiting = async {
            while self.calls() < calls {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the use records were tried within five seconds");
    }
}

/// The audit events of the fake: the events recorded, a count of the failure
/// writes it was asked for, and switches that make the writes fail.
#[derive(Default)]
pub struct Audit {
    events: Mutex<Vec<RecordedEvent>>,
    calls: AtomicUsize,
    fail_failures: AtomicBool,
    fail_key_events: AtomicBool,
}

/// Whether two events are in one bucket of one minute: the rule the unique index
/// of the real table enforces, written here again for the fake.
fn same_bucket(a: &AuditEvent, b: &AuditEvent) -> bool {
    a.window().is_some()
        && a.kind() == b.kind()
        && a.outcome() == b.outcome()
        && a.vault() == b.vault()
        && a.actor_key() == b.actor_key()
        && a.scope() == b.scope()
        && a.window() == b.window()
}

impl Audit {
    fn lock(&self) -> MutexGuard<'_, Vec<RecordedEvent>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds an event with the next identifier.
    fn append(&self, event: AuditEvent) {
        let mut events = self.lock();
        let id = i64::try_from(events.len()).expect("a count") + 1;
        events.push(RecordedEvent::new(
            AuditEventId::new(id).expect("an identifier"),
            event,
        ));
    }

    /// Every event recorded, oldest first.
    pub fn events(&self) -> Vec<RecordedEvent> {
        self.lock().clone()
    }

    /// How many failure writes were asked for, those that failed included.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Makes every failure write fail, or stop failing.
    pub fn fail_failures(&self, fail: bool) {
        self.fail_failures.store(fail, Ordering::SeqCst);
    }

    /// Makes the write of the event of a key change fail, which fails the change
    /// before it is made, or stop failing.
    pub fn fail_key_events(&self, fail: bool) {
        self.fail_key_events.store(fail, Ordering::SeqCst);
    }

    /// Waits until at least `calls` failure writes were asked for, up to a few
    /// seconds.
    pub async fn wait_for_calls(&self, calls: usize) {
        let waiting = async {
            while self.calls() < calls {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the failure writes were asked for within five seconds");
    }

    /// Waits a moment, so that a write that should not have been asked for has
    /// had the time to be.
    pub async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

/// What the fake does to a put before it stores: a gate the test opens, a switch
/// that makes the put panic, and counts of the puts that reached the gate and
/// that ended.
pub struct Puts {
    held: tokio::sync::watch::Sender<bool>,
    panic: AtomicBool,
    reached: AtomicUsize,
    ended: AtomicUsize,
}

impl Default for Puts {
    fn default() -> Self {
        Self {
            held: tokio::sync::watch::channel(false).0,
            panic: AtomicBool::new(false),
            reached: AtomicUsize::new(0),
            ended: AtomicUsize::new(0),
        }
    }
}

impl Puts {
    /// Shuts the gate: a put waits before it stores until the gate is opened.
    pub fn hold(&self) {
        self.held.send_replace(true);
    }

    /// Opens the gate.
    pub fn release(&self) {
        self.held.send_replace(false);
    }

    /// Makes every put panic before it stores, or stop.
    pub fn panic(&self, panic: bool) {
        self.panic.store(panic, Ordering::SeqCst);
    }

    /// How many puts have reached the gate.
    pub fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }

    /// How many puts have ended, stored or failed.
    pub fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    /// Waits while the gate is shut. A read of the store passes it too, so a
    /// test can hold a read route.
    pub async fn pass(&self) {
        let mut gate = self.held.subscribe();
        gate.wait_for(|held| !*held)
            .await
            .expect("the gate lives as long as the fake");
    }

    /// Lets the other tasks run until at least `reached` puts have reached the
    /// gate. The clock may be paused.
    pub async fn wait_until_reached(&self, reached: usize) {
        for _ in 0..1_000 {
            if self.reached() >= reached {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{reached} puts did not reach the gate");
    }

    /// Lets the other tasks run until at least `ended` puts have ended.
    pub async fn wait_until_ended(&self, ended: usize) {
        for _ in 0..1_000 {
            if self.ended() >= ended {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{ended} puts did not end");
    }
}

/// A key the fake holds, and the token that presents it.
#[derive(Debug, Clone)]
pub struct Issued {
    /// The identifier of the key.
    pub key_id: KeyId,
    /// The text of its token.
    pub token: String,
}

/// The fake backend: the in-memory store, the keys, the audit events and the
/// clock.
#[derive(Clone)]
pub struct Fake {
    store: Arc<InMemoryStore>,
    pub keys: Arc<Keys>,
    pub audit: Arc<Audit>,
    pub puts: Arc<Puts>,
    pub clock: Clock,
}

impl Default for Fake {
    fn default() -> Self {
        Self::new()
    }
}

impl Fake {
    /// A fake whose clock reads [`START`].
    pub fn new() -> Self {
        let clock = Clock::new(START);
        let store_clock = clock.clone();
        Self {
            store: Arc::new(InMemoryStore::new(move || store_clock.now())),
            keys: Arc::new(Keys::default()),
            audit: Arc::new(Audit::default()),
            puts: Arc::new(Puts::default()),
            clock,
        }
    }

    /// Adds a key of `vault` with these scopes that does not expire.
    pub fn add_key(&self, vault: VaultId, scopes: &[Scope]) -> Issued {
        self.add_key_expiring(vault, scopes, None)
    }

    /// Adds a key of `vault` with these scopes and this expiry.
    pub fn add_key_expiring(
        &self,
        vault: VaultId,
        scopes: &[Scope],
        expires_at: Option<i64>,
    ) -> Issued {
        let n = self.keys.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut secret = [0x42_u8; 32];
        secret[..4].copy_from_slice(&n.to_be_bytes());
        let token = Token::generate(&TokenEnv::default(), secret);
        let mut id = [0x11_u8; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        let key_id = KeyId::from_uuid(Uuid::from_bytes(id));
        self.keys.rows().push(ApiKey {
            key_id,
            vault,
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new(format!("key {n}")).expect("a label"),
            scopes: Scopes::new(scopes.iter().copied()).expect("a scope"),
            created_at: self.clock.now(),
            expires_at: expires_at.map(at),
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        });
        Issued {
            key_id,
            token: token.expose(),
        }
    }

    /// The router over this fake.
    pub fn router(&self) -> Router {
        let clock = self.clock.clone();
        router(self.clone(), ServiceOptions::new(move || clock.now()))
    }

    /// The router over this fake, where the derived tags stand as this function
    /// says, read each time the router needs it.
    pub fn router_with_standing(
        &self,
        standing: impl Fn() -> TagsStanding + Send + Sync + 'static,
    ) -> Router {
        let clock = self.clock.clone();
        router(
            self.clone(),
            ServiceOptions::new(move || clock.now()).with_standing(standing),
        )
    }

    /// The router over this fake, with these limits.
    pub fn router_with(&self, limits: Limits) -> Router {
        let clock = self.clock.clone();
        router(
            self.clone(),
            ServiceOptions::new(move || clock.now()).with_limits(limits),
        )
    }
}

impl Store for Fake {
    async fn put_batch(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        // The gate and the switch come before the in-memory store is called, so a
        // put held here has stored nothing, as a put of the real store that has
        // not committed has not.
        self.puts.reached.fetch_add(1, Ordering::SeqCst);
        self.puts.pass().await;
        assert!(
            !self.puts.panic.load(Ordering::SeqCst),
            "the put was told to panic"
        );
        let outcome = self.store.put_batch(vault, batch).await;
        self.puts.ended.fetch_add(1, Ordering::SeqCst);
        outcome
    }

    async fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, StoreError> {
        self.puts.pass().await;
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
        self.puts.pass().await;
        self.store.scan_range(vault, filter, after, limit).await
    }

    async fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        self.puts.pass().await;
        self.store.search(vault, query, limit, before).await
    }

    async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
        self.store.held(vault, ids).await
    }

    async fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        self.puts.pass().await;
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

impl SessionList for Fake {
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
        let mut heads: BTreeMap<(&'static str, String), SessionHead> = BTreeMap::new();
        // The entries are in arrival order, so the last one of a session decides
        // its host and profile, as the real store's session head does.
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

impl KeyStore for Fake {
    async fn find_key(&self, hash: &TokenHash) -> Result<Option<ApiKey>, KeyStoreError> {
        Ok(self
            .keys
            .rows()
            .iter()
            .find(|key| key.secret_hash == *hash)
            .cloned())
    }

    async fn record_use(&self, usage: &KeyUse) -> Result<(), KeyStoreError> {
        self.keys.calls.fetch_add(1, Ordering::SeqCst);
        let failed = self.keys.fail_uses.load(Ordering::SeqCst);
        if !failed {
            for key in self
                .keys
                .rows()
                .iter_mut()
                .filter(|key| key.key_id == usage.key_id())
            {
                key.last_used_at = key.last_used_at.max(Some(usage.at()));
            }
        }
        self.keys.finished.notify_one();
        if failed {
            Err(KeyStoreError::Backend("the use record failed".into()))
        } else {
            Ok(())
        }
    }

    async fn insert_key(&self, reach: &VaultReach, key: NewKey) -> Result<(), KeyStoreError> {
        // The key and its event are stored together or not at all.
        if self.audit.fail_key_events.load(Ordering::SeqCst) {
            return Err(KeyStoreError::Backend("the key event write failed".into()));
        }
        self.audit.append(AuditEvent::key_issued(reach, &key));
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
        let found = rows.iter_mut().find(|key| {
            key.key_id == key_id
                && match scope {
                    ReachScope::Vault(vault) => key.vault == vault,
                    ReachScope::Deployment => true,
                }
        });
        let Some(key) = found else {
            return Ok(RevokeOutcome::NotFound);
        };
        // The revoke and its event are stored together or not at all.
        if self.audit.fail_key_events.load(Ordering::SeqCst) {
            return Err(KeyStoreError::Backend("the key event write failed".into()));
        }
        let first = key.revoked_at.is_none();
        self.audit.append(AuditEvent::key_revoked(
            reach, key.vault, key_id, now, first,
        ));
        Ok(match key.revoked_at {
            Some(earlier) => RevokeOutcome::AlreadyRevoked(earlier),
            None => {
                key.revoked_at = Some(now);
                RevokeOutcome::Revoked(now)
            }
        })
    }
}

impl AuditLog for Fake {
    async fn record_failure(&self, failure: &AuthFailure) -> Result<(), AuditError> {
        let result = if self.audit.fail_failures.load(Ordering::SeqCst) {
            Err(AuditError::Backend("the failure write failed".into()))
        } else {
            let event = AuditEvent::of_failure(failure);
            let seen = self
                .audit
                .lock()
                .iter()
                .any(|recorded| same_bucket(recorded.event(), &event));
            if !seen {
                self.audit.append(event);
            }
            Ok(())
        };
        self.audit.calls.fetch_add(1, Ordering::SeqCst);
        result
    }

    async fn list_events(
        &self,
        reach: &impl Reach,
        before: Option<AuditEventId>,
        limit: NonZeroU32,
    ) -> Result<AuditPage, AuditError> {
        let scope = reach.scope();
        let keep = usize::try_from(limit.get()).expect("a page size") + 1;
        let rows: Vec<RecordedEvent> = self
            .audit
            .lock()
            .iter()
            .rev()
            .filter(|recorded| match scope {
                ReachScope::Vault(vault) => recorded.event().vault() == Some(vault),
                ReachScope::Deployment => true,
            })
            .filter(|recorded| before.is_none_or(|before| recorded.id() < before))
            .take(keep)
            .copied()
            .collect();
        Ok(AuditPage::from_overfetch(rows, limit))
    }
}

// ---- Entries and streams ----

/// Where an entry sits and what it says, in invented text. The slot is the tag,
/// so two specs of one tag, session, stream and source with the same raw bytes
/// are one entry.
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub tag: u8,
    pub source: Source,
    pub session: u8,
    pub stream: u8,
    pub seq: i64,
    /// The length the raw bytes are padded to with letters.
    pub raw_len: usize,
    /// The text of the raw bytes, instead of `{"tag":N}`.
    pub text: Option<&'static str>,
    pub host: &'static str,
    pub profile: Option<&'static str>,
    /// The event time in microseconds since the epoch, if the entry has one.
    pub event_time: Option<i64>,
}

impl Spec {
    /// An entry of claude-code, session 1, stream 1, host `host-test`, with a
    /// short text.
    pub fn new(tag: u8) -> Self {
        Self {
            tag,
            source: Source::ClaudeCode,
            session: 1,
            stream: 1,
            seq: i64::from(tag),
            raw_len: 0,
            text: None,
            host: "host-test",
            profile: None,
            event_time: None,
        }
    }

    pub fn session(self, session: u8) -> Self {
        Self { session, ..self }
    }

    pub fn source(self, source: Source) -> Self {
        Self { source, ..self }
    }

    /// Pads the raw bytes to this many bytes.
    pub fn raw_len(self, raw_len: usize) -> Self {
        Self { raw_len, ..self }
    }

    /// Gives the raw bytes this text.
    pub fn text(self, text: &'static str) -> Self {
        Self {
            text: Some(text),
            ..self
        }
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

    pub fn event_time(self, micros: i64) -> Self {
        Self {
            event_time: Some(micros),
            ..self
        }
    }

    /// The session text of a spec of this session number.
    pub fn session_text(session: u8) -> String {
        format!("session-{session}")
    }

    /// The raw bytes: the text, or `{"tag":N}`, padded with letters.
    fn raw(self) -> Raw {
        let mut bytes = match self.text {
            Some(text) => text.as_bytes().to_vec(),
            None => format!("{{\"tag\":{}}}", self.tag).into_bytes(),
        };
        if bytes.len() < self.raw_len {
            bytes.resize(self.raw_len, b'x');
        }
        Raw::new(bytes).expect("a raw entry")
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
            session: SessionId::new(Self::session_text(self.session)).expect("a session"),
            parent_session: None,
            stream: StreamId::new(format!("stream-{}", self.stream)).expect("a stream"),
            slot: SlotId::new(format!("slot-{}", self.tag)).expect("a slot"),
            seq: Sequence::new(self.seq),
            workspace_hint: None,
            source_updated_at: None,
            event_time: self.event_time.map(at),
            observed_at: at(START),
            raw: self.raw(),
        })
    }

    /// The identifier of the entry.
    pub fn id(self) -> EntryId {
        self.entry().entry_id()
    }
}

/// A stream of these entries for `vault`.
pub fn stream_of(vault: VaultId, entries: &[Entry]) -> Vec<u8> {
    let mut writer = StreamWriter::new(Vec::new(), vault).expect("a header");
    for entry in entries {
        writer.write_entry(entry).expect("a record");
    }
    writer.finish().expect("a footer")
}

/// The entry identifiers of a stream, in order, and whether it was whole.
pub fn ids_of(stream: &[u8]) -> Vec<EntryId> {
    let mut reader = StreamReader::new(stream).expect("a header");
    let mut ids = Vec::new();
    while let Some(entry) = reader.next_record().expect("a record or a footer") {
        ids.push(entry.entry_id());
    }
    ids
}

// ---- Requests and answers ----

/// What the router answered.
#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The code of an error answer.
    pub fn code(&self) -> String {
        self.json()["error"]
            .as_str()
            .expect("an error code")
            .to_owned()
    }

    /// A header as text.
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|value| value.to_str().expect("a text header").to_owned())
    }
}

/// Sends a request to the router and reads the whole answer.
pub async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("the router never fails");
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("a body");
    Answer {
        status: parts.status,
        headers: parts.headers,
        body,
    }
}

/// A request with an optional bearer token.
pub fn request(method: Method, uri: &str, token: Option<&str>) -> axum::http::request::Builder {
    let builder = Request::builder().method(method).uri(uri);
    match token {
        Some(token) => builder.header(header::AUTHORIZATION, format!("Bearer {token}")),
        None => builder,
    }
}

/// `GET uri` with an optional bearer token.
pub async fn get(app: &Router, uri: &str, token: Option<&str>) -> Answer {
    let request = request(Method::GET, uri, token)
        .body(Body::empty())
        .expect("a request");
    send(app, request).await
}

/// `POST /v1/entries:batch` with a stream.
pub async fn post_batch(app: &Router, token: Option<&str>, stream: Vec<u8>) -> Answer {
    let request = request(Method::POST, "/v1/entries:batch", token)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from(stream))
        .expect("a request");
    send(app, request).await
}

/// `POST uri` with a JSON body.
pub async fn post_json(app: &Router, uri: &str, token: Option<&str>, json: &str) -> Answer {
    let request = request(Method::POST, uri, token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json.to_owned()))
        .expect("a request");
    send(app, request).await
}

// ---- A body that counts what is read of it ----

/// A body made of frames from an iterator, which counts the bytes and frames
/// the router read of it.
pub struct Counted {
    frames: Box<dyn Iterator<Item = Bytes> + Send>,
    bytes: Arc<AtomicUsize>,
}

impl Counted {
    /// The body over these frames, and the count of the bytes read of it.
    pub fn body(frames: impl Iterator<Item = Bytes> + Send + 'static) -> (Body, Arc<AtomicUsize>) {
        let bytes = Arc::new(AtomicUsize::new(0));
        let body = Self {
            frames: Box::new(frames),
            bytes: Arc::clone(&bytes),
        };
        (Body::new(body), bytes)
    }
}

impl HttpBody for Counted {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        match this.frames.next() {
            Some(frame) => {
                this.bytes.fetch_add(frame.len(), Ordering::SeqCst);
                Poll::Ready(Some(Ok(Frame::data(frame))))
            }
            None => Poll::Ready(None),
        }
    }
}
