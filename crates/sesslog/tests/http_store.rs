//! The adapter of the storage port over HTTP, against a service started in the
//! test process.
//!
//! Every case starts a service of its own (`support::Service`, on a port the
//! system gives) and one runtime that drives the client's futures, so no case
//! depends on another, on a fixed port, on the environment or on the home
//! directory. No case checks log output. The first group runs the contract suite
//! of `sesslog-core` over `HttpStore`; the second the cases of the adapter
//! itself.

mod support;

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sesslog::app::contract::{self, Harness};
use sesslog::app::{RangeFilter, SessionScan, Store, StoreError, StoredEntry};
use sesslog::client::{
    ApiCode, ApiToken, BatchPlan, ClientError, HttpStore, ServiceUrl, SessionListCursor, Timeouts,
};
use sesslog::domain::{EntryId, Envelope, SessionKey, Source, VaultId};
use sesslog::infra::wire::{BATCH_LIMIT, RESPONSE_BUDGET};
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::{Service, Spec, vault};

/// A multi-thread runtime for the client's futures.
fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

/// A store over the service with this token and these time limits.
fn open(service: &Service, token: &str, timeouts: Timeouts) -> HttpStore {
    let url = ServiceUrl::parse(service.url()).expect("the service's URL");
    let token = ApiToken::new(Zeroizing::new(token.to_owned())).expect("a token");
    HttpStore::new(url, token, timeouts).expect("a store")
}

/// A service with a key of `vault` that reads and ingests, and a store over it.
fn start(vault: VaultId) -> (Service, HttpStore) {
    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read, Scope::Ingest]);
    let store = open(&service, &issued.token, Timeouts::DEFAULT);
    (service, store)
}

/// The adapter's error inside a port error.
fn client_error(error: StoreError) -> ClientError {
    match error {
        StoreError::Backend(cause) => *cause
            .downcast::<ClientError>()
            .expect("the cause is the client's error"),
        other => panic!("not a backend error: {other:?}"),
    }
}

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("a limit")
}

fn ids(entries: &[StoredEntry]) -> Vec<EntryId> {
    entries
        .iter()
        .map(|entry| entry.envelope().entry_id())
        .collect()
}

fn session_scan(spec: Spec) -> SessionScan {
    let envelope = spec.envelope();
    SessionScan {
        source: envelope.source(),
        session_key: envelope.session_key(),
        stream_key: None,
    }
}

// The contract suite, over the adapter.

/// The harness of the contract suite: a fresh service for each case, kept alive
/// as long as the harness, and a runtime that drives the store's futures. The
/// case of writers at once calls `block_on` from several threads, which a
/// multi-thread runtime allows.
struct HttpHarness {
    runtime: Runtime,
    services: Mutex<Vec<Service>>,
}

impl HttpHarness {
    fn new() -> Self {
        Self {
            runtime: runtime(),
            services: Mutex::new(Vec::new()),
        }
    }
}

impl Harness for HttpHarness {
    type Store = HttpStore;

    fn fresh(&self) -> (HttpStore, [VaultId; 2]) {
        let vaults = [vault(1), vault(2)];
        let (service, store) = start(vaults[0]);
        self.services
            .lock()
            .expect("the list of services")
            .push(service);
        (store, vaults)
    }

    fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}

/// One test for each case of the contract suite but `vaults_are_apart`, which
/// reaches two vaults through one store: over the API a key reaches its own
/// vault only. The separation of vaults is the service's, tested by its routes,
/// and the adapter's part of it is `other_vault` below.
macro_rules! contract_cases {
    ($($case:ident),* $(,)?) => {
        $(
            #[test]
            fn $case() {
                contract::$case(&HttpHarness::new());
            }
        )*
    };
}

contract_cases! {
    put_batch_stores_a_new_batch,
    put_batch_skips_what_is_stored_and_stores_the_rest,
    put_batch_of_nothing_stores_nothing,
    get_by_id_returns_the_entry_as_put,
    times_come_back_as_put,
    ingest_sequences_rise_in_arrival_order,
    scan_session_orders_by_stream_seq_ingest,
    scan_session_keeps_one_stream,
    scan_session_pages,
    scan_range_returns_arrival_order_after_a_cursor,
    scan_range_filters_by_source_and_time,
    writers_at_once_and_a_reader_following_the_range_cursor,
}

// The adapter's own cases.

#[test]
fn page_cut_by_the_budget_is_not_the_end() {
    const ENTRIES: u8 = 12;
    // A record line of about 2 MiB: the service cuts a page at its budget after
    // fewer records than the limit asks for.
    const CIPHERTEXT: usize = 1_500_000;
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let specs: Vec<Spec> = (1..=ENTRIES)
        .map(|tag| Spec::new(tag).ciphertext(CIPHERTEXT))
        .collect();
    assert!(
        specs[0].envelope().ciphertext().as_bytes().len() * usize::from(ENTRIES) > RESPONSE_BUDGET,
        "the entries together pass the budget of a response"
    );
    for chunk in specs.chunks(3) {
        let batch: Vec<Envelope> = chunk.iter().map(|spec| spec.envelope()).collect();
        rt.block_on(store.put_batch(vault, batch)).expect("a put");
    }
    let expected: Vec<EntryId> = specs.iter().map(|spec| spec.id()).collect();
    // What the store gave each entry, read one by one.
    let given: Vec<StoredEntry> = expected
        .iter()
        .map(|&id| {
            rt.block_on(store.get_by_id(vault, id))
                .expect("a get")
                .expect("the entry is stored")
        })
        .collect();

    // Session scan: pages of exactly the limit while more follow.
    let scan = session_scan(specs[0]);
    let mut read = Vec::new();
    let mut after = None;
    let mut sizes = Vec::new();
    loop {
        let page = rt
            .block_on(store.scan_session(vault, scan, after, limit(10)))
            .expect("a session page");
        sizes.push(page.entries().len());
        read.extend(page.entries().iter().cloned());
        after = page.next();
        if after.is_none() {
            break;
        }
    }
    assert_eq!(sizes, vec![10, 2]);
    assert_eq!(read, given);

    // Range scan: the same.
    let mut read = Vec::new();
    let mut after = None;
    let mut sizes = Vec::new();
    loop {
        let page = rt
            .block_on(store.scan_range(vault, RangeFilter::default(), after, limit(10)))
            .expect("a range page");
        sizes.push(page.entries().len());
        read.extend(page.entries().iter().cloned());
        after = page.next();
        if after.is_none() {
            break;
        }
    }
    assert_eq!(sizes, vec![10, 2]);
    assert_eq!(read, given);
    assert_eq!(ids(&read), expected);
}

#[test]
fn session_cursor_from_a_caller() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let specs: Vec<Spec> = (1..=5).map(Spec::new).collect();
    let batch: Vec<Envelope> = specs.iter().map(|spec| spec.envelope()).collect();
    rt.block_on(store.put_batch(vault, batch)).expect("a put");
    let scan = session_scan(specs[0]);

    let first = rt
        .block_on(store.scan_session(vault, scan, None, limit(2)))
        .expect("the first page");
    assert_eq!(ids(first.entries()), vec![specs[0].id(), specs[1].id()]);
    let cursor = first.next().expect("more follow");
    let second = rt
        .block_on(store.scan_session(vault, scan, Some(cursor), limit(2)))
        .expect("the second page");
    assert_eq!(ids(second.entries()), vec![specs[2].id(), specs[3].id()]);
    let last = rt
        .block_on(store.scan_session(vault, scan, second.next(), limit(2)))
        .expect("the last page");
    assert_eq!(ids(last.entries()), vec![specs[4].id()]);
    assert!(last.next().is_none());
}

#[test]
fn other_vault() {
    let mine = vault(1);
    let other = vault(2);
    let rt = runtime();
    let (_service, store) = start(mine);
    let spec = Spec::new(1);
    rt.block_on(store.put_batch(mine, vec![spec.envelope()]))
        .expect("a put");
    assert_eq!(
        rt.block_on(store.key_vault()).expect("the key's vault"),
        mine
    );

    let range = rt
        .block_on(store.scan_range(other, RangeFilter::default(), None, limit(10)))
        .expect_err("another vault is refused");
    match client_error(range) {
        ClientError::OtherVault { asked, answered } => {
            assert_eq!((asked, answered), (other, mine));
        }
        error => panic!("not OtherVault: {error:?}"),
    }
    let get = rt
        .block_on(store.get_by_id(other, spec.id()))
        .expect_err("another vault is refused");
    assert!(matches!(client_error(get), ClientError::OtherVault { .. }));
    let session = rt
        .block_on(store.scan_session(other, session_scan(spec), None, limit(10)))
        .expect_err("another vault is refused");
    assert!(matches!(
        client_error(session),
        ClientError::OtherVault { .. }
    ));
}

#[test]
fn batch_too_large() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);

    // A batch whose whole body passes the limit is refused before it is sent,
    // and the store holds none of it.
    let big: Vec<Envelope> = (1..=3)
        .map(|tag| Spec::new(tag).ciphertext(3 * 1024 * 1024).envelope())
        .collect();
    let error = rt
        .block_on(store.put_batch(vault, big))
        .expect_err("the batch is too large");
    match client_error(error) {
        ClientError::BatchTooLarge { size, limit } => {
            assert!(size > BATCH_LIMIT);
            assert_eq!(limit, BATCH_LIMIT);
        }
        error => panic!("not BatchTooLarge: {error:?}"),
    }
    let page = rt
        .block_on(store.scan_range(vault, RangeFilter::default(), None, limit(10)))
        .expect("a range page");
    assert!(page.entries().is_empty(), "no part of the batch was stored");

    // One entry may pass the limit of a batch: a batch of one is stored.
    let large = Spec::new(9).ciphertext(9 * 1024 * 1024);
    rt.block_on(store.put_batch(vault, vec![large.envelope()]))
        .expect("a batch of one large entry is stored");
    let stored = rt
        .block_on(store.get_by_id(vault, large.id()))
        .expect("a get")
        .expect("the entry is stored");
    assert_eq!(stored.envelope(), &large.envelope());

    // The batches `BatchPlan` makes of a list of envelopes are each stored
    // whole, in order.
    let specs: Vec<Spec> = (1..=7)
        .map(|tag| Spec::new(tag).ciphertext(2 * 1024 * 1024))
        .collect();

    let mut plan = BatchPlan::new(vault).expect("a plan");
    let mut batches = Vec::new();
    for spec in &specs {
        if let Some(batch) = plan.push(spec.envelope()).expect("an envelope fits a line") {
            batches.push(batch);
        }
    }
    batches.extend(plan.finish());
    assert!(batches.len() > 1, "the entries do not fit one batch");
    let planned: Vec<EntryId> = batches.iter().flatten().map(Envelope::entry_id).collect();
    assert_eq!(
        planned,
        specs.iter().map(|spec| spec.id()).collect::<Vec<_>>()
    );

    for batch in batches {
        let count = batch.len();
        let outcome = rt
            .block_on(store.put_batch(vault, batch))
            .expect("a batch of the plan is stored");
        assert_eq!(outcome.stored().len(), count);
    }
    let page = rt
        .block_on(store.scan_range(vault, RangeFilter::default(), None, limit(100)))
        .expect("a range page");
    let mut expected = vec![large.id()];
    expected.extend(specs.iter().map(|spec| spec.id()));
    assert_eq!(ids(page.entries()), expected);
}

#[test]
fn retry_after_429() {
    let vault = vault(1);
    let rt = runtime();
    // A burst of one: the second request of the second is over the rate.
    let service = Service::start_with_rate(1, 1);
    let issued = service.issue(vault, &[Scope::Read]);
    let store = open(&service, &issued.token, Timeouts::DEFAULT);
    assert_eq!(
        rt.block_on(store.key_vault()).expect("the first request"),
        vault
    );
    let started = Instant::now();
    let answered = rt.block_on(store.key_vault());
    let waited = started.elapsed();
    assert_eq!(answered.expect("the retried request"), vault);
    assert!(
        waited >= Duration::from_millis(900),
        "the client waited for the Retry-After: {waited:?}"
    );
    assert!(waited < Duration::from_secs(30), "{waited:?}");
}

#[test]
fn retries_end() {
    let vault = vault(1);
    let rt = runtime();
    let (service, store) = start(vault);
    service.fail_range_from(1);
    let started = Instant::now();
    let error = rt
        .block_on(store.scan_range(vault, RangeFilter::default(), None, limit(10)))
        .expect_err("the service fails every call");
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(service.range_calls(), 4, "four attempts, and no more");
    assert_eq!(
        client_error(error).api_code(),
        Some(ApiCode::StoreUnavailable)
    );
}

#[test]
fn deadline() {
    let vault = vault(1);
    let rt = runtime();
    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read]);
    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        attempt: Duration::from_millis(200),
    };
    let store = open(&service, &issued.token, timeouts);
    service.hold_gets();
    let started = Instant::now();
    let error = rt
        .block_on(store.get_by_id(vault, Spec::new(1).id()))
        .expect_err("the held call does not finish");
    assert!(started.elapsed() < Duration::from_secs(10));
    match client_error(error) {
        ClientError::Deadline { limit } => assert_eq!(limit, Duration::from_millis(200)),
        error => panic!("not Deadline: {error:?}"),
    }
}

#[test]
fn no_retry_on_401() {
    let vault = vault(1);
    let rt = runtime();
    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read]);
    let store = open(&service, &issued.token, Timeouts::DEFAULT);
    service.revoke(issued.key_id);
    let error = rt
        .block_on(store.key_vault())
        .expect_err("a revoked token is refused");
    assert_eq!(service.key_lookups(), 1, "one request, and no more");
    assert_eq!(error.api_code(), Some(ApiCode::Unauthorized));
    let shown = format!("{error} {error:?}");
    let secret = &issued.token[issued.token.len() - 16..];
    assert!(!shown.contains(&issued.token), "{shown}");
    assert!(!shown.contains(secret), "{shown}");
}

#[test]
fn list_sessions() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    // Two sessions written in turn: the second is the newest.
    rt.block_on(store.put_batch(
        vault,
        vec![
            Spec::new(1).session(1).envelope(),
            Spec::new(2).session(1).envelope(),
        ],
    ))
    .expect("the first session");
    rt.block_on(store.put_batch(vault, vec![Spec::new(3).session(2).envelope()]))
        .expect("the second session");

    let all = rt
        .block_on(store.list_sessions(None, limit(10)))
        .expect("the list");
    let keys: Vec<SessionKey> = all.heads.iter().map(|head| head.session_key).collect();
    assert_eq!(
        keys,
        vec![
            SessionKey::from_array([2; SessionKey::LEN]),
            SessionKey::from_array([1; SessionKey::LEN]),
        ]
    );
    assert_eq!(all.heads[0].source, Source::ClaudeCode);
    assert_eq!(all.heads[0].entry_count, 1);
    assert_eq!(all.heads[1].entry_count, 2);
    assert!(all.next.is_none());

    let first = rt
        .block_on(store.list_sessions(None, limit(1)))
        .expect("the first page");
    assert_eq!(first.heads.len(), 1);
    assert_eq!(first.heads[0].session_key, keys[0]);
    let cursor: SessionListCursor = first.next.expect("another page follows");
    let second = rt
        .block_on(store.list_sessions(Some(cursor), limit(1)))
        .expect("the second page");
    assert_eq!(second.heads.len(), 1);
    assert_eq!(second.heads[0].session_key, keys[1]);
    assert!(second.next.is_none());
}
