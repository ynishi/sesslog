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
use sesslog::app::{
    EntryIdSet, RangeFilter, SearchFilter, SearchQuery, SearchText, Store, StoreError, StoredEntry,
    TagsStanding, TagsTold,
};
use sesslog::client::{
    ApiCode, ApiToken, BatchPlan, ClientError, HttpStore, IssueKeyRequest, ServiceUrl,
    SessionListCursor, Timeouts,
};
use sesslog::domain::{Entry, EntryId, Host, Source, TagFilter, VaultId};
use sesslog::infra::derive;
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
        .map(|stored| stored.entry().entry_id())
        .collect()
}

fn query(text: &str) -> SearchQuery {
    SearchQuery::new(
        SearchText::new(text).expect("a search text"),
        SearchFilter::default(),
    )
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

/// One test for each case of the contract suite but the three that reach the
/// second vault through one store (`vaults_are_apart`,
/// `search_keeps_vaults_apart` and `held_keeps_vaults_apart`): over the API a
/// key reaches its own vault only.
/// The separation of vaults is the service's, tested by its routes, and the
/// adapter's part of it is `other_vault` below.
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
    every_field_comes_back_as_put,
    times_come_back_as_put,
    raw_comes_back_byte_for_byte,
    ingest_sequences_rise_in_arrival_order,
    scan_session_orders_by_stream_seq_ingest,
    scan_session_keeps_one_stream,
    scan_session_pages,
    scan_range_returns_arrival_order_after_a_cursor,
    scan_range_filters_by_source_and_time,
    search_finds_a_text_without_regard_to_ascii_case,
    search_finds_a_japanese_term_of_three_characters,
    search_finds_a_term_of_two_characters,
    search_misses_what_is_not_there,
    search_filters_by_source_host_profile_and_session,
    search_filters_by_the_time_window,
    search_lists_newest_first_and_pages,
    a_nul_in_the_raw_is_not_part_of_the_search_text,
    search_reads_a_raw_that_is_not_utf8_as_lossy_text,
    writers_at_once_and_a_reader_following_the_range_cursor,
    held_answers_what_put_stored_or_found_stored,
    held_answers_nothing_that_was_never_put,
    held_answers_a_set_of_the_most_identifiers,
}

// The adapter's own cases.

#[test]
fn page_cut_by_the_budget_is_not_the_end() {
    const ENTRIES: u8 = 12;
    // A record line of about 1.5 MiB: the service cuts a page at its budget
    // after fewer records than the limit asks for.
    const PAD: usize = 1_500_000;
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let specs: Vec<Spec> = (1..=ENTRIES).map(|tag| Spec::new(tag).pad(PAD)).collect();
    assert!(
        specs[0].raw().len() * usize::from(ENTRIES) > RESPONSE_BUDGET,
        "the entries together pass the budget of a response"
    );
    for chunk in specs.chunks(3) {
        let batch: Vec<Entry> = chunk.iter().map(|spec| spec.entry()).collect();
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
    let scan = specs[0].scan();
    let mut read = Vec::new();
    let mut after = None;
    let mut sizes = Vec::new();
    loop {
        let page = rt
            .block_on(store.scan_session(vault, scan.clone(), after, limit(10)))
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

    // A search: the same, newest first.
    let mut read = Vec::new();
    let mut before = None;
    let mut sizes = Vec::new();
    loop {
        let page = rt
            .block_on(store.search(vault, &query("tag"), limit(10), before))
            .expect("a search page");
        sizes.push(page.entries().len());
        read.extend(page.entries().iter().cloned());
        before = page.next();
        if before.is_none() {
            break;
        }
    }
    assert_eq!(sizes, vec![10, 2]);
    let mut newest_first = given.clone();
    newest_first.reverse();
    assert_eq!(read, newest_first);
}

#[test]
fn session_cursor_from_a_caller() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let specs: Vec<Spec> = (1..=5).map(Spec::new).collect();
    let batch: Vec<Entry> = specs.iter().map(|spec| spec.entry()).collect();
    rt.block_on(store.put_batch(vault, batch)).expect("a put");
    let scan = specs[0].scan();

    let first = rt
        .block_on(store.scan_session(vault, scan.clone(), None, limit(2)))
        .expect("the first page");
    assert_eq!(ids(first.entries()), vec![specs[0].id(), specs[1].id()]);
    let cursor = first.next().expect("more follow");
    let second = rt
        .block_on(store.scan_session(vault, scan.clone(), Some(cursor), limit(2)))
        .expect("the second page");
    assert_eq!(ids(second.entries()), vec![specs[2].id(), specs[3].id()]);
    let last = rt
        .block_on(store.scan_session(vault, scan, second.next(), limit(2)))
        .expect("the last page");
    assert_eq!(ids(last.entries()), vec![specs[4].id()]);
    assert!(last.next().is_none());
}

#[test]
fn a_session_and_a_stream_with_characters_of_a_path_are_scanned() {
    // A `/`, a `?`, a space and a Japanese name must reach the route as the one
    // segment and the one value they are.
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let mut parts = Spec::new(1).entry().into_parts();
    parts.session = sesslog::domain::SessionId::new("a/b?c d#日本").expect("a session");
    parts.stream = sesslog::domain::StreamId::new("sub agent/1&x=y").expect("a stream");
    let entry = Entry::new(parts);
    rt.block_on(store.put_batch(vault, vec![entry.clone()]))
        .expect("a put");

    let scan = sesslog::app::SessionScan {
        source: Source::ClaudeCode,
        session: entry.session().clone(),
        stream: Some(entry.stream().clone()),
    };
    let page = rt
        .block_on(store.scan_session(vault, scan, None, limit(10)))
        .expect("a page");
    assert_eq!(ids(page.entries()), vec![entry.entry_id()]);
    assert_eq!(page.entries()[0].entry(), &entry);
}

#[test]
fn other_vault() {
    let mine = vault(1);
    let other = vault(2);
    let rt = runtime();
    let (_service, store) = start(mine);
    let spec = Spec::new(1).text("a line of the first vault");
    rt.block_on(store.put_batch(mine, vec![spec.entry()]))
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
        .block_on(store.scan_session(other, spec.scan(), None, limit(10)))
        .expect_err("another vault is refused");
    assert!(matches!(
        client_error(session),
        ClientError::OtherVault { .. }
    ));
    let search = rt
        .block_on(store.search(other, &query("first vault"), limit(10), None))
        .expect_err("another vault is refused");
    assert!(matches!(
        client_error(search),
        ClientError::OtherVault { .. }
    ));
}

#[test]
fn a_search_over_http_finds_filters_pages_and_misses() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);
    let specs = [
        Spec::new(1)
            .text(r#"{"text":"Run cargo test"}"#)
            .host("host-a"),
        Spec::new(2)
            .text(r#"{"text":"nothing to see"}"#)
            .host("host-a"),
        Spec::new(3)
            .text(r#"{"text":"CARGO TEST again"}"#)
            .host("host-b")
            .profile("work")
            .session(2),
        Spec::new(4).text(r#"{"text":"日本語の検索語"}"#).session(2),
    ];
    let batch: Vec<Entry> = specs.iter().map(|spec| spec.entry()).collect();
    rt.block_on(store.put_batch(vault, batch)).expect("a put");

    // Case is ignored in ASCII, and the newest entry comes first.
    let page = rt
        .block_on(store.search(vault, &query("cargo test"), limit(10), None))
        .expect("a search");
    assert_eq!(ids(page.entries()), vec![specs[2].id(), specs[0].id()]);
    assert!(page.next().is_none());

    // A Japanese term, and a miss.
    let page = rt
        .block_on(store.search(vault, &query("検索語"), limit(10), None))
        .expect("a search");
    assert_eq!(ids(page.entries()), vec![specs[3].id()]);
    let page = rt
        .block_on(store.search(vault, &query("absent term"), limit(10), None))
        .expect("a search");
    assert!(page.entries().is_empty());
    assert!(page.next().is_none());

    // Each filter reaches the service.
    let filtered = |filter: SearchFilter| {
        let query = SearchQuery::new(SearchText::new("cargo").expect("a text"), filter);
        let page = rt
            .block_on(store.search(vault, &query, limit(10), None))
            .expect("a search");
        ids(page.entries())
    };
    let host_b = SearchFilter::new(
        None,
        Some(Host::new("host-b").expect("a host")),
        None,
        None,
        None,
        None,
    )
    .expect("a filter");
    assert_eq!(filtered(host_b), vec![specs[2].id()]);
    let profile = SearchFilter::new(
        None,
        None,
        Some(sesslog::domain::Profile::new("work").expect("a profile")),
        None,
        None,
        None,
    )
    .expect("a filter");
    assert_eq!(filtered(profile), vec![specs[2].id()]);
    let session_1 = SearchFilter::new(
        Some(Source::ClaudeCode),
        None,
        None,
        Some(sesslog::domain::SessionId::new("ses-1").expect("a session")),
        None,
        None,
    )
    .expect("a filter");
    assert_eq!(filtered(session_1), vec![specs[0].id()]);
    let other_source =
        SearchFilter::new(Some(Source::OpenCode), None, None, None, None, None).expect("a filter");
    assert!(filtered(other_source).is_empty());

    // Pages: one entry at a time, newest first, to the end.
    let mut read = Vec::new();
    let mut before = None;
    let mut pages = 0;
    loop {
        let page = rt
            .block_on(store.search(vault, &query("cargo"), limit(1), before))
            .expect("a search page");
        pages += 1;
        read.extend(ids(page.entries()));
        before = page.next();
        if before.is_none() {
            break;
        }
    }
    assert_eq!(pages, 2);
    assert_eq!(read, vec![specs[2].id(), specs[0].id()]);
}

#[test]
fn batch_too_large() {
    let vault = vault(1);
    let rt = runtime();
    let (_service, store) = start(vault);

    // A batch whose whole body passes the limit is refused before it is sent,
    // and the store holds none of it.
    let big: Vec<Entry> = (1..=3)
        .map(|tag| Spec::new(tag).pad(3 * 1024 * 1024).entry())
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
    let large = Spec::new(9).pad(9 * 1024 * 1024);
    rt.block_on(store.put_batch(vault, vec![large.entry()]))
        .expect("a batch of one large entry is stored");
    let stored = rt
        .block_on(store.get_by_id(vault, large.id()))
        .expect("a get")
        .expect("the entry is stored");
    assert_eq!(stored.entry(), &large.entry());

    // The batches `BatchPlan` makes of a list of entries are each stored whole,
    // in order.
    let specs: Vec<Spec> = (1..=7)
        .map(|tag| Spec::new(tag).pad(2 * 1024 * 1024))
        .collect();

    let mut plan = BatchPlan::new(vault).expect("a plan");
    let mut batches = Vec::new();
    for spec in &specs {
        if let Some(batch) = plan.push(spec.entry()).expect("an entry fits a line") {
            batches.push(batch);
        }
    }
    batches.extend(plan.finish());
    assert!(batches.len() > 1, "the entries do not fit one batch");
    let planned: Vec<EntryId> = batches.iter().flatten().map(Entry::entry_id).collect();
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
    let first = rt
        .block_on(store.list_sessions(None, limit(1)))
        .expect("the first request");
    assert!(first.heads.is_empty());
    let started = Instant::now();
    let answered = rt.block_on(store.list_sessions(None, limit(1)));
    let waited = started.elapsed();
    assert!(answered.expect("the retried request").heads.is_empty());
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
        .block_on(store.list_sessions(None, limit(1)))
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
            Spec::new(1).session(1).entry(),
            Spec::new(2).session(1).entry(),
        ],
    ))
    .expect("the first session");
    rt.block_on(store.put_batch(
        vault,
        vec![Spec::new(3).session(2).host("host-b").profile("work").entry()],
    ))
    .expect("the second session");

    let all = rt
        .block_on(store.list_sessions(None, limit(10)))
        .expect("the list");
    let names: Vec<&str> = all.heads.iter().map(|head| head.session.as_str()).collect();
    assert_eq!(names, vec!["ses-2", "ses-1"]);
    assert_eq!(all.heads[0].source, Source::ClaudeCode);
    assert_eq!(all.heads[0].host.as_str(), "host-b");
    assert_eq!(
        all.heads[0]
            .profile
            .as_ref()
            .map(|profile| profile.as_str()),
        Some("work")
    );
    assert_eq!(all.heads[0].entry_count, 1);
    assert_eq!(all.heads[1].host.as_str(), "host-a");
    assert!(all.heads[1].profile.is_none());
    assert_eq!(all.heads[1].entry_count, 2);
    assert!(all.next.is_none());

    let first = rt
        .block_on(store.list_sessions(None, limit(1)))
        .expect("the first page");
    assert_eq!(first.heads.len(), 1);
    assert_eq!(first.heads[0].session.as_str(), "ses-2");
    let cursor: SessionListCursor = first.next.expect("another page follows");
    let second = rt
        .block_on(store.list_sessions(Some(cursor), limit(1)))
        .expect("the second page");
    assert_eq!(second.heads.len(), 1);
    assert_eq!(second.heads[0].session.as_str(), "ses-1");
    assert!(second.next.is_none());
}

// ---- Keys and audit events ----

/// A store over the service with a key of `vault` that has the scope `admin`
/// alone.
fn admin_store(service: &Service, vault: VaultId) -> HttpStore {
    let issued = service.issue(vault, &[Scope::Admin]);
    open(service, &issued.token, Timeouts::DEFAULT)
}

/// What a person asks for when a key is issued, as text.
fn asking(label: &str, scopes: &[&str]) -> IssueKeyRequest {
    IssueKeyRequest {
        label: label.to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        expires_at: None,
        env: None,
    }
}

#[test]
fn an_admin_key_issues_lists_and_revokes_the_keys_of_its_vault_through_the_routes() {
    let vault = vault(1);
    let rt = runtime();
    let service = Service::start();
    let admin = admin_store(&service, vault);
    // A key of another vault is there, and is not the admin key's to see.
    service.issue(support::vault(2), &[Scope::Read]);

    let mut asked = asking("collector", &["ingest", "read"]);
    asked.env = Some("test".to_owned());
    let issued = rt
        .block_on(admin.issue_key(&asked))
        .expect("a key is issued");
    assert!(
        issued.token().starts_with("slk_test_"),
        "{}",
        issued.token()
    );
    assert_eq!(issued.key.label, "collector");
    assert_eq!(issued.key.scopes, ["ingest", "read"]);
    assert_eq!(issued.key.vault_id, vault.to_string());
    assert!(issued.key.issued_by.is_some(), "an admin key issued it");
    assert!(
        !format!("{issued:?}").contains(issued.token()),
        "{issued:?}"
    );

    // The token works, for what its scopes say.
    let reader = open(&service, issued.token(), Timeouts::DEFAULT);
    rt.block_on(reader.list_sessions(None, limit(1)))
        .expect("the new key reads");

    let listed = rt.block_on(admin.list_keys()).expect("the list");
    assert_eq!(listed.len(), 2, "the admin key and the new one: {listed:?}");
    assert!(listed.iter().all(|key| key.vault_id == vault.to_string()));
    assert!(listed.iter().any(|key| key.key_id == issued.key.key_id));
    assert!(
        !format!("{listed:?}").contains(issued.token()),
        "a listed key holds no token"
    );

    let revoked = rt
        .block_on(admin.revoke_key(&issued.key.key_id))
        .expect("the key is revoked");
    assert_eq!(revoked.key_id, issued.key.key_id);
    let again = rt
        .block_on(admin.revoke_key(&issued.key.key_id))
        .expect("revoking twice");
    assert_eq!(
        again.revoked_at, revoked.revoked_at,
        "the first time is kept"
    );
    let refused = rt
        .block_on(reader.list_sessions(None, limit(1)))
        .expect_err("a revoked key is refused");
    assert_eq!(refused.api_code(), Some(ApiCode::Unauthorized));

    // A key of another vault, and text that is no key id, are the service's
    // refusals.
    let other = service.issue(support::vault(3), &[Scope::Read]);
    let not_found = rt
        .block_on(admin.revoke_key(&other.key_id.to_string()))
        .expect_err("a key of another vault is not found");
    assert_eq!(not_found.api_code(), Some(ApiCode::NotFound));
    let bad = rt
        .block_on(admin.revoke_key("not a key id/with a slash"))
        .expect_err("no key id");
    assert_eq!(bad.api_code(), Some(ApiCode::BadRequest));
}

#[test]
fn a_key_without_the_scope_admin_is_refused_by_the_service_on_all_four_calls() {
    let rt = runtime();
    let (_service, store) = start(vault(1));
    let refusals = [
        rt.block_on(store.issue_key(&asking("x", &["read"])))
            .map(|_| ())
            .expect_err("issue"),
        rt.block_on(store.list_keys())
            .map(|_| ())
            .expect_err("list"),
        rt.block_on(store.revoke_key("01010101-0101-7101-8101-010101010101"))
            .map(|_| ())
            .expect_err("revoke"),
        rt.block_on(store.list_audit_events(None, None))
            .map(|_| ())
            .expect_err("audit"),
    ];
    for error in refusals {
        assert_eq!(
            error.api_code(),
            Some(ApiCode::InsufficientScope),
            "{error}"
        );
    }
}

#[test]
fn a_scope_a_label_or_an_environment_the_service_does_not_know_is_its_refusal() {
    let rt = runtime();
    let service = Service::start();
    let admin = admin_store(&service, vault(1));
    let mut shouty = asking("ok", &["read"]);
    shouty.env = Some("Live".to_owned());
    let mut past = asking("ok", &["read"]);
    past.expires_at = Some(sesslog::domain::Timestamp::from_unix_micros(1).expect("a time"));
    for (what, request) in [
        ("a scope no version knows", asking("ok", &["root"])),
        ("no scope", asking("ok", &[])),
        ("an empty label", asking("", &["read"])),
        ("an environment label out of form", shouty),
        ("an expiry in the past", past),
    ] {
        let error = rt.block_on(admin.issue_key(&request)).expect_err(what);
        assert!(
            matches!(error, ClientError::Status { status: 400, .. }),
            "{what}: {error}"
        );
        assert_eq!(error.api_code(), Some(ApiCode::BadRequest), "{what}");
    }
    assert_eq!(
        rt.block_on(admin.list_keys()).expect("the list").len(),
        1,
        "a refused key is not stored"
    );
}

#[test]
fn the_audit_events_of_the_vault_are_listed_newest_first_a_page_at_a_time() {
    let vault = vault(1);
    let rt = runtime();
    let service = Service::start();
    let admin = admin_store(&service, vault);
    // Two refused requests of two keys: two events.
    for _ in 0..2 {
        let issued = service.issue(vault, &[Scope::Read]);
        service.revoke(issued.key_id);
        let store = open(&service, &issued.token, Timeouts::DEFAULT);
        rt.block_on(store.list_sessions(None, limit(1)))
            .expect_err("a revoked key is refused");
    }
    // The service records an event off the request's path: ask until both are
    // there.
    let deadline = Instant::now() + Duration::from_secs(10);
    let all = loop {
        let page = rt
            .block_on(admin.list_audit_events(None, None))
            .expect("the events");
        if page.events.len() >= 2 || Instant::now() > deadline {
            break page;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(all.events.len(), 2);
    assert!(all.next_before.is_none());
    assert!(
        all.events[0].event_id > all.events[1].event_id,
        "newest first"
    );
    assert!(!all.events[0].kind.is_empty() && !all.events[0].outcome.is_empty());

    let first = rt
        .block_on(admin.list_audit_events(None, Some(1)))
        .expect("the first page");
    assert_eq!(first.events.len(), 1);
    let next = first.next_before.expect("another page follows");
    let second = rt
        .block_on(admin.list_audit_events(Some(&next.to_string()), Some(1)))
        .expect("the second page");
    assert_eq!(second.events.len(), 1);
    assert!(second.events[0].event_id < first.events[0].event_id);
    assert!(second.next_before.is_none());

    // A `before` and a `limit` are text and numbers the service checks.
    for (before, limit) in [(Some("zero"), None), (None, Some(0)), (None, Some(1_001))] {
        let error = rt
            .block_on(admin.list_audit_events(before, limit))
            .expect_err("the service refuses it");
        assert_eq!(
            error.api_code(),
            Some(ApiCode::BadRequest),
            "{before:?} {limit:?}"
        );
    }
}

// ---- The question held ----

/// A set of these identifiers.
fn set_of(ids: &[EntryId]) -> EntryIdSet {
    EntryIdSet::new(ids.to_vec()).expect("a set")
}

#[test]
fn held_that_fails_every_time_fails_the_call_after_the_retries() {
    let vault = vault(1);
    let rt = runtime();
    let (service, store) = start(vault);
    rt.block_on(store.put_batch(vault, vec![Spec::new(1).entry()]))
        .expect("a put");
    service.fail_held();
    let started = Instant::now();
    let error = rt
        .block_on(store.held(vault, &set_of(&[Spec::new(1).id()])))
        .expect_err("a question the service cannot answer is no answer");
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(
        service.put_and_held_calls().1,
        4,
        "four attempts, and no more"
    );
    assert_eq!(
        client_error(error).api_code(),
        Some(ApiCode::StoreUnavailable)
    );
}

/// A service on a loopback port that answers every request with this status
/// and JSON body, after reading the request whole: for an answer the real
/// service never gives.
fn canned(status: &str, body: String) -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("its address");
    let status = status.to_owned();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut reader = BufReader::new(stream);
            let mut length = 0_usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body_in = vec![0; length];
            if reader.read_exact(&mut body_in).is_err() {
                continue;
            }
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut stream = reader.into_inner();
            if stream.write_all(answer.as_bytes()).is_err() {
                continue;
            }
        }
    });
    format!("http://{address}")
}

/// A store over a canned service.
fn over(url: &str) -> HttpStore {
    let url = ServiceUrl::parse(url).expect("a loopback URL");
    let token = ApiToken::new(Zeroizing::new("token-of-the-test".to_owned())).expect("a token");
    HttpStore::new(url, token, Timeouts::DEFAULT).expect("a store")
}

#[test]
fn an_answer_of_held_naming_another_vault_is_the_other_vault_error() {
    let (asked, answered) = (vault(1), vault(2));
    let body = format!(r#"{{"vault":"{answered}","count":1,"held":"AQ"}}"#);
    let store = over(&canned("200 OK", body));
    let error = runtime()
        .block_on(store.held(asked, &set_of(&[Spec::new(1).id()])))
        .expect_err("an answer of another vault is refused");
    match client_error(error) {
        ClientError::OtherVault {
            asked: a,
            answered: b,
        } => assert_eq!((a, b), (asked, answered)),
        error => panic!("not OtherVault: {error:?}"),
    }
}

#[test]
fn an_answer_of_held_with_a_wrong_count_or_bitmap_is_an_answer_error() {
    let vault = vault(1);
    let ids = [Spec::new(1).id(), Spec::new(2).id()];
    for body in [
        // Two were asked; the answer counts three.
        format!(r#"{{"vault":"{vault}","count":3,"held":"AQ"}}"#),
        // A bitmap of no byte for two identifiers.
        format!(r#"{{"vault":"{vault}","count":2,"held":""}}"#),
        // A bit set past the two identifiers asked.
        format!(r#"{{"vault":"{vault}","count":2,"held":"BA"}}"#),
        // Not the answer's JSON.
        r#"{"held":true}"#.to_owned(),
    ] {
        let store = over(&canned("200 OK", body.clone()));
        let error = runtime()
            .block_on(store.held(vault, &set_of(&ids)))
            .expect_err("a malformed answer is refused");
        assert!(
            matches!(client_error(error), ClientError::Answer(_)),
            "{body}"
        );
    }
}

// ---- Where the derived tags stand ----

/// A search with a text and these tags of the entry and of its session.
fn tagged_query(tags: &[&str], session_tags: &[&str]) -> SearchQuery {
    let filter = |tags: &[&str]| -> TagFilter {
        tags.iter().map(|tag| tag.parse().expect("a tag")).collect()
    };
    SearchQuery::tagged(
        Some(SearchText::new("needle").expect("a search text")),
        SearchFilter::default(),
        filter(tags),
        filter(session_tags),
    )
    .expect("a query")
}

#[test]
fn what_searches_by_a_tag_were_told_is_the_weakest_of_it_and_none_before_a_search_by_a_tag() {
    let vault = vault(1);
    let rt = runtime();
    let (service, store) = start(vault);
    let specs = [Spec::new(1)
        .text(r#"{"type":"user","message":{"role":"user","content":"a needle in hay"}}"#)];
    let batch: Vec<Entry> = specs.iter().map(|spec| spec.entry()).collect();
    rt.block_on(store.put_batch(vault, batch)).expect("a put");
    let search = |query: &SearchQuery| {
        rt.block_on(store.search(vault, query, limit(10), None))
            .expect("a search")
    };

    assert_eq!(store.search_tags_told(), None, "before any search");
    search(&query("needle"));
    search(&tagged_query(&[], &[]));
    assert_eq!(
        store.search_tags_told(),
        None,
        "a search with no tag filter is not counted"
    );

    // A search by a tag of the entry, told each of the three.
    let by_a_tag = tagged_query(&["speaker=user"], &[]);
    service.set_standing(TagsStanding::Current);
    let page = search(&by_a_tag);
    assert_eq!(ids(page.entries()), vec![specs[0].id()]);
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::Current))
    );
    service.set_standing(TagsStanding::Changing);
    search(&by_a_tag);
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::Changing))
    );
    // A stronger answer afterwards does not raise it, nor does one with no
    // tag filter.
    service.set_standing(TagsStanding::Current);
    search(&by_a_tag);
    search(&query("needle"));
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::Changing))
    );
    // A weaker one lowers it.
    service.set_standing(TagsStanding::NotThrough);
    search(&by_a_tag);
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::NotThrough))
    );
    service.set_standing(TagsStanding::Current);
    search(&by_a_tag);
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::NotThrough))
    );
}

#[test]
fn a_search_by_a_tag_of_the_session_or_by_time_is_counted_too() {
    let vault = vault(1);
    let rt = runtime();
    let (service, store) = start(vault);
    service.set_standing(TagsStanding::Changing);
    rt.block_on(store.search(
        vault,
        &tagged_query(&[], &["driver=person"]),
        limit(10),
        None,
    ))
    .expect("a search");
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::Changing)),
        "a tag of the session"
    );
    service.set_standing(TagsStanding::NotThrough);
    rt.block_on(store.search_by_time(
        vault,
        &tagged_query(&["speaker=user"], &["driver=person"]),
        limit(10),
        None,
    ))
    .expect("a search by time");
    assert_eq!(
        store.search_tags_told(),
        Some(TagsTold::Said(TagsStanding::NotThrough)),
        "both kinds, by time"
    );
}

#[test]
fn the_standing_route_is_read_with_the_rules_versions() {
    let vault = vault(1);
    let rt = runtime();
    let (service, store) = start(vault);
    for (standing, told) in [
        (
            TagsStanding::NotThrough,
            TagsTold::Said(TagsStanding::NotThrough),
        ),
        (
            TagsStanding::Changing,
            TagsTold::Said(TagsStanding::Changing),
        ),
        (TagsStanding::Current, TagsTold::Said(TagsStanding::Current)),
    ] {
        service.set_standing(standing);
        let report = rt.block_on(store.tags_standing()).expect("the standing");
        assert_eq!(report.standing, told);
        assert_eq!(report.rules.len(), Source::ALL.len());
        for source in Source::ALL {
            assert_eq!(
                report.rules.get(source.as_str()),
                Some(&derive::rules(source).version()),
                "{source:?}"
            );
        }
    }
}

#[test]
fn the_standing_route_needs_the_scope_read() {
    let vault = vault(1);
    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Ingest]);
    let store = open(&service, &issued.token, Timeouts::DEFAULT);
    let error = runtime()
        .block_on(store.tags_standing())
        .expect_err("a key that may not read");
    assert_eq!(error.api_code(), Some(ApiCode::InsufficientScope));
}

#[test]
fn a_404_of_the_standing_route_names_an_older_service() {
    let body = r#"{"error":"not_found","message":"no such route"}"#.to_owned();
    let store = over(&canned("404 Not Found", body));
    let error = runtime()
        .block_on(store.tags_standing())
        .expect_err("no such route");
    assert!(matches!(error, ClientError::OlderService), "{error:?}");
    assert!(error.to_string().contains("older"), "{error}");
}

#[test]
fn a_standing_this_client_does_not_know_says_nothing() {
    let body = r#"{"standing":"settling","rules":{"claude-code":1}}"#.to_owned();
    let store = over(&canned("200 OK", body));
    let report = runtime().block_on(store.tags_standing()).expect("a report");
    assert_eq!(report.standing, TagsTold::NotSaid);
    assert_eq!(report.rules.get("claude-code"), Some(&1));
    // A body that is not the route's is an answer error.
    let store = over(&canned("200 OK", r#"{"standing":"current"}"#.to_owned()));
    let error = runtime()
        .block_on(store.tags_standing())
        .expect_err("no rules");
    assert!(matches!(error, ClientError::Answer(_)), "{error:?}");
}
