//! What the tests against PostgreSQL share: the database, the runtime and pool
//! that reach it, vault identifiers no run has used, and the entries to put.
//!
//! The tests read `SESSLOG_TEST_DATABASE_URL`; the library never reads the
//! environment. One tokio runtime and one pool serve every test of a binary:
//! both are created on first use, and the pool and `PgStore::open` (which runs
//! the migrations once) are made inside `block_on`, so the connections belong to
//! that runtime. The pool is large and waits long for a connection, because the
//! concurrent case alone holds several connections while writers wait for the
//! lock of a vault, and cargo runs the tests in parallel.
#![allow(dead_code)]

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sesslog_core::app::contract::Harness;
use sesslog_core::domain::{
    Cipher, Ciphertext, Codec, EntryId, Envelope, EnvelopeParts, KeyGeneration, Nonce, RawSize,
    SchemaVersion, Sequence, SessionKey, SlotKey, Source, StreamKey, Timestamp, VaultId,
};
use sesslog_server::PgStore;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::runtime::{Builder, Runtime};
use uuid::Uuid;

/// The environment variable that names the database the tests run against.
pub const URL_VARIABLE: &str = "SESSLOG_TEST_DATABASE_URL";

/// The most connections the pool opens.
const MAX_CONNECTIONS: u32 = 32;

/// How long a test waits for a connection of the pool.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(120);

/// The runtime, the pool and the store every test of a binary shares.
pub struct Shared {
    pub runtime: Runtime,
    pub pool: PgPool,
    pub store: PgStore,
}

/// The shared runtime, pool and store, made on first use.
pub fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| {
        let Ok(url) = std::env::var(URL_VARIABLE) else {
            panic!(
                "{URL_VARIABLE} is not set: these tests need a PostgreSQL database; \
                 run them with `just rust-test-postgres`"
            );
        };
        let runtime = Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a tokio runtime");
        let (pool, store) = runtime.block_on(async {
            let pool = PgPoolOptions::new()
                .max_connections(MAX_CONNECTIONS)
                .acquire_timeout(ACQUIRE_TIMEOUT)
                .connect(&url)
                .await
                .expect("a connection to the database");
            let store = PgStore::open(pool.clone())
                .await
                .expect("the migrations apply");
            (pool, store)
        });
        Shared {
            runtime,
            pool,
            store,
        }
    })
}

/// Drives a future on the shared runtime. Several threads may call it at once.
pub fn block_on<F: Future>(future: F) -> F::Output {
    shared().runtime.block_on(future)
}

/// The contract suite's harness: the shared store, and two vaults no run has
/// used.
pub struct PgHarness;

impl Harness for PgHarness {
    type Store = PgStore;

    fn fresh(&self) -> (PgStore, [VaultId; 2]) {
        (shared().store.clone(), [fresh_vault(), fresh_vault()])
    }

    fn block_on<F: Future>(&self, future: F) -> F::Output {
        block_on(future)
    }
}

/// A vault identifier no run has used: the process identifier, the nanoseconds
/// since the epoch and a counter, so tests run in parallel against one database
/// and a database reused across runs needs no cleanup.
pub fn fresh_vault() -> VaultId {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after the epoch")
        .as_nanos();
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut bytes = [0_u8; VaultId::LEN];
    bytes[0..4].copy_from_slice(&std::process::id().to_be_bytes());
    bytes[4..12].copy_from_slice(&nanos.to_be_bytes()[8..16]);
    bytes[12..16].copy_from_slice(&counter.to_be_bytes()[4..8]);
    VaultId::from_array(bytes)
}

/// The vault as the database's `uuid`.
pub fn uuid_of(vault: VaultId) -> Uuid {
    Uuid::from_bytes(*vault.as_array())
}

/// The two integers of the advisory lock the store takes for a vault: the class
/// of the store and the vault's 16 bytes folded to 32 bits by exclusive or of
/// the big-endian words. It is written here again, so that a test can hold the
/// very lock the store waits for; the store's own unit test fixes the same key.
pub fn lock_key(vault: VaultId) -> (i32, i32) {
    let folded = vault
        .as_array()
        .chunks_exact(4)
        .map(|word| u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .fold(0_u32, |folded, word| folded ^ word);
    (0x5345_5353, i32::from_be_bytes(folded.to_be_bytes()))
}

/// The time at this many microseconds since the epoch.
pub fn at(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).expect("a time inside the range")
}

/// A raw size.
pub fn size(bytes: i64) -> RawSize {
    RawSize::try_from(bytes).expect("a raw size")
}

/// A new envelope: claude-code, the same session and stream, sequence 0, no
/// event time, observed at time 1, with an identifier and a slot no other entry
/// of the process has.
pub fn entry() -> Envelope {
    entry_with(|_| {})
}

/// A new envelope whose ciphertext is `len` bytes.
pub fn entry_of_size(len: usize) -> Envelope {
    entry_with(|parts| parts.ciphertext = Ciphertext::new(vec![0xAB; len]))
}

/// A new envelope with a change made to its parts.
pub fn entry_with(change: impl FnOnce(&mut EnvelopeParts)) -> Envelope {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut id = [0xEE; EntryId::LEN];
    id[..8].copy_from_slice(&n.to_be_bytes());
    let mut slot = [0; SlotKey::LEN];
    slot.copy_from_slice(&id[..SlotKey::LEN]);
    let mut parts = EnvelopeParts {
        entry_id: EntryId::from_array(id),
        schema_version: SchemaVersion::V1,
        source: Source::ClaudeCode,
        source_version: None,
        session_key: SessionKey::from_array([0xA0; SessionKey::LEN]),
        stream_key: StreamKey::from_array([0xB0; StreamKey::LEN]),
        slot_key: SlotKey::from_array(slot),
        seq: Sequence::new(0),
        event_time: None,
        observed_at: at(1),
        codec: Codec::None,
        cipher: Cipher::XChaCha20Poly1305,
        key_generation: KeyGeneration::new(NonZeroU32::MIN),
        nonce: Nonce::from_array([0; Nonce::LEN]),
        raw_size: size(8),
        ciphertext: Ciphertext::new(id[..8].to_vec()),
    };
    change(&mut parts);
    Envelope::new(parts)
}

/// Polls `done` every few milliseconds until it holds, and panics naming `what`
/// when it does not within `timeout`.
pub fn wait_until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "gave up waiting: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
