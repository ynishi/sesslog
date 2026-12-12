//! The in-memory store, [`InMemoryStore`]. The module doc of [`crate::infra`]
//! gives the flow, the lock and the errors.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::app::{
    Page, PutOutcome, PutPlan, RangeFilter, SessionScan, Store, StoreError, StoredEntry,
};
use crate::domain::{EntryId, Envelope, IngestSeq, RangeCursor, SessionCursor, Timestamp, VaultId};

/// A store that keeps every entry in memory and loses them with the process.
///
/// It passes the contract suite (`app::contract`), so it keeps the rules of the
/// storage port. It is the store of tests and of a command that needs no
/// persistence.
///
/// The core reads no clock, so the caller gives the time source: `clock` is
/// called once for each `put_batch` and its value is the `ingested_at` of the
/// entries that call stores. A test passes a counter, and a command passes the
/// system clock.
///
/// One lock guards all state. `put_batch` holds it from the first ingest
/// sequence it takes to the last entry it inserts, so no reader sees a higher
/// sequence before a lower one is visible: the rule of the port that an entry
/// never appears below a cursor already returned.
pub struct InMemoryStore {
    clock: Box<dyn Fn() -> Timestamp + Send + Sync>,
    state: Mutex<State>,
}

/// Everything the store holds, behind its one lock.
#[derive(Default)]
struct State {
    /// The last ingest sequence given, 0 before the first. One counter serves
    /// every vault.
    last: i64,
    vaults: HashMap<VaultId, Rows>,
}

/// The entries of one vault.
#[derive(Default)]
struct Rows {
    /// In ingest order, which is the order they were pushed in.
    entries: Vec<StoredEntry>,
    /// The position in `entries` of each entry identifier.
    index: HashMap<EntryId, usize>,
}

impl InMemoryStore {
    /// An empty store whose `ingested_at` values come from `clock`.
    pub fn new(clock: impl Fn() -> Timestamp + Send + Sync + 'static) -> Self {
        Self {
            clock: Box::new(clock),
            state: Mutex::new(State::default()),
        }
    }

    /// The state under the lock. A poisoned lock is taken over, as the module
    /// doc of [`crate::infra`] explains.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, vault: VaultId, batch: Vec<Envelope>) -> Result<PutOutcome, StoreError> {
        let (plan, firsts) = PutPlan::from_batch(batch);
        let mut guard = self.state();
        let state = &mut *guard;

        // Compute everything first, so that a refusal leaves nothing stored.
        let ingested_at = (self.clock)();
        let held = state.vaults.get(&vault);
        let mut last = state.last;
        let mut fresh = Vec::with_capacity(firsts.len());
        for envelope in firsts {
            if held.is_some_and(|rows| rows.index.contains_key(&envelope.entry_id())) {
                continue;
            }
            let ingest_seq = next_seq(last)?;
            last = ingest_seq.get();
            fresh.push(StoredEntry::new(envelope, ingest_seq, ingested_at));
        }
        let outcome = plan.finish(
            fresh
                .iter()
                .map(|entry| (entry.envelope().entry_id(), entry.ingest_seq())),
        )?;

        // Then apply, with operations that do not panic short of running out of
        // memory.
        state.last = last;
        let rows = state.vaults.entry(vault).or_default();
        for entry in fresh {
            rows.index
                .insert(entry.envelope().entry_id(), rows.entries.len());
            rows.entries.push(entry);
        }
        Ok(outcome)
    }

    fn get(&self, vault: VaultId, entry_id: EntryId) -> Option<StoredEntry> {
        let state = self.state();
        let rows = state.vaults.get(&vault)?;
        let position = *rows.index.get(&entry_id)?;
        rows.entries.get(position).cloned()
    }

    fn session_page(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Page<SessionCursor> {
        let state = self.state();
        let mut matching: Vec<&StoredEntry> = state
            .vaults
            .get(&vault)
            .map(|rows| rows.entries.iter())
            .into_iter()
            .flatten()
            .filter(|entry| {
                let envelope = entry.envelope();
                envelope.source() == scan.source
                    && envelope.session_key() == scan.session_key
                    && scan
                        .stream_key
                        .is_none_or(|stream_key| stream_key == envelope.stream_key())
            })
            .collect();
        matching.sort_by_key(|entry| entry.session_cursor());
        let rows = matching
            .into_iter()
            .filter(|entry| after.is_none_or(|cursor| entry.session_cursor() > cursor))
            .take(over_fetch(limit))
            .cloned()
            .collect();
        Page::from_overfetch(rows, limit)
    }

    fn range_page(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Page<RangeCursor> {
        let state = self.state();
        let Some(rows) = state.vaults.get(&vault) else {
            return Page::from_overfetch(Vec::new(), limit);
        };
        // The entries are in ingest order, so the first one after the cursor is
        // found by bisection.
        let start = after.map_or(0, |cursor| {
            rows.entries
                .partition_point(|entry| entry.ingest_seq() <= cursor.ingest_seq())
        });
        let found = rows
            .entries
            .get(start..)
            .unwrap_or_default()
            .iter()
            .filter(|entry| filter.matches(entry.envelope()))
            .take(over_fetch(limit))
            .cloned()
            .collect();
        Page::from_overfetch(found, limit)
    }
}

/// The ingest sequence after `last`, which is 0 or a sequence already given.
///
/// The next number is at least 1, so `IngestSeq::new` cannot refuse it. If
/// either step fails the counter has no number left, and that is the one thing
/// it is reported as: no path of this store claims a damaged store.
fn next_seq(last: i64) -> Result<IngestSeq, StoreError> {
    let next = last.checked_add(1).ok_or(StoreError::SequenceExhausted)?;
    IngestSeq::new(next).map_err(|_| StoreError::SequenceExhausted)
}

/// How many entries a scan reads to fill a page of `limit` and know whether more
/// follow.
fn over_fetch(limit: NonZeroU32) -> usize {
    // A limit that does not fit a `usize` is more than any vector can hold, so
    // the largest `usize` asks for the same thing.
    match usize::try_from(limit.get()) {
        Ok(limit) => limit.saturating_add(1),
        Err(_) => usize::MAX,
    }
}

impl Store for InMemoryStore {
    // The trait asks for a `Send` future; an `async fn` here is checked
    // against that bound, and holds no guard across an await (it has none).
    async fn put_batch(
        &self,
        vault: VaultId,
        batch: Vec<Envelope>,
    ) -> Result<PutOutcome, StoreError> {
        self.put(vault, batch)
    }

    async fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, StoreError> {
        Ok(self.get(vault, entry_id))
    }

    async fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<SessionCursor>, StoreError> {
        Ok(self.session_page(vault, scan, after, limit))
    }

    async fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<RangeCursor>, StoreError> {
        Ok(self.range_page(vault, filter, after, limit))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use crate::app::contract::{self, Harness};

    use super::*;

    /// A fresh store with a clock that counts up from 0, and two vaults.
    struct MemoryHarness;

    impl Harness for MemoryHarness {
        type Store = InMemoryStore;

        fn fresh(&self) -> (InMemoryStore, [VaultId; 2]) {
            let ticks = AtomicI64::new(0);
            let store = InMemoryStore::new(move || {
                let tick = ticks.fetch_add(1, Ordering::SeqCst);
                Timestamp::from_unix_micros(tick).expect("a small count is a time")
            });
            (
                store,
                [
                    VaultId::from_array([1; VaultId::LEN]),
                    VaultId::from_array([2; VaultId::LEN]),
                ],
            )
        }

        fn block_on<F: Future>(&self, future: F) -> F::Output {
            contract::block_on_ready(future)
        }
    }

    #[test]
    fn put_batch_stores_a_new_batch() {
        contract::put_batch_stores_a_new_batch(&MemoryHarness);
    }

    #[test]
    fn put_batch_skips_what_is_stored_and_stores_the_rest() {
        contract::put_batch_skips_what_is_stored_and_stores_the_rest(&MemoryHarness);
    }

    #[test]
    fn put_batch_of_nothing_stores_nothing() {
        contract::put_batch_of_nothing_stores_nothing(&MemoryHarness);
    }

    #[test]
    fn get_by_id_returns_the_entry_as_put() {
        contract::get_by_id_returns_the_entry_as_put(&MemoryHarness);
    }

    #[test]
    fn times_come_back_as_put() {
        contract::times_come_back_as_put(&MemoryHarness);
    }

    #[test]
    fn vaults_are_apart() {
        contract::vaults_are_apart(&MemoryHarness);
    }

    #[test]
    fn ingest_sequences_rise_in_arrival_order() {
        contract::ingest_sequences_rise_in_arrival_order(&MemoryHarness);
    }

    #[test]
    fn scan_session_orders_by_stream_seq_ingest() {
        contract::scan_session_orders_by_stream_seq_ingest(&MemoryHarness);
    }

    #[test]
    fn scan_session_keeps_one_stream() {
        contract::scan_session_keeps_one_stream(&MemoryHarness);
    }

    #[test]
    fn scan_session_pages() {
        contract::scan_session_pages(&MemoryHarness);
    }

    #[test]
    fn scan_range_returns_arrival_order_after_a_cursor() {
        contract::scan_range_returns_arrival_order_after_a_cursor(&MemoryHarness);
    }

    #[test]
    fn scan_range_filters_by_source_and_time() {
        contract::scan_range_filters_by_source_and_time(&MemoryHarness);
    }

    #[test]
    fn writers_at_once_and_a_reader_following_the_range_cursor() {
        contract::writers_at_once_and_a_reader_following_the_range_cursor(&MemoryHarness);
    }
}
