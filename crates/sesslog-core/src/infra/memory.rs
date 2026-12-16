//! The in-memory store, [`InMemoryStore`]. The module doc of [`crate::infra`]
//! gives the flow, the lock and the errors.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::app::{
    EntryIdSet, Holding, Page, PutOutcome, PutPlan, RangeFilter, SearchQuery, SessionScan, Store,
    StoreError, StoredEntry,
};
use crate::domain::{
    Entry, EntryId, IngestSeq, RangeCursor, SearchCursor, SessionCursor, Timestamp, VaultId,
};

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

    fn put(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        let (plan, firsts) = PutPlan::from_batch(batch);
        let mut guard = self.state();
        let state = &mut *guard;

        // Compute everything first, so that a refusal leaves nothing stored.
        let ingested_at = (self.clock)();
        let held = state.vaults.get(&vault);
        let mut last = state.last;
        let mut fresh = Vec::with_capacity(firsts.len());
        for entry in firsts {
            if held.is_some_and(|rows| rows.index.contains_key(&entry.entry_id())) {
                continue;
            }
            let ingest_seq = next_seq(last)?;
            last = ingest_seq.get();
            fresh.push(StoredEntry::new(entry, ingest_seq, ingested_at));
        }
        let outcome = plan.finish(
            fresh
                .iter()
                .map(|stored| (stored.entry().entry_id(), stored.ingest_seq())),
        )?;

        // Then apply, with operations that do not panic short of running out of
        // memory.
        state.last = last;
        let rows = state.vaults.entry(vault).or_default();
        for stored in fresh {
            rows.index
                .insert(stored.entry().entry_id(), rows.entries.len());
            rows.entries.push(stored);
        }
        Ok(outcome)
    }

    /// The identifiers of `ids` that the vault holds.
    fn held_rows(&self, vault: VaultId, ids: &EntryIdSet) -> Vec<EntryId> {
        let state = self.state();
        let Some(rows) = state.vaults.get(&vault) else {
            return Vec::new();
        };
        ids.ids()
            .iter()
            .filter(|id| rows.index.contains_key(*id))
            .copied()
            .collect()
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
        scan: &SessionScan,
        after: Option<&SessionCursor>,
        limit: NonZeroU32,
    ) -> Page<SessionCursor> {
        let state = self.state();
        let mut matching: Vec<(&StoredEntry, SessionCursor)> = state
            .vaults
            .get(&vault)
            .map(|rows| rows.entries.iter())
            .into_iter()
            .flatten()
            .filter(|stored| scan.matches(stored.entry()))
            .map(|stored| (stored, stored.session_cursor()))
            .collect();
        matching.sort_by(|left, right| left.1.cmp(&right.1));
        let rows = matching
            .into_iter()
            .filter(|(_, cursor)| after.is_none_or(|after| cursor > after))
            .take(over_fetch(limit))
            .map(|(stored, _)| stored.clone())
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
                .partition_point(|stored| stored.ingest_seq() <= cursor.ingest_seq())
        });
        let found = rows
            .entries
            .get(start..)
            .unwrap_or_default()
            .iter()
            .filter(|stored| filter.matches(stored.entry()))
            .take(over_fetch(limit))
            .cloned()
            .collect();
        Page::from_overfetch(found, limit)
    }

    fn search_page(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Page<SearchCursor> {
        let state = self.state();
        let Some(rows) = state.vaults.get(&vault) else {
            return Page::from_overfetch(Vec::new(), limit);
        };
        // The entries are in ingest order, so the entries before the cursor
        // are a prefix, found by bisection, and a search reads it backwards.
        let end = before.map_or(rows.entries.len(), |cursor| {
            rows.entries
                .partition_point(|stored| stored.ingest_seq() < cursor.ingest_seq())
        });
        let found = rows
            .entries
            .get(..end)
            .unwrap_or_default()
            .iter()
            .rev()
            .filter(|stored| query.matches(stored.entry()))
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

/// How many entries a read takes to fill a page of `limit` and know whether
/// more follow.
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
    async fn put_batch(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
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
        Ok(self.session_page(vault, &scan, after.as_ref(), limit))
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

    async fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        Ok(self.search_page(vault, query, limit, before))
    }

    async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
        Holding::from_rows(ids, self.held_rows(vault, ids))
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
    fn every_field_comes_back_as_put() {
        contract::every_field_comes_back_as_put(&MemoryHarness);
    }

    #[test]
    fn times_come_back_as_put() {
        contract::times_come_back_as_put(&MemoryHarness);
    }

    #[test]
    fn raw_comes_back_byte_for_byte() {
        contract::raw_comes_back_byte_for_byte(&MemoryHarness);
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
    fn search_finds_a_text_without_regard_to_ascii_case() {
        contract::search_finds_a_text_without_regard_to_ascii_case(&MemoryHarness);
    }

    #[test]
    fn search_finds_a_japanese_term_of_three_characters() {
        contract::search_finds_a_japanese_term_of_three_characters(&MemoryHarness);
    }

    #[test]
    fn search_finds_a_term_of_two_characters() {
        contract::search_finds_a_term_of_two_characters(&MemoryHarness);
    }

    #[test]
    fn search_misses_what_is_not_there() {
        contract::search_misses_what_is_not_there(&MemoryHarness);
    }

    #[test]
    fn search_filters_by_source_host_profile_and_session() {
        contract::search_filters_by_source_host_profile_and_session(&MemoryHarness);
    }

    #[test]
    fn search_filters_by_the_time_window() {
        contract::search_filters_by_the_time_window(&MemoryHarness);
    }

    #[test]
    fn search_lists_newest_first_and_pages() {
        contract::search_lists_newest_first_and_pages(&MemoryHarness);
    }

    #[test]
    fn search_keeps_vaults_apart() {
        contract::search_keeps_vaults_apart(&MemoryHarness);
    }

    #[test]
    fn a_nul_in_the_raw_is_not_part_of_the_search_text() {
        contract::a_nul_in_the_raw_is_not_part_of_the_search_text(&MemoryHarness);
    }

    #[test]
    fn search_reads_a_raw_that_is_not_utf8_as_lossy_text() {
        contract::search_reads_a_raw_that_is_not_utf8_as_lossy_text(&MemoryHarness);
    }

    #[test]
    fn writers_at_once_and_a_reader_following_the_range_cursor() {
        contract::writers_at_once_and_a_reader_following_the_range_cursor(&MemoryHarness);
    }

    #[test]
    fn held_answers_what_put_stored_or_found_stored() {
        contract::held_answers_what_put_stored_or_found_stored(&MemoryHarness);
    }

    #[test]
    fn held_answers_nothing_that_was_never_put() {
        contract::held_answers_nothing_that_was_never_put(&MemoryHarness);
    }

    #[test]
    fn held_keeps_vaults_apart() {
        contract::held_keeps_vaults_apart(&MemoryHarness);
    }

    #[test]
    fn held_answers_a_set_of_the_most_identifiers() {
        contract::held_answers_a_set_of_the_most_identifiers(&MemoryHarness);
    }
}
