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
    Entry, EntryId, IngestSeq, RangeCursor, SearchCursor, SessionClues, SessionCursor,
    SessionFacts, SessionId, Source, TagName, Tags, TimeCursor, Timestamp, VaultId,
};

use super::derive;

/// A store that keeps every entry in memory and loses them with the process.
///
/// It passes the contract suite (`app::contract`), so it keeps the rules of the
/// storage port. It is the store of tests and of a command that needs no
/// persistence.
///
/// It derives the tags of every entry it stores with the rules of
/// [`derive`](mod@super::derive), and folds the facts of each session, under the
/// same lock as the entries. It holds derived tags only: nothing here adds a
/// tag, and the rules cannot change while the process runs, so nothing is ever
/// derived again. [`InMemoryStore::session_tags`] gives a session's tags, for a
/// session list made over this store.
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

/// The entries of one vault, with their tags and their sessions' facts.
#[derive(Default)]
struct Rows {
    /// In ingest order, which is the order they were pushed in.
    entries: Vec<StoredEntry>,
    /// The derived tags of each entry, at the entry's position in `entries`.
    tags: Vec<Tags>,
    /// The position in `entries` of each entry identifier.
    index: HashMap<EntryId, usize>,
    /// The facts and the set values of each session, by source and session.
    sessions: HashMap<(Source, SessionId), (SessionFacts, Tags)>,
}

impl Rows {
    /// The tags of every session of the vault, made once for a read.
    fn session_tags(&self) -> HashMap<(Source, SessionId), Tags> {
        self.sessions
            .iter()
            .map(|(key, (facts, values))| (key.clone(), facts.tags_with(values)))
            .collect()
    }
}

/// Whether the entry at `position` of `rows` matches the query, with the tags
/// of the sessions of the vault.
fn matches(
    rows: &Rows,
    sessions: &HashMap<(Source, SessionId), Tags>,
    position: usize,
    query: &SearchQuery,
) -> bool {
    let (Some(stored), Some(tags)) = (rows.entries.get(position), rows.tags.get(position)) else {
        return false;
    };
    let entry = stored.entry();
    let key = (entry.source(), entry.session().clone());
    let session: Vec<&Tags> = sessions.get(&key).into_iter().collect();
    query.matches(entry, &[tags], &session)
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
        let mut fresh: Vec<(StoredEntry, Tags, SessionClues)> = Vec::with_capacity(firsts.len());
        for entry in firsts {
            if held.is_some_and(|rows| rows.index.contains_key(&entry.entry_id())) {
                continue;
            }
            let ingest_seq = next_seq(last)?;
            last = ingest_seq.get();
            let derived = derive::derive(&entry);
            fresh.push((
                StoredEntry::new(entry, ingest_seq, ingested_at),
                derived.tags,
                derived.clues,
            ));
        }
        let outcome = plan.finish(
            fresh
                .iter()
                .map(|(stored, _, _)| (stored.entry().entry_id(), stored.ingest_seq())),
        )?;

        // Then apply, with operations that do not panic short of running out of
        // memory.
        state.last = last;
        let rows = state.vaults.entry(vault).or_default();
        for (stored, tags, clues) in fresh {
            let entry = stored.entry();
            let key = (entry.source(), entry.session().clone());
            let (facts, values) = rows.sessions.entry(key).or_default();
            facts.add(stored.position(), &clues);
            values.merge(&clues.values());
            rows.index.insert(entry.entry_id(), rows.entries.len());
            rows.entries.push(stored);
            rows.tags.push(tags);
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

    /// The derived tags of a session of `vault`, in their two parts: the
    /// single-valued tags made from its facts, and its many-valued tags (each
    /// path, each sub-agent stream). Both are empty for a session it does not
    /// hold.
    pub fn session_tags(
        &self,
        vault: VaultId,
        source: Source,
        session: &SessionId,
    ) -> (Tags, Tags) {
        let state = self.state();
        state
            .vaults
            .get(&vault)
            .and_then(|rows| rows.sessions.get(&(source, session.clone())))
            .map_or_else(
                || (Tags::new(), Tags::new()),
                |(facts, values)| {
                    let subagents = values.values(&TagName::SUBAGENT).count();
                    let count = u64::try_from(subagents).map_or(u64::MAX, |count| count);
                    (facts.tags(count), values.clone())
                },
            )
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
        let sessions = rows.session_tags();
        let found = (0..end)
            .rev()
            .filter(|&position| matches(rows, &sessions, position, query))
            .filter_map(|position| rows.entries.get(position))
            .take(over_fetch(limit))
            .cloned()
            .collect();
        Page::from_overfetch(found, limit)
    }

    fn time_page(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Page<TimeCursor> {
        let state = self.state();
        let Some(rows) = state.vaults.get(&vault) else {
            return Page::from_overfetch(Vec::new(), limit);
        };
        let sessions = rows.session_tags();
        let mut matching: Vec<(&StoredEntry, TimeCursor)> = (0..rows.entries.len())
            .filter(|&position| matches(rows, &sessions, position, query))
            .filter_map(|position| rows.entries.get(position))
            .map(|stored| (stored, stored.time_cursor()))
            .filter(|(_, cursor)| before.is_none_or(|before| *cursor < before))
            .collect();
        // Newest first: the cursor's order, reversed.
        matching.sort_by_key(|matched| std::cmp::Reverse(matched.1));
        let found = matching
            .into_iter()
            .take(over_fetch(limit))
            .map(|(stored, _)| stored.clone())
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

    async fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        Ok(self.time_page(vault, query, limit, before))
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
    fn search_keeps_to_the_tags_of_an_entry() {
        contract::search_keeps_to_the_tags_of_an_entry(&MemoryHarness);
    }

    #[test]
    fn search_keeps_to_the_tags_of_a_session() {
        contract::search_keeps_to_the_tags_of_a_session(&MemoryHarness);
    }

    #[test]
    fn search_finds_by_tags_without_a_text() {
        contract::search_finds_by_tags_without_a_text(&MemoryHarness);
    }

    #[test]
    fn search_by_time_lists_by_effective_time_and_pages() {
        contract::search_by_time_lists_by_effective_time_and_pages(&MemoryHarness);
    }

    #[test]
    fn the_tags_of_a_session_are_given_for_a_session_list() {
        let (store, [vault, _]) = MemoryHarness.fresh();
        let session = crate::domain::SessionId::new("s1").unwrap();
        assert!(
            store
                .session_tags(vault, Source::ClaudeCode, &session)
                .0
                .is_empty()
        );
        let line = br#"{"type":"user","cwd":"/work","message":{"role":"user","content":"hi"}}"#;
        let entry = Entry::new(crate::domain::EntryParts {
            schema_version: crate::domain::SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: crate::domain::Host::new("h").unwrap(),
            profile: None,
            session: session.clone(),
            parent_session: None,
            stream: crate::domain::StreamId::new("main").unwrap(),
            slot: crate::domain::SlotId::new("line:1").unwrap(),
            seq: crate::domain::Sequence::new(1),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: Timestamp::from_unix_micros(0).unwrap(),
            raw: crate::domain::Raw::new(line.to_vec()).unwrap(),
        });
        contract::block_on_ready(store.put_batch(vault, vec![entry])).unwrap();
        let tags: Vec<String> = store
            .session_tags(vault, Source::ClaudeCode, &session)
            .0
            .pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(tags, ["directory=/work", "subagents=0", "title=hi"]);
        assert!(
            store
                .session_tags(vault, Source::ClaudeCode, &session)
                .1
                .is_empty(),
            "the session touched no path and has no sub-agent"
        );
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
