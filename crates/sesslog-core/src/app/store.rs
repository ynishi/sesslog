//! The storage port and the values that cross it.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::future::Future;
use std::marker::PhantomData;
use std::num::NonZeroU32;

use crate::domain::{
    DomainError, EntryId, Envelope, IngestSeq, RangeCursor, SessionCursor, SessionKey, Source,
    StreamKey, Timestamp, VaultId,
};

/// The storage port: four operations over the entries of a vault.
///
/// Every operation names the vault, so one store serves many vaults and an
/// entry of one is never seen through another. The module doc of
/// [`crate::app`] states what a store keeps. A store is shared between tasks,
/// hence `Send + Sync`, and each operation is a future that can move between
/// threads.
///
/// The operations are declared with a return type of `impl Future + Send`
/// rather than `async fn`, so that the `Send` bound is part of the port: a
/// generic caller can spawn the future without knowing the store.
pub trait Store: Send + Sync {
    /// Stores the entries of `batch` that are not stored yet, and says for
    /// every entry of the batch what became of it.
    ///
    /// A store builds the answer with [`PutPlan`], which decides the part that
    /// does not depend on the backend.
    fn put_batch(
        &self,
        vault: VaultId,
        batch: Vec<Envelope>,
    ) -> impl Future<Output = Result<PutOutcome, StoreError>> + Send;

    /// The entry with this identifier, or `None` when the vault holds none.
    fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> impl Future<Output = Result<Option<StoredEntry>, StoreError>> + Send;

    /// The entries of one session, in the order of [`SessionCursor`], after
    /// `after` when given, at most `limit` of them.
    fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<Page<SessionCursor>, StoreError>> + Send;

    /// The entries that match `filter`, in arrival order, after `after` when
    /// given, at most `limit` of them.
    fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<Page<RangeCursor>, StoreError>> + Send;
}

/// An entry as a store returns it: the envelope with what the store gave it
/// when it arrived.
///
/// The ingest sequence and the time of ingest are the store's values, so they
/// are given here at the port and an envelope does not carry them. This type is
/// also the one place a cursor is made from an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    envelope: Envelope,
    ingest_seq: IngestSeq,
    ingested_at: Timestamp,
}

impl StoredEntry {
    /// Joins an envelope with the sequence and the time the store gave it. It
    /// cannot fail: each part is a checked type and no rule spans them.
    pub fn new(envelope: Envelope, ingest_seq: IngestSeq, ingested_at: Timestamp) -> Self {
        Self {
            envelope,
            ingest_seq,
            ingested_at,
        }
    }

    /// The envelope, borrowed.
    pub fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// The number the store gave the entry when it arrived.
    pub fn ingest_seq(&self) -> IngestSeq {
        self.ingest_seq
    }

    /// When the store took the entry in.
    pub fn ingested_at(&self) -> Timestamp {
        self.ingested_at
    }

    /// Takes the envelope out, for a caller that keeps only that.
    pub fn into_envelope(self) -> Envelope {
        self.envelope
    }

    /// The position of this entry in a session scan: the cursor a scan that
    /// resumes after it starts from.
    pub fn session_cursor(&self) -> SessionCursor {
        SessionCursor::new(
            self.envelope.stream_key(),
            self.envelope.seq(),
            self.ingest_seq,
        )
    }

    /// The position of this entry in a range scan: the cursor a scan that
    /// resumes after it starts from.
    pub fn range_cursor(&self) -> RangeCursor {
        RangeCursor::new(self.ingest_seq)
    }
}

/// What became of one entry of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutResult {
    /// The store took the entry in now, and gave it this ingest sequence.
    Stored(IngestSeq),
    /// The store did not take the entry in, for this reason.
    Skipped(Skip),
}

/// Why an entry of a batch was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The vault already held an entry with this identifier.
    AlreadyStored,
    /// An earlier entry of the same batch has this identifier.
    RepeatedInBatch,
}

/// The result of one entry of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Put {
    /// The identifier of the entry, as it stood in the batch.
    pub entry_id: EntryId,
    /// What became of it.
    pub result: PutResult,
}

/// What a `put_batch` did: one [`Put`] for every entry of the batch, in batch
/// order.
///
/// It has no public constructor. A store gets one from [`PutPlan::finish`], so
/// that "one result per entry, in batch order" holds for every store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutOutcome {
    puts: Vec<Put>,
}

impl PutOutcome {
    /// The result of every entry of the batch, in batch order.
    pub fn puts(&self) -> &[Put] {
        &self.puts
    }

    /// The identifiers of the entries stored now, in batch order.
    pub fn stored(&self) -> Vec<EntryId> {
        self.puts
            .iter()
            .filter_map(|put| match put.result {
                PutResult::Stored(_) => Some(put.entry_id),
                PutResult::Skipped(_) => None,
            })
            .collect()
    }

    /// The entries not stored, in batch order, each with the reason.
    pub fn skipped(&self) -> Vec<(EntryId, Skip)> {
        self.puts
            .iter()
            .filter_map(|put| match put.result {
                PutResult::Stored(_) => None,
                PutResult::Skipped(skip) => Some((put.entry_id, skip)),
            })
            .collect()
    }
}

/// Where an entry of a batch stands in the batch.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// The first entry of the batch with this identifier.
    First(EntryId),
    /// A later entry of the batch with an identifier seen before.
    Repeat(EntryId),
}

/// The part of a `put_batch` that does not depend on the backend.
///
/// A batch may name one identifier twice. [`PutPlan::from_batch`] decides that
/// once, for every store: the first entry of each identifier goes to the store,
/// and a later one is `RepeatedInBatch`. The store then says which of the first
/// entries it stored now, and [`PutPlan::finish`] puts the answer into batch
/// order. A database store passes the rows its insert returned.
///
/// A store does not compare a skipped envelope with the one it holds. The
/// entry identifier is a keyed hash of the content, so a different envelope
/// under a stored identifier is misuse or a collision, and finding it would
/// mean reading every stored envelope back on every put. The stored envelope
/// stays as it was.
#[derive(Debug)]
pub struct PutPlan {
    slots: Vec<Slot>,
    firsts: HashSet<EntryId>,
}

impl PutPlan {
    /// Splits a batch into the plan and the entries to store: the first entry
    /// of each identifier, in the order they first occur, moved out of the
    /// batch without a copy.
    pub fn from_batch(batch: Vec<Envelope>) -> (PutPlan, Vec<Envelope>) {
        let mut slots = Vec::with_capacity(batch.len());
        let mut firsts = HashSet::with_capacity(batch.len());
        let mut to_store = Vec::with_capacity(batch.len());
        for envelope in batch {
            let id = envelope.entry_id();
            if firsts.insert(id) {
                slots.push(Slot::First(id));
                to_store.push(envelope);
            } else {
                slots.push(Slot::Repeat(id));
            }
        }
        (PutPlan { slots, firsts }, to_store)
    }

    /// Builds the outcome from the entries the store stored now, each with the
    /// ingest sequence it gave: a first entry in `stored` is `Stored`, one not
    /// in it is `AlreadyStored`.
    ///
    /// An identifier in `stored` that is not a first entry of the plan, or one
    /// given twice, is a fault of the store and is refused as
    /// [`StoreError::Backend`] naming it, so that the fault shows instead of
    /// being dropped.
    pub fn finish(
        self,
        stored: impl IntoIterator<Item = (EntryId, IngestSeq)>,
    ) -> Result<PutOutcome, StoreError> {
        let mut seqs: HashMap<EntryId, IngestSeq> = HashMap::new();
        for (id, seq) in stored {
            if !self.firsts.contains(&id) {
                return Err(store_fault(format!(
                    "reported {id:?} as stored, which is not a first entry of the batch"
                )));
            }
            if seqs.insert(id, seq).is_some() {
                return Err(store_fault(format!("reported {id:?} as stored twice")));
            }
        }
        let puts = self
            .slots
            .into_iter()
            .map(|slot| match slot {
                Slot::First(entry_id) => Put {
                    entry_id,
                    result: seqs
                        .get(&entry_id)
                        .map_or(PutResult::Skipped(Skip::AlreadyStored), |&seq| {
                            PutResult::Stored(seq)
                        }),
                },
                Slot::Repeat(entry_id) => Put {
                    entry_id,
                    result: PutResult::Skipped(Skip::RepeatedInBatch),
                },
            })
            .collect();
        Ok(PutOutcome { puts })
    }
}

/// A store broke the rules of the port: the answer it gave cannot be right.
fn store_fault(message: String) -> StoreError {
    StoreError::Backend(format!("the store {message}").into())
}

/// The cursor of an entry, by the kind of scan.
///
/// Sealed: only the cursors of the domain can be a page's cursor, and each is
/// made by [`StoredEntry`], the one place that does.
mod sealed {
    use super::StoredEntry;
    use crate::domain::{RangeCursor, SessionCursor};

    pub trait PageCursor: Sized {
        fn of(entry: &StoredEntry) -> Self;
    }

    impl PageCursor for SessionCursor {
        fn of(entry: &StoredEntry) -> Self {
            entry.session_cursor()
        }
    }

    impl PageCursor for RangeCursor {
        fn of(entry: &StoredEntry) -> Self {
            entry.range_cursor()
        }
    }
}

/// Keeps the first `limit` of `rows` and says whether more follow: the one
/// statement of the overfetch rule of a page.
///
/// A reader that pages reads up to `limit + 1` rows, and the extra row is
/// there only to show that the page is not the last. More follow if and only if
/// `rows` held more than `limit`; the extra row is dropped, not returned.
/// [`Page::from_overfetch`] is the page of entries over this rule, and any page
/// of another row type takes its rows and its flag from here, so the rule is
/// written once.
pub fn split_overfetch<T>(mut rows: Vec<T>, limit: NonZeroU32) -> (Vec<T>, bool) {
    // arch-lint: allow(no-silent-result-drop) reason="a limit that does not fit a usize is more than any vector holds, so the largest usize keeps every row"
    let keep = usize::try_from(limit.get()).unwrap_or(usize::MAX);
    let more = rows.len() > keep;
    rows.truncate(keep);
    (rows, more)
}

/// One page of a scan: at most `limit` entries, and whether more follow.
///
/// A store does not say whether the scan goes on. It reads up to `limit + 1`
/// matching entries in scan order and passes them to
/// [`Page::from_overfetch`], which keeps the first `limit` and continues if and
/// only if it was given more than `limit` ([`split_overfetch`]). So `next` is
/// `Some` exactly when more matching entries follow the last one at the time of
/// the call.
///
/// `C` is the cursor of the scan: [`SessionCursor`] or [`RangeCursor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<C> {
    entries: Vec<StoredEntry>,
    more: bool,
    cursor: PhantomData<fn() -> C>,
}

impl<C: sealed::PageCursor> Page<C> {
    /// Builds a page from up to `limit + 1` matching entries in scan order.
    pub fn from_overfetch(rows: Vec<StoredEntry>, limit: NonZeroU32) -> Self {
        let (entries, more) = split_overfetch(rows, limit);
        Self {
            entries,
            more,
            cursor: PhantomData,
        }
    }

    /// The entries of the page, in scan order.
    pub fn entries(&self) -> &[StoredEntry] {
        &self.entries
    }

    /// Takes the entries out.
    pub fn into_entries(self) -> Vec<StoredEntry> {
        self.entries
    }

    /// The cursor to scan the next page with: the cursor of the last entry when
    /// more entries follow, and `None` when the scan has reached its end.
    pub fn next(&self) -> Option<C> {
        if self.more { self.last() } else { None }
    }

    /// The cursor of the last entry of the page, whether or not more follow.
    /// It is `None` only for an empty page.
    pub fn last(&self) -> Option<C> {
        self.entries.last().map(C::of)
    }

    /// Where a follower resumes after this page: the cursor of its last entry,
    /// or `previous`, the cursor the page was read after, when the page is
    /// empty. A follower of a range carries `page.resume_after(cursor)` from
    /// one read to the next and never builds a cursor itself.
    pub fn resume_after(&self, previous: Option<C>) -> Option<C> {
        self.last().or(previous)
    }
}

/// Which session a session scan reads, and optionally which of its streams.
///
/// Every field is a checked type and no rule spans them, so the fields are
/// public.
///
/// [`SessionScan::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionScan {
    /// The harness the session came from.
    pub source: Source,
    /// The blind key of the session.
    pub session_key: SessionKey,
    /// Restricts the scan to one stream of the session; `None` reads them all.
    pub stream_key: Option<StreamKey>,
}

impl SessionScan {
    /// Whether the envelope is in the scan: it has the source and the session
    /// key of the scan, and the stream key too when the scan names one.
    pub fn matches(&self, envelope: &Envelope) -> bool {
        envelope.source() == self.source
            && envelope.session_key() == self.session_key
            && self
                .stream_key
                .is_none_or(|stream_key| stream_key == envelope.stream_key())
    }
}

/// A half-open window of time was empty or reversed.
///
/// `since` is the first time the window holds and `until` the first time it no
/// longer holds, so `since` must be before `until`. Pass the two the right way
/// round, or leave one out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the window {since:?} until {until:?} holds no time: since must be before until")]
pub struct EmptyWindow {
    /// The start that was given, which the window holds.
    pub since: Timestamp,
    /// The end that was given, which the window does not hold.
    pub until: Timestamp,
}

/// Which entries a range scan returns.
///
/// An entry matches when its source is the one given (if any) and its
/// [effective time](Envelope::effective_time) is in the window `since` (held)
/// to `until` (not held), either bound being optional. The default filter
/// matches every entry. A window that holds no time cannot be built, so a scan
/// is never given one.
///
/// [`RangeFilter::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RangeFilter {
    source: Option<Source>,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
}

impl RangeFilter {
    /// Builds a filter. When both times are given and `since` is not before
    /// `until`, the window holds no time and is refused as [`EmptyWindow`].
    pub fn new(
        source: Option<Source>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> Result<Self, EmptyWindow> {
        match (since, until) {
            (Some(since), Some(until)) if since >= until => Err(EmptyWindow { since, until }),
            _ => Ok(Self {
                source,
                since,
                until,
            }),
        }
    }

    /// The source entries must come from, or `None` for any.
    pub fn source(&self) -> Option<Source> {
        self.source
    }

    /// The first time the window holds, or `None` for no lower bound.
    pub fn since(&self) -> Option<Timestamp> {
        self.since
    }

    /// The first time the window does not hold, or `None` for no upper bound.
    pub fn until(&self) -> Option<Timestamp> {
        self.until
    }

    /// Whether the envelope is in the filter.
    pub fn matches(&self, envelope: &Envelope) -> bool {
        let time = envelope.effective_time();
        self.source.is_none_or(|source| source == envelope.source())
            && self.since.is_none_or(|since| time >= since)
            && self.until.is_none_or(|until| time < until)
    }
}

/// A store could not do what it was asked.
///
/// The module doc of [`crate::app`] says what to do for each variant. There is
/// no variant for "not found", which is an `Option`, or for "already stored",
/// which is a [`Skip`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The backend failed or could not be reached, or it answered against the
    /// rules of the port.
    #[error("the store backend failed")]
    Backend(#[source] Box<dyn Error + Send + Sync>),
    /// A stored value does not read back as a domain value.
    #[error("a stored value is not a domain value")]
    Corrupt(#[source] DomainError),
    /// The store has no ingest sequence left to give.
    #[error("the store has no ingest sequence left")]
    SequenceExhausted,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        Cipher, Ciphertext, Codec, EnvelopeParts, KeyGeneration, Nonce, RawSize, SchemaVersion,
        Sequence, SlotKey,
    };

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; 32])
    }

    fn ingest(n: i64) -> IngestSeq {
        IngestSeq::new(n).unwrap()
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn limit(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    /// An envelope with identifier `n`, sequence `n`, no event time and
    /// observed at time 0.
    fn envelope(n: u8) -> Envelope {
        Envelope::new(EnvelopeParts {
            entry_id: id(n),
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            session_key: SessionKey::from_array([1; 16]),
            stream_key: StreamKey::from_array([2; 16]),
            slot_key: SlotKey::from_array([3; 16]),
            seq: Sequence::new(i64::from(n)),
            event_time: None,
            observed_at: time(0),
            codec: Codec::None,
            cipher: Cipher::XChaCha20Poly1305,
            key_generation: KeyGeneration::new(NonZeroU32::MIN),
            nonce: Nonce::from_array([0; 24]),
            raw_size: RawSize::try_from(0_i64).unwrap(),
            ciphertext: Ciphertext::new(Vec::new()),
        })
    }

    /// An envelope of `source` whose times are the given microseconds.
    fn envelope_at(source: Source, event: Option<i64>, observed: i64) -> Envelope {
        let mut parts = envelope(1).into_parts();
        parts.source = source;
        parts.event_time = event.map(time);
        parts.observed_at = time(observed);
        Envelope::new(parts)
    }

    fn stored(n: u8) -> StoredEntry {
        StoredEntry::new(envelope(n), ingest(i64::from(n)), time(0))
    }

    fn is_backend_fault(error: &StoreError, words: &str) -> bool {
        matches!(error, StoreError::Backend(cause) if cause.to_string().contains(words))
    }

    #[test]
    fn stored_entry_makes_its_cursors() {
        let entry = stored(5);
        assert_eq!(entry.range_cursor(), RangeCursor::new(ingest(5)));
        assert_eq!(
            entry.session_cursor(),
            SessionCursor::new(StreamKey::from_array([2; 16]), Sequence::new(5), ingest(5))
        );
        assert_eq!(entry.ingested_at(), time(0));
        assert_eq!(entry.into_envelope(), envelope(5));
    }

    #[test]
    fn plan_hands_back_the_first_entry_of_each_identifier() {
        let batch = vec![envelope(1), envelope(2), envelope(1), envelope(3)];
        let (_plan, to_store) = PutPlan::from_batch(batch);
        let ids: Vec<EntryId> = to_store.iter().map(Envelope::entry_id).collect();
        assert_eq!(ids, [id(1), id(2), id(3)]);
    }

    #[test]
    fn finish_answers_one_put_per_entry_in_batch_order() {
        // Batch order 1, 2, 1, 3, 2. The store stored 2 and 3 now; 1 was there.
        let batch = vec![
            envelope(1),
            envelope(2),
            envelope(1),
            envelope(3),
            envelope(2),
        ];
        let (plan, _) = PutPlan::from_batch(batch);
        let outcome = plan
            .finish([(id(3), ingest(8)), (id(2), ingest(7))])
            .unwrap();
        assert_eq!(
            outcome.puts(),
            [
                Put {
                    entry_id: id(1),
                    result: PutResult::Skipped(Skip::AlreadyStored)
                },
                Put {
                    entry_id: id(2),
                    result: PutResult::Stored(ingest(7))
                },
                Put {
                    entry_id: id(1),
                    result: PutResult::Skipped(Skip::RepeatedInBatch)
                },
                Put {
                    entry_id: id(3),
                    result: PutResult::Stored(ingest(8))
                },
                Put {
                    entry_id: id(2),
                    result: PutResult::Skipped(Skip::RepeatedInBatch)
                },
            ]
        );
        assert_eq!(outcome.stored(), [id(2), id(3)]);
        assert_eq!(
            outcome.skipped(),
            [
                (id(1), Skip::AlreadyStored),
                (id(1), Skip::RepeatedInBatch),
                (id(2), Skip::RepeatedInBatch),
            ]
        );
    }

    #[test]
    fn finish_of_an_empty_batch_is_an_empty_outcome() {
        let (plan, to_store) = PutPlan::from_batch(Vec::new());
        assert!(to_store.is_empty());
        let outcome = plan.finish([]).unwrap();
        assert!(outcome.puts().is_empty());
        assert!(outcome.stored().is_empty());
        assert!(outcome.skipped().is_empty());
    }

    #[test]
    fn finish_refuses_an_identifier_it_did_not_expect() {
        let (plan, _) = PutPlan::from_batch(vec![envelope(1), envelope(1)]);
        let error = plan.finish([(id(9), ingest(1))]).unwrap_err();
        assert!(
            is_backend_fault(&error, "not a first entry"),
            "got {error:?}"
        );
    }

    #[test]
    fn finish_refuses_an_identifier_given_twice() {
        let (plan, _) = PutPlan::from_batch(vec![envelope(1)]);
        let error = plan
            .finish([(id(1), ingest(1)), (id(1), ingest(2))])
            .unwrap_err();
        assert!(is_backend_fault(&error, "twice"), "got {error:?}");
    }

    #[test]
    fn split_overfetch_keeps_limit_rows_and_says_more_only_when_given_more() {
        assert_eq!(
            split_overfetch(vec![1, 2, 3, 4], limit(3)),
            (vec![1, 2, 3], true)
        );
        assert_eq!(
            split_overfetch(vec![1, 2, 3], limit(3)),
            (vec![1, 2, 3], false)
        );
        assert_eq!(split_overfetch(vec![1, 2], limit(3)), (vec![1, 2], false));
        assert_eq!(
            split_overfetch(Vec::<u8>::new(), limit(3)),
            (Vec::new(), false)
        );
    }

    #[test]
    fn split_overfetch_with_the_largest_limit_keeps_every_row() {
        let rows = vec![1, 2, 3];
        assert_eq!(
            split_overfetch(rows.clone(), NonZeroU32::MAX),
            (rows, false)
        );
    }

    #[test]
    fn page_keeps_limit_entries_and_continues_when_given_more() {
        let rows = vec![stored(1), stored(2), stored(3), stored(4)];
        let page = Page::<RangeCursor>::from_overfetch(rows, limit(3));
        assert_eq!(page.entries().len(), 3);
        assert_eq!(page.last(), Some(RangeCursor::new(ingest(3))));
        assert_eq!(page.next(), Some(RangeCursor::new(ingest(3))));
        assert_eq!(page.into_entries().len(), 3);
    }

    #[test]
    fn page_of_exactly_limit_entries_does_not_continue() {
        let rows = vec![stored(1), stored(2), stored(3)];
        let page = Page::<RangeCursor>::from_overfetch(rows, limit(3));
        assert_eq!(page.entries().len(), 3);
        assert_eq!(page.next(), None);
        assert_eq!(page.last(), Some(RangeCursor::new(ingest(3))));
    }

    #[test]
    fn page_of_fewer_entries_does_not_continue() {
        let page = Page::<RangeCursor>::from_overfetch(vec![stored(1)], limit(3));
        assert_eq!(page.next(), None);
        assert_eq!(page.last(), Some(RangeCursor::new(ingest(1))));
    }

    #[test]
    fn session_page_derives_session_cursors() {
        let page = Page::<SessionCursor>::from_overfetch(vec![stored(1), stored(2)], limit(1));
        let expected =
            SessionCursor::new(StreamKey::from_array([2; 16]), Sequence::new(1), ingest(1));
        assert_eq!(page.next(), Some(expected));
        assert_eq!(page.last(), Some(expected));
    }

    #[test]
    fn empty_page_has_no_cursor_and_resumes_after_the_previous() {
        let page = Page::<RangeCursor>::from_overfetch(Vec::new(), limit(3));
        assert!(page.entries().is_empty());
        assert_eq!(page.next(), None);
        assert_eq!(page.last(), None);
        let previous = RangeCursor::new(ingest(9));
        assert_eq!(page.resume_after(Some(previous)), Some(previous));
        assert_eq!(page.resume_after(None), None);
    }

    #[test]
    fn resume_after_prefers_the_last_entry_of_the_page() {
        let page = Page::<RangeCursor>::from_overfetch(vec![stored(4), stored(5)], limit(5));
        let previous = RangeCursor::new(ingest(1));
        assert_eq!(
            page.resume_after(Some(previous)),
            Some(RangeCursor::new(ingest(5)))
        );
        assert_eq!(page.resume_after(None), Some(RangeCursor::new(ingest(5))));
    }

    /// An envelope of `source` in the session `session` and the stream `stream`
    /// (each a byte repeated).
    fn envelope_in(source: Source, session: u8, stream: u8) -> Envelope {
        let mut parts = envelope(1).into_parts();
        parts.source = source;
        parts.session_key = SessionKey::from_array([session; 16]);
        parts.stream_key = StreamKey::from_array([stream; 16]);
        Envelope::new(parts)
    }

    fn session_scan(source: Source, session: u8, stream: Option<u8>) -> SessionScan {
        SessionScan {
            source,
            session_key: SessionKey::from_array([session; 16]),
            stream_key: stream.map(|stream| StreamKey::from_array([stream; 16])),
        }
    }

    #[test]
    fn scan_without_a_stream_matches_every_stream_of_its_session() {
        let scan = session_scan(Source::ClaudeCode, 1, None);
        assert!(scan.matches(&envelope_in(Source::ClaudeCode, 1, 2)));
        assert!(scan.matches(&envelope_in(Source::ClaudeCode, 1, 3)));
    }

    #[test]
    fn scan_with_a_stream_matches_that_stream_only() {
        let scan = session_scan(Source::ClaudeCode, 1, Some(2));
        assert!(scan.matches(&envelope_in(Source::ClaudeCode, 1, 2)));
        assert!(!scan.matches(&envelope_in(Source::ClaudeCode, 1, 3)));
    }

    #[test]
    fn scan_matches_its_session_and_its_source_only() {
        let scan = session_scan(Source::ClaudeCode, 1, None);
        assert!(!scan.matches(&envelope_in(Source::ClaudeCode, 9, 2)));
        assert!(!scan.matches(&envelope_in(Source::OpenCode, 1, 2)));
        // A matching stream does not make up for another session.
        let with_stream = session_scan(Source::ClaudeCode, 1, Some(2));
        assert!(!with_stream.matches(&envelope_in(Source::ClaudeCode, 9, 2)));
    }

    #[test]
    fn filter_new_refuses_a_window_that_holds_no_time() {
        let (a, b) = (time(10), time(20));
        assert_eq!(
            RangeFilter::new(None, Some(a), Some(a)),
            Err(EmptyWindow { since: a, until: a })
        );
        assert_eq!(
            RangeFilter::new(None, Some(b), Some(a)),
            Err(EmptyWindow { since: b, until: a })
        );
        assert!(RangeFilter::new(None, Some(a), Some(b)).is_ok());
    }

    #[test]
    fn filter_new_accepts_one_bound_or_none_and_returns_what_it_was_given() {
        let t = time(10);
        let only_since = RangeFilter::new(None, Some(t), None).unwrap();
        assert_eq!(only_since.since(), Some(t));
        assert_eq!(only_since.until(), None);
        let only_until = RangeFilter::new(Some(Source::OpenCode), None, Some(t)).unwrap();
        assert_eq!(only_until.source(), Some(Source::OpenCode));
        assert_eq!(only_until.since(), None);
        assert_eq!(only_until.until(), Some(t));
        assert_eq!(
            RangeFilter::new(None, None, None),
            Ok(RangeFilter::default())
        );
    }

    #[test]
    fn default_filter_matches_everything() {
        let filter = RangeFilter::default();
        assert!(filter.matches(&envelope_at(Source::ClaudeCode, None, -1_000)));
        assert!(filter.matches(&envelope_at(Source::OpenCode, Some(5), 0)));
    }

    #[test]
    fn filter_holds_since_and_not_until() {
        let filter = RangeFilter::new(None, Some(time(100)), Some(time(200))).unwrap();
        let at = |event: i64| filter.matches(&envelope_at(Source::ClaudeCode, Some(event), 0));
        assert!(!at(99));
        assert!(at(100));
        assert!(at(199));
        assert!(!at(200));
    }

    #[test]
    fn filter_uses_the_observed_time_only_without_an_event_time() {
        let filter = RangeFilter::new(None, Some(time(100)), Some(time(200))).unwrap();
        // No event time: the observed time decides.
        assert!(filter.matches(&envelope_at(Source::ClaudeCode, None, 150)));
        assert!(!filter.matches(&envelope_at(Source::ClaudeCode, None, 250)));
        // An event time: it decides, whatever the observed time says.
        assert!(!filter.matches(&envelope_at(Source::ClaudeCode, Some(50), 150)));
        assert!(filter.matches(&envelope_at(Source::ClaudeCode, Some(150), 250)));
    }

    #[test]
    fn filter_by_source_keeps_that_source_only() {
        let filter = RangeFilter::new(Some(Source::OpenCode), None, None).unwrap();
        assert!(filter.matches(&envelope_at(Source::OpenCode, None, 0)));
        assert!(!filter.matches(&envelope_at(Source::ClaudeCode, None, 0)));
    }
}
