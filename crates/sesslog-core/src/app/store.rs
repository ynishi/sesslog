//! The storage port and the values that cross it.

use std::error::Error;
use std::future::Future;
use std::marker::PhantomData;
use std::num::NonZeroU32;

use crate::domain::{
    DomainError, Entry, EntryId, IngestSeq, Position, RangeCursor, SearchCursor, SessionCursor,
    TimeCursor, Timestamp, VaultId,
};

use super::held::{EntryIdSet, Holding};
use super::put::PutOutcome;
use super::query::{RangeFilter, SearchQuery, SessionScan};

/// The storage port: seven operations over the entries of a vault.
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
    /// A store builds the answer with [`PutPlan`](super::PutPlan), which
    /// decides the part that does not depend on the backend.
    fn put_batch(
        &self,
        vault: VaultId,
        batch: Vec<Entry>,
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

    /// The entries that match `query` (see [`SearchQuery::matches`]), newest
    /// first, that is by ingest sequence descending, those that arrived before
    /// `before` when given, at most `limit` of them.
    fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> impl Future<Output = Result<Page<SearchCursor>, StoreError>> + Send;

    /// Which identifiers of `ids` the vault holds, from what is committed, with
    /// no other effect. A store builds the answer with
    /// [`Holding::from_rows`], so it names nothing it was not asked; the module
    /// `held` says how a caller uses it.
    fn held(
        &self,
        vault: VaultId,
        ids: &EntryIdSet,
    ) -> impl Future<Output = Result<Holding, StoreError>> + Send;

    /// The entries that match `query`, as [`Store::search`] finds them, newest
    /// first by time: by effective time descending, then by ingest sequence
    /// descending; those placed before `before` when given, at most `limit` of
    /// them.
    fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> impl Future<Output = Result<Page<TimeCursor>, StoreError>> + Send;
}

/// An entry as a store returns it: the entry with what the store gave it when
/// it arrived.
///
/// The ingest sequence and the time of ingest are the store's values, so they
/// are given here at the port and an entry does not carry them. This type is
/// also the one place a cursor is made from an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    entry: Entry,
    ingest_seq: IngestSeq,
    ingested_at: Timestamp,
}

impl StoredEntry {
    /// Joins an entry with the sequence and the time the store gave it. It
    /// cannot fail: each part is a checked type and no rule spans them.
    pub fn new(entry: Entry, ingest_seq: IngestSeq, ingested_at: Timestamp) -> Self {
        Self {
            entry,
            ingest_seq,
            ingested_at,
        }
    }

    /// The entry, borrowed.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// The number the store gave the entry when it arrived.
    pub fn ingest_seq(&self) -> IngestSeq {
        self.ingest_seq
    }

    /// When the store took the entry in.
    pub fn ingested_at(&self) -> Timestamp {
        self.ingested_at
    }

    /// Takes the entry out, for a caller that keeps only that.
    pub fn into_entry(self) -> Entry {
        self.entry
    }

    /// The position of this entry in a session scan: the cursor a scan that
    /// resumes after it starts from.
    pub fn session_cursor(&self) -> SessionCursor {
        SessionCursor::new(
            self.entry.stream().clone(),
            self.entry.seq(),
            self.ingest_seq,
        )
    }

    /// The position of this entry in a range scan: the cursor a scan that
    /// resumes after it starts from.
    pub fn range_cursor(&self) -> RangeCursor {
        RangeCursor::new(self.ingest_seq)
    }

    /// The position of this entry in a search: the cursor a search that
    /// resumes after it, towards the entries that arrived before, starts from.
    pub fn search_cursor(&self) -> SearchCursor {
        SearchCursor::new(self.ingest_seq)
    }

    /// The position of this entry in a search by time: its effective time and
    /// its ingest sequence, the cursor a search that resumes after it, towards
    /// the entries placed before, starts from.
    pub fn time_cursor(&self) -> TimeCursor {
        TimeCursor::new(self.entry.effective_time(), self.ingest_seq)
    }

    /// Where the entry is placed among the entries of its session: the same
    /// effective time and ingest sequence, as the fold of a session's facts
    /// takes them.
    pub fn position(&self) -> Position {
        Position::new(self.entry.effective_time(), self.ingest_seq)
    }
}

/// The cursor of an entry, by the kind of read.
///
/// Sealed: only the cursors of the domain can be a page's cursor, and each is
/// made by [`StoredEntry`], the one place that does.
mod sealed {
    use super::StoredEntry;
    use crate::domain::{RangeCursor, SearchCursor, SessionCursor, TimeCursor};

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

    impl PageCursor for SearchCursor {
        fn of(entry: &StoredEntry) -> Self {
            entry.search_cursor()
        }
    }

    impl PageCursor for TimeCursor {
        fn of(entry: &StoredEntry) -> Self {
            entry.time_cursor()
        }
    }
}

/// The bound a page's cursor type is held to, named for the contract suite,
/// which pages through any of the three reads with one function.
#[cfg(any(test, feature = "contract"))]
pub(super) use sealed::PageCursor;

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

/// One page of a scan or a search: at most `limit` entries, and whether more
/// follow.
///
/// A store does not say whether the read goes on. It reads up to `limit + 1`
/// matching entries in the order of the read and passes them to
/// [`Page::from_overfetch`], which keeps the first `limit` and continues if and
/// only if it was given more than `limit` ([`split_overfetch`]). So `next` is
/// `Some` exactly when more matching entries follow the last one at the time of
/// the call.
///
/// `C` is the cursor of the read: [`SessionCursor`], [`RangeCursor`],
/// [`SearchCursor`] or [`TimeCursor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<C> {
    entries: Vec<StoredEntry>,
    more: bool,
    cursor: PhantomData<fn() -> C>,
}

impl<C: sealed::PageCursor> Page<C> {
    /// Builds a page from up to `limit + 1` matching entries in the order of
    /// the read.
    pub fn from_overfetch(rows: Vec<StoredEntry>, limit: NonZeroU32) -> Self {
        let (entries, more) = split_overfetch(rows, limit);
        Self {
            entries,
            more,
            cursor: PhantomData,
        }
    }

    /// The entries of the page, in the order of the read.
    pub fn entries(&self) -> &[StoredEntry] {
        &self.entries
    }

    /// Takes the entries out.
    pub fn into_entries(self) -> Vec<StoredEntry> {
        self.entries
    }

    /// The cursor to read the next page with: the cursor of the last entry when
    /// more entries follow, and `None` when the read has reached its end.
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

/// A store could not do what it was asked.
///
/// The module doc of [`crate::app`] says what to do for each variant. There is
/// no variant for "not found", which is an `Option`, or for "already stored",
/// which is a [`Skip`](super::Skip).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The backend failed or could not be reached, or it answered against the
    /// rules of the port.
    #[error("the store backend failed")]
    Backend(#[source] Box<dyn Error + Send + Sync>),
    /// A stored value does not read back as a domain value, or an entry does
    /// not read back with the identifier it was stored under.
    #[error("a stored value is not a domain value")]
    Corrupt(#[source] DomainError),
    /// The store has no ingest sequence left to give.
    #[error("the store has no ingest sequence left")]
    SequenceExhausted,
    /// A read took longer than the store allows a read, and the store stopped
    /// it. Nothing was changed.
    #[error("the store stopped a read that took too long")]
    TimedOut,
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{entry, ingest, limit, stream, time};
    use super::*;
    use crate::domain::Sequence;

    fn stored(n: u8) -> StoredEntry {
        StoredEntry::new(entry(n), ingest(i64::from(n)), time(0))
    }

    #[test]
    fn stored_entry_makes_its_cursors() {
        let stored = stored(5);
        assert_eq!(stored.range_cursor(), RangeCursor::new(ingest(5)));
        assert_eq!(stored.search_cursor(), SearchCursor::new(ingest(5)));
        assert_eq!(
            stored.session_cursor(),
            SessionCursor::new(stream("main"), Sequence::new(5), ingest(5))
        );
        assert_eq!(stored.ingested_at(), time(0));
        assert_eq!(stored.into_entry(), entry(5));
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
        let expected = SessionCursor::new(stream("main"), Sequence::new(1), ingest(1));
        assert_eq!(page.next(), Some(expected.clone()));
        assert_eq!(page.last(), Some(expected));
    }

    #[test]
    fn search_page_derives_search_cursors_from_the_last_entry_it_holds() {
        // A search lists newest first, so the rows come in falling order.
        let page =
            Page::<SearchCursor>::from_overfetch(vec![stored(9), stored(7), stored(5)], limit(2));
        assert_eq!(page.entries().len(), 2);
        assert_eq!(page.next(), Some(SearchCursor::new(ingest(7))));
        assert_eq!(page.last(), Some(SearchCursor::new(ingest(7))));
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
}
