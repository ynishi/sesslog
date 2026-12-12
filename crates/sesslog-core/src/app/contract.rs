//! The contract suite: what every [`Store`] must do, as cases any store runs.
//!
//! The in-memory store and a database store are two implementations of one
//! port, so a test of one says nothing of the other unless both run the same
//! cases. Each case is a function over a [`Harness`], which gives it a fresh
//! store and a way to drive the store's futures. A crate that implements
//! [`Store`] enables the `contract` feature of this crate in its dev
//! dependencies and gives every case a `#[test]` of its own, or calls
//! [`run_all`].
//!
//! # Flow
//!
//! ```text
//! test of a store ──> case(&harness)
//!                        │ harness.fresh()      a store and two empty vaults
//!                        │ put / get / scan     through the port, driven by
//!                        │                      harness.block_on
//!                        ▼
//!                  assertions on what comes back
//! ```
//!
//! # Invariants
//!
//! - A case builds its entries by hand from a counter: there is no real log and
//!   no key. Where a case states the expected answer (the session order, the
//!   range filter), the answer is written out by hand, never computed with the
//!   rule under test.
//! - A case starts from `fresh`, so cases do not depend on each other or on the
//!   order they run in.
//! - A case follows the port only: it reads nothing of the store but what the
//!   four operations return.
//!
//! # Errors
//!
//! A case fails by panicking, and the message names the rule that broke. It
//! fixes the store, not the case: each case checks a rule of [`crate::app`].
//! A case that panics only sometimes (the concurrent one) shows a store that
//! gives out an ingest sequence before it makes the entry visible; the case's
//! doc says which rule that is.

use std::collections::HashSet;
use std::fmt::Debug;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::thread;

use super::{Page, PutOutcome, PutResult, RangeFilter, SessionScan, Skip, Store, StoredEntry};
use crate::domain::{
    Cipher, Ciphertext, Codec, EntryId, Envelope, EnvelopeParts, IngestSeq, KeyGeneration, Nonce,
    RangeCursor, RawSize, SchemaVersion, Sequence, SessionCursor, SessionKey, SlotKey, Source,
    StreamKey, Timestamp, VaultId,
};

/// What a store's tests give the suite: a fresh store, and a way to drive its
/// futures to completion.
pub trait Harness: Sync {
    /// The store under test.
    type Store: Store;

    /// A store, and two vaults that hold no entry in it.
    fn fresh(&self) -> (Self::Store, [VaultId; 2]);

    /// Drives a future of the store to completion on this thread.
    fn block_on<F: Future>(&self, future: F) -> F::Output;
}

/// Drives a future to completion on the calling thread, by polling it until it
/// is ready.
///
/// It has no reactor and no waker that wakes anything: it yields the thread
/// when the future is pending and polls again, so a future that waits for
/// something else to happen spins. It is for futures that make progress on
/// their own, such as the in-memory store's, which are ready on the first poll.
/// A store that waits on I/O drives its futures with its own runtime.
pub fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::yield_now(),
        }
    }
}

/// Runs every case against a fresh store each.
pub fn run_all<H: Harness>(h: &H) {
    put_batch_stores_a_new_batch(h);
    put_batch_skips_what_is_stored_and_stores_the_rest(h);
    put_batch_of_nothing_stores_nothing(h);
    get_by_id_returns_the_entry_as_put(h);
    times_come_back_as_put(h);
    vaults_are_apart(h);
    ingest_sequences_rise_in_arrival_order(h);
    scan_session_orders_by_stream_seq_ingest(h);
    scan_session_keeps_one_stream(h);
    scan_session_pages(h);
    scan_range_returns_arrival_order_after_a_cursor(h);
    scan_range_filters_by_source_and_time(h);
    writers_at_once_and_a_reader_following_the_range_cursor(h);
}

/// Every entry of a new batch is stored, and the ingest sequences rise in batch
/// order.
pub fn put_batch_stores_a_new_batch<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let batch: Vec<Envelope> = (0..3).map(|_| fx.entry()).collect();
    let batch_ids = envelope_ids(&batch);

    let outcome = rig.put(rig.vaults[0], batch);

    assert_eq!(
        put_ids(&outcome),
        batch_ids,
        "one put for every entry of the batch, in batch order"
    );
    let seqs = stored_seqs(&outcome);
    assert_eq!(seqs.len(), 3, "every entry of a new batch is stored");
    assert!(
        strictly_rising(&seqs),
        "ingest sequences rise in batch order: {seqs:?}"
    );
    assert_eq!(outcome.stored(), batch_ids);
    assert!(outcome.skipped().is_empty());
}

/// An entry stored by an earlier batch is `AlreadyStored`, an entry that
/// repeats within the batch is `RepeatedInBatch`, and the rest are stored. A
/// different envelope under a stored identifier leaves the first one.
pub fn put_batch_skips_what_is_stored_and_stores_the_rest<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (e1, e2, e3, e4) = (fx.entry(), fx.entry(), fx.entry(), fx.entry());
    rig.put(vault, vec![e1.clone(), e2.clone()]);

    let outcome = rig.put(vault, vec![e2.clone(), e3.clone(), e3.clone(), e4.clone()]);

    let results: Vec<PutResult> = outcome.puts().iter().map(|put| put.result).collect();
    assert_eq!(
        put_ids(&outcome),
        [e2.entry_id(), e3.entry_id(), e3.entry_id(), e4.entry_id()],
        "one put for every entry of the batch, in batch order"
    );
    assert_eq!(results[0], PutResult::Skipped(Skip::AlreadyStored));
    assert!(matches!(results[1], PutResult::Stored(_)));
    assert_eq!(results[2], PutResult::Skipped(Skip::RepeatedInBatch));
    assert!(matches!(results[3], PutResult::Stored(_)));
    assert_eq!(outcome.stored(), [e3.entry_id(), e4.entry_id()]);
    assert_eq!(
        ids(&rig.range_all(vault, RangeFilter::default())),
        envelope_ids(&[e1.clone(), e2, e3, e4]),
        "each entry is held once"
    );

    // A different envelope under a stored identifier is skipped and the first
    // one stays.
    let other = tweak(e1.clone(), |parts| {
        parts.seq = Sequence::new(99);
        parts.ciphertext = Ciphertext::new(vec![0xFF; 3]);
    });
    let again = rig.put(vault, vec![other]);
    assert_eq!(
        again.puts()[0].result,
        PutResult::Skipped(Skip::AlreadyStored)
    );
    let kept = some(
        rig.get(vault, e1.entry_id()),
        "the stored entry is still there",
    );
    assert_eq!(kept.envelope(), &e1, "the first envelope stays as it was");
}

/// A batch of nothing stores nothing and answers with no puts.
pub fn put_batch_of_nothing_stores_nothing<H: Harness>(h: &H) {
    let rig = Rig::new(h);
    let vault = rig.vaults[0];

    let outcome = rig.put(vault, Vec::new());

    assert!(outcome.puts().is_empty(), "no entry, no put");
    assert!(
        rig.range_all(vault, RangeFilter::default()).is_empty(),
        "nothing was stored"
    );
}

/// `get_by_id` returns the envelope as it was put, with the ingest sequence the
/// put and both scans gave it, and `None` for an identifier that is not there.
pub fn get_by_id_returns_the_entry_as_put<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (e1, e2) = (fx.entry(), fx.entry());
    let outcome = rig.put(vault, vec![e1.clone(), e2.clone()]);
    let seqs = stored_seqs(&outcome);

    let got = some(
        rig.get(vault, e1.entry_id()),
        "a stored entry is found by its identifier",
    );

    assert_eq!(got.envelope(), &e1, "the envelope is as it was put");
    assert_eq!(got.ingest_seq(), seqs[0], "the sequence the put gave");
    let by_range = rig.range_all(vault, RangeFilter::default());
    assert_eq!(by_range[0], got, "the range scan returns the same entry");
    let by_session = rig.session_all(vault, scan_of(&e1));
    assert_eq!(
        by_session[0], got,
        "the session scan returns the same entry"
    );
    assert_eq!(by_session[1].ingest_seq(), seqs[1]);
    assert!(
        rig.get(vault, fx.entry().entry_id()).is_none(),
        "an identifier that is not there is None"
    );
}

/// Both times of an entry come back exactly as they were put, from
/// `get_by_id`, `scan_session` and `scan_range`.
///
/// Opening an entry checks its event time and its observed time against sealed
/// copies, to the microsecond, so a store that rounds, shifts or fills in a
/// time would make every such entry unopenable.
pub fn times_come_back_as_put<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let timed = |event: Option<Timestamp>, observed: Timestamp| {
        tweak(fx.entry(), |parts| {
            parts.event_time = event;
            parts.observed_at = observed;
        })
    };
    let batch = vec![
        timed(None, at(1_700_000_000_123_457)),
        timed(Some(at(1_700_000_000_123_457)), at(1_700_000_001_000_001)),
        timed(Some(at(-1_500_000_000_123_457)), at(-1)),
        timed(Some(Timestamp::MIN), Timestamp::MAX),
        timed(None, Timestamp::MIN),
        timed(Some(Timestamp::MAX), Timestamp::MIN),
    ];
    rig.put(vault, batch.clone());

    let by_get: Vec<StoredEntry> = batch
        .iter()
        .map(|e| some(rig.get(vault, e.entry_id()), "a stored entry is found"))
        .collect();
    assert_times("get_by_id", &by_get, &batch);
    assert_times(
        "scan_session",
        &rig.session_all(vault, scan_of(&batch[0])),
        &batch,
    );
    assert_times(
        "scan_range",
        &rig.range_all(vault, RangeFilter::default()),
        &batch,
    );
}

/// Two vaults hold nothing of each other: an entry put in one is not found,
/// scanned or counted in the other, and the same identifier is new in each.
pub fn vaults_are_apart<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let [a, b] = rig.vaults;
    let (e1, e2) = (fx.entry(), fx.entry());
    rig.put(a, vec![e1.clone()]);

    assert!(
        rig.get(b, e1.entry_id()).is_none(),
        "b does not hold a's entry"
    );
    assert!(rig.range_all(b, RangeFilter::default()).is_empty());
    assert!(rig.session_all(b, scan_of(&e1)).is_empty());

    let outcome = rig.put(b, vec![e1.clone(), e2.clone()]);
    assert_eq!(
        outcome.stored(),
        [e1.entry_id(), e2.entry_id()],
        "an identifier stored in a is new in b"
    );
    assert!(
        rig.get(a, e2.entry_id()).is_none(),
        "a does not hold b's entry"
    );
    assert_eq!(
        ids(&rig.range_all(a, RangeFilter::default())),
        [e1.entry_id()]
    );
    assert_eq!(
        ids(&rig.range_all(b, RangeFilter::default())),
        [e1.entry_id(), e2.entry_id()]
    );
    assert_eq!(ids(&rig.session_all(a, scan_of(&e1))), [e1.entry_id()]);
    assert_eq!(
        ids(&rig.session_all(b, scan_of(&e1))),
        [e1.entry_id(), e2.entry_id()]
    );
}

/// Ingest sequences rise with arrival across batches, and the range scan
/// returns the entries in that order with the sequences the puts gave.
pub fn ingest_sequences_rise_in_arrival_order<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let entries: Vec<Envelope> = (0..5).map(|_| fx.entry()).collect();

    let mut seqs = stored_seqs(&rig.put(vault, entries[0..2].to_vec()));
    seqs.extend(stored_seqs(&rig.put(vault, entries[2..3].to_vec())));
    seqs.extend(stored_seqs(&rig.put(vault, entries[3..5].to_vec())));

    assert_eq!(seqs.len(), 5);
    assert!(
        strictly_rising(&seqs),
        "sequences rise across batches: {seqs:?}"
    );
    let scanned = rig.range_all(vault, RangeFilter::default());
    assert_eq!(ids(&scanned), envelope_ids(&entries), "arrival order");
    let scanned_seqs: Vec<IngestSeq> = scanned.iter().map(StoredEntry::ingest_seq).collect();
    assert_eq!(
        scanned_seqs, seqs,
        "the scan shows the sequences the puts gave"
    );
}

/// A session scan returns the entries of the session in the order of stream
/// key (byte order), then sequence, then ingest sequence, and leaves out other
/// sessions and other sources.
///
/// The expected order is written out by hand: stream keys that differ in the
/// first byte and in the last byte, negative and positive sequences, and two
/// revisions of one slot under one sequence, where the ingest sequence breaks
/// the tie.
pub fn scan_session_orders_by_stream_seq_ingest<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    // In byte order: low < mid (they differ in the last byte) < high (it
    // differs in the first byte, and its last byte is the smallest).
    let low = stream_key(0, 2);
    let mid = stream_key(0, 9);
    let high = stream_key(1, 0);

    let a = placed(&fx, high, 1);
    let b = placed(&fx, mid, 5);
    let c = placed(&fx, low, 3);
    let d = placed(&fx, low, -2);
    let e = placed(&fx, mid, -7);
    let g = placed(&fx, high, -1);
    // A revision of c: the same slot and the same sequence, arriving later.
    let c2 = tweak(placed(&fx, low, 3), |parts| parts.slot_key = c.slot_key());
    let other_session = tweak(placed(&fx, low, 0), |parts| {
        parts.session_key = SessionKey::from_array([0xA1; 16]);
    });
    let other_source = tweak(placed(&fx, low, 0), |parts| parts.source = Source::OpenCode);

    rig.put(
        vault,
        vec![a.clone(), b.clone(), c.clone(), other_session, d.clone()],
    );
    rig.put(vault, vec![e.clone(), other_source, c2.clone(), g.clone()]);

    let scanned = rig.session_all(vault, scan_of(&a));

    let expected = envelope_ids(&[d, c, c2, e, b, g, a]);
    assert_eq!(
        ids(&scanned),
        expected,
        "stream key, then sequence, then ingest sequence"
    );
}

/// A session scan with a stream key returns that stream only, in order.
pub fn scan_session_keeps_one_stream<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (x, y) = (stream_key(0, 1), stream_key(0, 2));
    let x2 = placed(&fx, x, 2);
    let y0 = placed(&fx, y, 0);
    let x1 = placed(&fx, x, 1);
    let other_session = tweak(placed(&fx, x, 0), |parts| {
        parts.session_key = SessionKey::from_array([0xA1; 16]);
    });
    rig.put(
        vault,
        vec![x2.clone(), y0.clone(), x1.clone(), other_session],
    );
    let session = scan_of(&x1);
    let scan = |stream_key| SessionScan {
        stream_key,
        ..session
    };

    assert_eq!(
        ids(&rig.session_all(vault, scan(Some(x)))),
        envelope_ids(&[x1, x2])
    );
    assert_eq!(
        ids(&rig.session_all(vault, scan(Some(y)))),
        envelope_ids(&[y0])
    );
    assert!(
        rig.session_all(vault, scan(Some(stream_key(9, 9))))
            .is_empty(),
        "a stream with no entry"
    );
}

/// A session scan pages: for every limit from 1 to the number of entries, the
/// pages hold at most `limit` entries, `next` is `Some` exactly when more
/// follow, the page after a `next` resumes exactly after it, and the pages
/// together are the whole scan. The vault also holds entries of another
/// session, of another source and of another stream, which a page never
/// counts.
pub fn scan_session_pages<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let stream = stream_key(0, 4);
    let by_seq: Vec<Envelope> = (0..7).map(|seq| placed(&fx, stream, seq)).collect();
    // Another stream of the same session, which sorts after `stream`.
    let side: Vec<Envelope> = (0..3)
        .map(|seq| placed(&fx, stream_key(0, 5), seq))
        .collect();
    let other_session = tweak(placed(&fx, stream, 3), |parts| {
        parts.session_key = SessionKey::from_array([0xA1; 16]);
    });
    let other_source = tweak(placed(&fx, stream, 4), |parts| {
        parts.source = Source::OpenCode
    });
    // Arrival order is not sequence order, and the others come in between.
    let arrival = [3, 1, 4, 0, 6, 2, 5];
    let mut batch = Vec::new();
    for (n, &i) in arrival.iter().enumerate() {
        batch.push(by_seq[i].clone());
        match n {
            1 => batch.push(other_session.clone()),
            3 => batch.push(side[2].clone()),
            5 => batch.push(other_source.clone()),
            _ => {}
        }
    }
    batch.push(side[0].clone());
    batch.push(side[1].clone());
    rig.put(vault, batch);

    let scan = scan_of(&by_seq[0]);
    let full = rig.session_all(vault, scan);
    assert_eq!(
        ids(&full),
        envelope_ids(&[by_seq.clone(), side].concat()),
        "the whole scan"
    );
    let one_stream = SessionScan {
        stream_key: Some(stream),
        ..scan
    };
    let full_one = rig.session_all(vault, one_stream);
    assert_eq!(ids(&full_one), envelope_ids(&by_seq), "one stream");

    for limit in 1..=10 {
        let pages = rig.session_pages(vault, scan, nz(limit));
        assert_paging(&pages, nz(limit), &full);
    }
    for limit in 1..=7 {
        let pages = rig.session_pages(vault, one_stream, nz(limit));
        assert_paging(&pages, nz(limit), &full_one);
    }

    let nobody = SessionScan {
        session_key: SessionKey::from_array([0xA2; 16]),
        ..scan
    };
    assert_paging(&rig.session_pages(vault, nobody, nz(2)), nz(2), &[]);
}

/// A range scan returns entries in arrival order, only those after a cursor,
/// and pages as a session scan does.
pub fn scan_range_returns_arrival_order_after_a_cursor<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let entries: Vec<Envelope> = (0..5).map(|_| fx.entry()).collect();
    let mut seqs = stored_seqs(&rig.put(vault, entries[0..3].to_vec()));
    seqs.extend(stored_seqs(&rig.put(vault, entries[3..5].to_vec())));
    let default = RangeFilter::default();

    let full = rig.range_all(vault, default);
    assert_eq!(ids(&full), envelope_ids(&entries), "arrival order");

    let after_second = RangeCursor::new(seqs[1]);
    let page = rig.range_page(vault, default, Some(after_second), ALL);
    assert_eq!(
        ids(page.entries()),
        envelope_ids(&entries[2..]),
        "only the entries after the cursor"
    );
    assert_eq!(page.next(), None);
    assert_eq!(page.last(), Some(RangeCursor::new(seqs[4])));

    let after_last = RangeCursor::new(seqs[4]);
    let empty = rig.range_page(vault, default, Some(after_last), ALL);
    assert!(empty.entries().is_empty(), "nothing after the last entry");
    assert_eq!(empty.next(), None);
    assert_eq!(empty.last(), None);
    assert_eq!(empty.resume_after(Some(after_last)), Some(after_last));

    for limit in 1..=5 {
        let pages = rig.range_pages(vault, default, nz(limit));
        assert_paging(&pages, nz(limit), &full);
    }
}

/// A range scan keeps the entries of the given source whose time is in the
/// window `since` (held) to `until` (not held), where the time of an entry is
/// its event time, or its observed time when it has no event time.
///
/// The expected sets are written out by hand, never computed with the filter's
/// own rule: an entry exactly at `since` is in, one exactly at `until` is out,
/// an entry without an event time is placed by its observed time, and an entry
/// with an event time is placed by that, whatever its observed time says.
pub fn scan_range_filters_by_source_and_time<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let since = at(1_000);
    let until = at(2_000);
    let make = |source: Source, event: Option<i64>, observed: i64| {
        tweak(fx.entry(), |parts| {
            parts.source = source;
            parts.event_time = event.map(at);
            parts.observed_at = at(observed);
        })
    };
    let claude = Source::ClaudeCode;
    // Arrival order, and where each entry stands for a window of [1000, 2000):
    let batch = vec![
        make(claude, Some(1_000), 0),               // 0: at since: in
        make(claude, Some(2_000), 0),               // 1: at until: out
        make(claude, Some(1_999), 0),               // 2: just before until: in
        make(claude, Some(999), 0),                 // 3: just before since: out
        make(claude, None, 1_500),                  // 4: observed inside: in
        make(claude, None, 2_500),                  // 5: observed after: out
        make(claude, Some(500), 1_500),             // 6: event before, observed inside: out
        make(claude, Some(1_500), 9_000),           // 7: event inside, observed after: in
        make(Source::OpenCode, Some(1_500), 1_500), // 8: inside, other source
    ];
    let all = envelope_ids(&batch);
    rig.put(vault, batch);
    let pick = |which: &[usize]| -> Vec<EntryId> { which.iter().map(|&i| all[i]).collect() };
    let filter =
        |source, since, until| ok("RangeFilter::new", RangeFilter::new(source, since, until));
    let run = |source, since, until| ids(&rig.range_all(vault, filter(source, since, until)));
    // Paging under a filter: the matching entries only, for every limit.
    let check_paging = |filter: RangeFilter| {
        let full = rig.range_all(vault, filter);
        for limit in 1..=ok("a count", u32::try_from(full.len())) {
            assert_paging(&rig.range_pages(vault, filter, nz(limit)), nz(limit), &full);
        }
    };

    assert_eq!(
        run(Some(claude), Some(since), Some(until)),
        pick(&[0, 2, 4, 7]),
        "claude-code in [1000, 2000)"
    );
    assert_eq!(
        run(None, Some(since), None),
        pick(&[0, 1, 2, 4, 5, 7, 8]),
        "since 1000 only"
    );
    assert_eq!(
        run(None, None, Some(until)),
        pick(&[0, 2, 3, 4, 6, 7, 8]),
        "until 2000 only"
    );
    assert_eq!(
        run(Some(Source::OpenCode), None, None),
        pick(&[8]),
        "one source only"
    );
    assert_eq!(
        run(None, None, None),
        pick(&[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        "no filter"
    );

    check_paging(filter(Some(claude), Some(since), Some(until)));
    check_paging(filter(None, Some(since), None));
    check_paging(filter(None, None, Some(until)));
}

/// Several writers put at once while a reader follows the range cursor, and the
/// reader reads every entry that was written, once, with ingest sequences that
/// only rise.
///
/// `WRITERS` writer threads each put `BATCHES` batches of `PER_BATCH` new
/// entries into one vault (the constants of the function). A reader follows
/// `scan_range` with a small limit, carrying `page.resume_after(cursor)` from
/// one read to the next; once the writers have finished it reads until a page is
/// empty. The set read must equal the set written. That equality is what finds
/// a store that hands out an ingest sequence before the entry is visible: an
/// entry that commits late under a lower number than one the reader has already
/// passed is never read, and the rule that an entry never appears below a
/// cursor that was returned is broken. The reader also checks, as it reads, that
/// every entry is above the last one it read, so a store that ignores the cursor
/// fails at once instead of looping.
pub fn writers_at_once_and_a_reader_following_the_range_cursor<H: Harness>(h: &H) {
    const WRITERS: usize = 4;
    const BATCHES: usize = 25;
    const PER_BATCH: usize = 4;

    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let limit = nz(3);
    let finished = AtomicUsize::new(0);

    let (written, seen) = thread::scope(|scope| {
        let mut writers = Vec::new();
        for _ in 0..WRITERS {
            writers.push(scope.spawn(|| {
                let _done = Finished(&finished);
                let mut mine = Vec::with_capacity(BATCHES * PER_BATCH);
                for _ in 0..BATCHES {
                    let batch: Vec<Envelope> = (0..PER_BATCH).map(|_| fx.entry()).collect();
                    mine.extend(envelope_ids(&batch));
                    rig.put(vault, batch);
                }
                mine
            }));
        }
        let reader = scope.spawn(|| {
            let mut seen: Vec<(IngestSeq, EntryId)> = Vec::new();
            let mut cursor: Option<RangeCursor> = None;
            let mut reads_with_entries = 0;
            loop {
                // Read before the scan: if every writer had finished before
                // this scan started and it returns nothing, nothing is left.
                let writers_done = finished.load(Ordering::SeqCst) == WRITERS;
                let page = rig.range_page(vault, RangeFilter::default(), cursor, limit);
                cursor = page.resume_after(cursor);
                for entry in page.entries() {
                    let seq = entry.ingest_seq();
                    assert!(
                        seen.last().is_none_or(|&(last, _)| seq > last),
                        "scan_range returned ingest sequence {seq:?} after one that is not below it: the cursor was ignored"
                    );
                    seen.push((seq, entry.envelope().entry_id()));
                }
                if page.entries().is_empty() {
                    if writers_done {
                        return seen;
                    }
                    thread::yield_now();
                } else {
                    reads_with_entries += 1;
                    assert!(
                        reads_with_entries <= WRITERS * BATCHES * PER_BATCH + MAX_PAGES,
                        "the reader made more reads that returned entries than there are entries"
                    );
                }
            }
        });
        let written: Vec<EntryId> = writers
            .into_iter()
            .flat_map(|writer| ok("a writer thread", writer.join()))
            .collect();
        (written, ok("the reader thread", reader.join()))
    });

    assert!(
        seen.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "ingest sequences rise strictly across everything the reader read"
    );
    let read: HashSet<EntryId> = seen.iter().map(|&(_, id)| id).collect();
    assert_eq!(read.len(), seen.len(), "no entry is read twice");
    let written: HashSet<EntryId> = written.into_iter().collect();
    assert_eq!(
        written.len(),
        WRITERS * BATCHES * PER_BATCH,
        "every entry written is new"
    );
    let unread = written.difference(&read).count();
    let unwritten = read.difference(&written).count();
    assert_eq!(unread, 0, "{unread} entries were written and never read");
    assert_eq!(
        unwritten, 0,
        "{unwritten} entries were read and never written"
    );
}

/// A page limit large enough to hold a whole scan.
const ALL: NonZeroU32 = NonZeroU32::MAX;

/// The most pages a scan may take to reach its end, so that a store that never
/// ends a scan fails a case instead of hanging it.
const MAX_PAGES: usize = 10_000;

/// Counts a writer thread as finished when it ends, even by panicking, so the
/// reader never waits for a writer that is gone.
struct Finished<'a>(&'a AtomicUsize);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A page as the case saw it, without the page type.
struct Seen<C> {
    entries: Vec<StoredEntry>,
    next: Option<C>,
    last: Option<C>,
}

/// A store under test with the harness that drives it.
struct Rig<'a, H: Harness> {
    h: &'a H,
    store: H::Store,
    vaults: [VaultId; 2],
}

impl<'a, H: Harness> Rig<'a, H> {
    fn new(h: &'a H) -> Self {
        let (store, vaults) = h.fresh();
        Self { h, store, vaults }
    }

    fn put(&self, vault: VaultId, batch: Vec<Envelope>) -> PutOutcome {
        ok(
            "put_batch",
            self.h.block_on(self.store.put_batch(vault, batch)),
        )
    }

    fn get(&self, vault: VaultId, entry_id: EntryId) -> Option<StoredEntry> {
        ok(
            "get_by_id",
            self.h.block_on(self.store.get_by_id(vault, entry_id)),
        )
    }

    fn session_page(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Page<SessionCursor> {
        ok(
            "scan_session",
            self.h
                .block_on(self.store.scan_session(vault, scan, after, limit)),
        )
    }

    fn range_page(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Page<RangeCursor> {
        ok(
            "scan_range",
            self.h
                .block_on(self.store.scan_range(vault, filter, after, limit)),
        )
    }

    /// Every page of a session scan, following `next`.
    fn session_pages(
        &self,
        vault: VaultId,
        scan: SessionScan,
        limit: NonZeroU32,
    ) -> Vec<Seen<SessionCursor>> {
        let mut seen = Vec::new();
        let mut after = None;
        for _ in 0..MAX_PAGES {
            let page = self.session_page(vault, scan, after, limit);
            let next = page.next();
            seen.push(Seen {
                next,
                last: page.last(),
                entries: page.into_entries(),
            });
            match next {
                Some(cursor) => after = Some(cursor),
                None => return seen,
            }
        }
        panic!("a session scan did not end after {MAX_PAGES} pages");
    }

    /// Every page of a range scan, following `next`.
    fn range_pages(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        limit: NonZeroU32,
    ) -> Vec<Seen<RangeCursor>> {
        let mut seen = Vec::new();
        let mut after = None;
        for _ in 0..MAX_PAGES {
            let page = self.range_page(vault, filter, after, limit);
            let next = page.next();
            seen.push(Seen {
                next,
                last: page.last(),
                entries: page.into_entries(),
            });
            match next {
                Some(cursor) => after = Some(cursor),
                None => return seen,
            }
        }
        panic!("a range scan did not end after {MAX_PAGES} pages");
    }

    fn session_all(&self, vault: VaultId, scan: SessionScan) -> Vec<StoredEntry> {
        self.session_pages(vault, scan, ALL)
            .into_iter()
            .flat_map(|page| page.entries)
            .collect()
    }

    fn range_all(&self, vault: VaultId, filter: RangeFilter) -> Vec<StoredEntry> {
        self.range_pages(vault, filter, ALL)
            .into_iter()
            .flat_map(|page| page.entries)
            .collect()
    }
}

/// The value of a call a case relies on, or a panic naming the call.
fn ok<T, E: Debug>(call: &str, result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{call} failed: {error:?}"),
    }
}

/// The value a case relies on being there, or a panic saying what was expected.
fn some<T>(value: Option<T>, expected: &str) -> T {
    match value {
        Some(value) => value,
        None => panic!("expected {expected}"),
    }
}

/// Checks the pages of one scan against the whole scan: each page holds at most
/// `limit` entries, a page that continues is full and its `next` is its `last`,
/// the final page has no `next` and has a `last`, and together the pages are
/// the whole scan.
fn assert_paging<C: Debug + PartialEq>(pages: &[Seen<C>], limit: NonZeroU32, full: &[StoredEntry]) {
    let limit = ok("a limit as usize", usize::try_from(limit.get()));
    let (final_page, earlier) = some(pages.split_last(), "a scan has at least one page");
    for page in earlier {
        assert_eq!(page.entries.len(), limit, "a page that continues is full");
        assert!(page.next.is_some(), "a page that continues has a next");
        assert_eq!(page.next, page.last, "next is the cursor of the last entry");
    }
    assert!(
        final_page.entries.len() <= limit,
        "a page holds at most limit"
    );
    assert!(final_page.next.is_none(), "the final page has no next");
    assert_eq!(
        final_page.last.is_some(),
        !full.is_empty(),
        "the final page has a last unless the scan is empty"
    );
    let together: Vec<StoredEntry> = pages
        .iter()
        .flat_map(|page| page.entries.iter().cloned())
        .collect();
    assert_eq!(together, full, "the pages together are the whole scan");
}

/// Checks that `got` holds every envelope of `put` with the same times.
fn assert_times(via: &str, got: &[StoredEntry], put: &[Envelope]) {
    assert_eq!(got.len(), put.len(), "{via}: every entry comes back");
    for sent in put {
        let back = some(
            got.iter()
                .find(|entry| entry.envelope().entry_id() == sent.entry_id()),
            &format!("{via}: every entry that was put"),
        );
        assert_eq!(
            back.envelope().event_time(),
            sent.event_time(),
            "{via}: event time"
        );
        assert_eq!(
            back.envelope().observed_at(),
            sent.observed_at(),
            "{via}: observed time"
        );
    }
}

/// The identifiers of the entries, in order.
fn ids(entries: &[StoredEntry]) -> Vec<EntryId> {
    entries
        .iter()
        .map(|entry| entry.envelope().entry_id())
        .collect()
}

/// The identifiers of the envelopes, in order.
fn envelope_ids(envelopes: &[Envelope]) -> Vec<EntryId> {
    envelopes.iter().map(Envelope::entry_id).collect()
}

/// The identifiers of the puts of an outcome, in order.
fn put_ids(outcome: &PutOutcome) -> Vec<EntryId> {
    outcome.puts().iter().map(|put| put.entry_id).collect()
}

/// The ingest sequences of the entries an outcome stored, in order.
fn stored_seqs(outcome: &PutOutcome) -> Vec<IngestSeq> {
    outcome
        .puts()
        .iter()
        .filter_map(|put| match put.result {
            PutResult::Stored(seq) => Some(seq),
            PutResult::Skipped(_) => None,
        })
        .collect()
}

fn strictly_rising<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn nz(n: u32) -> NonZeroU32 {
    some(NonZeroU32::new(n), "a limit of at least 1")
}

/// The time at this many microseconds since the epoch.
fn at(micros: i64) -> Timestamp {
    ok(
        "a time inside the range",
        Timestamp::from_unix_micros(micros),
    )
}

/// A stream key with these first and last bytes and zeros between.
fn stream_key(first: u8, last: u8) -> StreamKey {
    let mut bytes = [0; StreamKey::LEN];
    bytes[0] = first;
    bytes[StreamKey::LEN - 1] = last;
    StreamKey::from_array(bytes)
}

/// The scan of the session an envelope is in, over all its streams.
fn scan_of(envelope: &Envelope) -> SessionScan {
    SessionScan {
        source: envelope.source(),
        session_key: envelope.session_key(),
        stream_key: None,
    }
}

/// The envelope with a change made to its parts.
fn tweak(envelope: Envelope, change: impl FnOnce(&mut EnvelopeParts)) -> Envelope {
    let mut parts = envelope.into_parts();
    change(&mut parts);
    Envelope::new(parts)
}

/// A new envelope of the default session and stream, in a stream position the
/// case gives.
fn placed(fx: &Fixtures, stream_key: StreamKey, seq: i64) -> Envelope {
    tweak(fx.entry(), |parts| {
        parts.stream_key = stream_key;
        parts.seq = Sequence::new(seq);
    })
}

/// Makes envelopes with identifiers from a counter, so no two are alike.
struct Fixtures {
    next: AtomicU64,
}

impl Fixtures {
    fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// A new envelope of claude-code in the default session and stream, at
    /// sequence 0, with no event time. Its identifier, slot and payload come
    /// from the counter.
    fn entry(&self) -> Envelope {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let mut id = [0xEE; EntryId::LEN];
        id[..8].copy_from_slice(&n.to_be_bytes());
        let mut slot = [0; SlotKey::LEN];
        slot.copy_from_slice(&id[..SlotKey::LEN]);
        Envelope::new(EnvelopeParts {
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
            raw_size: ok("a raw size", RawSize::try_from(8_i64)),
            ciphertext: Ciphertext::new(id[..8].to_vec()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use super::super::{PutPlan, StoreError};
    use super::*;

    /// A store with the defect the concurrent case exists to find: it takes
    /// ingest sequences under its lock, releases the lock, and inserts later.
    /// Every second batch it is given waits 2 ms in between, so entries become
    /// visible out of the order of their numbers. The rule does not depend on
    /// the size of a batch or on the numbers.
    struct LateCommitStore {
        state: Mutex<Late>,
        batches: AtomicU64,
    }

    #[derive(Default)]
    struct Late {
        last: i64,
        vaults: HashMap<VaultId, Vec<StoredEntry>>,
    }

    fn over_fetch(limit: NonZeroU32) -> usize {
        usize::try_from(limit.get())
            .unwrap_or(usize::MAX)
            .saturating_add(1)
    }

    impl LateCommitStore {
        fn new() -> Self {
            Self {
                state: Mutex::new(Late::default()),
                batches: AtomicU64::new(0),
            }
        }

        fn state(&self) -> MutexGuard<'_, Late> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn put(&self, vault: VaultId, batch: Vec<Envelope>) -> Result<PutOutcome, StoreError> {
            let nth = self.batches.fetch_add(1, Ordering::SeqCst) + 1;
            let (plan, firsts) = PutPlan::from_batch(batch);
            let mut taken = Vec::new();
            {
                let mut state = self.state();
                for envelope in firsts {
                    let held = state.vaults.get(&vault).is_some_and(|rows| {
                        rows.iter()
                            .any(|row| row.envelope().entry_id() == envelope.entry_id())
                    });
                    if held {
                        continue;
                    }
                    state.last += 1;
                    let seq = IngestSeq::new(state.last).expect("the counter starts at 1");
                    taken.push(StoredEntry::new(envelope, seq, at(0)));
                }
            }
            if nth.is_multiple_of(2) {
                thread::sleep(Duration::from_millis(2));
            }
            let outcome = plan.finish(
                taken
                    .iter()
                    .map(|entry| (entry.envelope().entry_id(), entry.ingest_seq())),
            )?;
            let mut state = self.state();
            let rows = state.vaults.entry(vault).or_default();
            rows.extend(taken);
            rows.sort_by_key(StoredEntry::ingest_seq);
            Ok(outcome)
        }

        fn rows(&self, vault: VaultId) -> Vec<StoredEntry> {
            self.state().vaults.get(&vault).cloned().unwrap_or_default()
        }
    }

    impl Store for LateCommitStore {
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
            Ok(self
                .rows(vault)
                .into_iter()
                .find(|row| row.envelope().entry_id() == entry_id))
        }

        async fn scan_session(
            &self,
            vault: VaultId,
            scan: SessionScan,
            after: Option<SessionCursor>,
            limit: NonZeroU32,
        ) -> Result<Page<SessionCursor>, StoreError> {
            let mut rows: Vec<StoredEntry> = self
                .rows(vault)
                .into_iter()
                .filter(|row| {
                    let e = row.envelope();
                    e.source() == scan.source
                        && e.session_key() == scan.session_key
                        && scan.stream_key.is_none_or(|key| key == e.stream_key())
                })
                .collect();
            rows.sort_by_key(StoredEntry::session_cursor);
            let rows = rows
                .into_iter()
                .filter(|row| after.is_none_or(|cursor| row.session_cursor() > cursor))
                .take(over_fetch(limit))
                .collect();
            Ok(Page::from_overfetch(rows, limit))
        }

        async fn scan_range(
            &self,
            vault: VaultId,
            filter: RangeFilter,
            after: Option<RangeCursor>,
            limit: NonZeroU32,
        ) -> Result<Page<RangeCursor>, StoreError> {
            let rows = self
                .rows(vault)
                .into_iter()
                .filter(|row| after.is_none_or(|cursor| row.range_cursor() > cursor))
                .filter(|row| filter.matches(row.envelope()))
                .take(over_fetch(limit))
                .collect();
            Ok(Page::from_overfetch(rows, limit))
        }
    }

    struct LateHarness;

    impl Harness for LateHarness {
        type Store = LateCommitStore;

        fn fresh(&self) -> (LateCommitStore, [VaultId; 2]) {
            (
                LateCommitStore::new(),
                [
                    VaultId::from_array([1; VaultId::LEN]),
                    VaultId::from_array([2; VaultId::LEN]),
                ],
            )
        }

        fn block_on<F: Future>(&self, future: F) -> F::Output {
            block_on_ready(future)
        }
    }

    #[test]
    fn the_concurrent_case_fails_against_a_store_that_commits_late() {
        // `AssertUnwindSafe`: the closure holds a unit harness and the case
        // builds its own store, so nothing is observed after the panic.
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            writers_at_once_and_a_reader_following_the_range_cursor(&LateHarness);
        }));
        let Err(payload) = outcome else {
            panic!("the concurrent case must fail against a store that commits late");
        };
        // It must fail for the reason the control exists: entries written and
        // never read, not any other panic.
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&'static str>().copied())
            .unwrap_or("");
        assert!(
            message.contains("written and never read"),
            "the case failed for another reason: {message:?}"
        );
    }
}
