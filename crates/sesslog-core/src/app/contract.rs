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
//!                        │ put / get / scan /   through the port, driven by
//!                        │ search               harness.block_on
//!                        ▼
//!                  assertions on what comes back
//! ```
//!
//! # Invariants
//!
//! - A case builds its entries by hand from a counter and from invented text:
//!   there is no real log. Where a case states the expected answer (the session
//!   order, the range filter, what a search finds), the answer is written out
//!   by hand, never computed with the rule under test.
//! - A case starts from `fresh`, so cases do not depend on each other or on the
//!   order they run in.
//! - A case follows the port only: it reads nothing of the store but what the
//!   seven operations return.
//! - The cases of tags put lines written by hand in the form of Claude Code's
//!   records, and expect the tags of the rules of `infra::derive` (written out
//!   by hand in each case), which every store derives with. A store that
//!   derived nothing, or derived with other rules, fails them.
//! - The streams of the session cases are named so that their order by bytes
//!   differs from their order in a language's collation (an upper case name
//!   before a lower case one, a name with an accent last), so a store that
//!   orders text by locale fails them. The order of a session scan is the order
//!   of the bytes of the text.
//! - A search case states the rule of the port only: a match without regard to
//!   ASCII letter case, in the text [`Raw::search_text`](crate::domain::Raw::search_text)
//!   gives (the bytes read as UTF-8 with invalid sequences replaced and NUL
//!   characters removed). No case depends on how a store folds the case of a
//!   letter outside ASCII.
//! - Only the cases of vaults apart (`vaults_are_apart`,
//!   `search_keeps_vaults_apart` and `held_keeps_vaults_apart`) use the second
//!   vault, so a harness bound to one vault runs every other case.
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

use super::store::PageCursor;
use super::{
    Page, PutOutcome, PutResult, RangeFilter, SearchFilter, SearchQuery, SearchText, SessionScan,
    Skip, Store, StoredEntry,
};
use crate::domain::{
    Entry, EntryId, EntryParts, Host, IngestSeq, Profile, RangeCursor, Raw, SchemaVersion,
    SearchCursor, Sequence, SessionCursor, SessionId, SlotId, Source, SourceVersion, StreamId, Tag,
    TagFilter, TimeCursor, Timestamp, VaultId, WorkspaceHint,
};

mod held;

pub use held::*;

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
    every_field_comes_back_as_put(h);
    times_come_back_as_put(h);
    raw_comes_back_byte_for_byte(h);
    vaults_are_apart(h);
    ingest_sequences_rise_in_arrival_order(h);
    scan_session_orders_by_stream_seq_ingest(h);
    scan_session_keeps_one_stream(h);
    scan_session_pages(h);
    scan_range_returns_arrival_order_after_a_cursor(h);
    scan_range_filters_by_source_and_time(h);
    search_finds_a_text_without_regard_to_ascii_case(h);
    search_finds_a_japanese_term_of_three_characters(h);
    search_finds_a_term_of_two_characters(h);
    search_misses_what_is_not_there(h);
    search_filters_by_source_host_profile_and_session(h);
    search_filters_by_the_time_window(h);
    search_lists_newest_first_and_pages(h);
    search_keeps_vaults_apart(h);
    a_nul_in_the_raw_is_not_part_of_the_search_text(h);
    search_reads_a_raw_that_is_not_utf8_as_lossy_text(h);
    search_keeps_to_the_tags_of_an_entry(h);
    search_keeps_to_the_tags_of_a_session(h);
    search_finds_by_tags_without_a_text(h);
    search_by_time_lists_by_effective_time_and_pages(h);
    writers_at_once_and_a_reader_following_the_range_cursor(h);
    held_answers_what_put_stored_or_found_stored(h);
    held_answers_nothing_that_was_never_put(h);
    held_keeps_vaults_apart(h);
    held_answers_a_set_of_the_most_identifiers(h);
}

/// Every entry of a new batch is stored, and the ingest sequences rise in batch
/// order.
pub fn put_batch_stores_a_new_batch<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let batch: Vec<Entry> = (0..3).map(|_| fx.entry()).collect();
    let batch_ids = entry_ids(&batch);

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
/// different entry under a stored identifier (one that differs in the fields
/// the identifier leaves out) leaves the first one.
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
        entry_ids(&[e1.clone(), e2, e3, e4]),
        "each entry is held once"
    );

    // An entry with the same identifier and other fields is skipped and the
    // first one stays.
    let other = tweak(e1.clone(), |parts| {
        parts.seq = Sequence::new(99);
        parts.host = host("another-host");
        parts.profile = Some(profile("another-profile"));
        parts.observed_at = at(5_000);
    });
    assert_eq!(
        other.entry_id(),
        e1.entry_id(),
        "the identifier is the same"
    );
    let again = rig.put(vault, vec![other]);
    assert_eq!(
        again.puts()[0].result,
        PutResult::Skipped(Skip::AlreadyStored)
    );
    let kept = some(
        rig.get(vault, e1.entry_id()),
        "the stored entry is still there",
    );
    assert_eq!(kept.entry(), &e1, "the first entry stays as it was");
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

/// `get_by_id` returns the entry as it was put, with the ingest sequence the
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

    assert_eq!(got.entry(), &e1, "the entry is as it was put");
    assert_eq!(got.ingest_seq(), seqs[0], "the sequence the put gave");
    let by_range = rig.range_all(vault, RangeFilter::default());
    assert_eq!(by_range[0], got, "the range scan returns the same entry");
    let by_session = rig.session_all(vault, &scan_of(&e1));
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

/// Every field of an entry comes back as it was put, from `get_by_id`,
/// `scan_session` and `scan_range`: the optional fields set and unset, labels
/// with white space, quotes, a backslash, Japanese text and an emoji, and the
/// extremes of the sequence.
pub fn every_field_comes_back_as_put<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let full = tweak(fx.entry(), |parts| {
        parts.source = Source::OpenCode;
        parts.source_version = SourceVersion::from_harness("1.2.3-beta+\u{e9}");
        parts.host = host("ホスト \"one\"\n");
        parts.profile = Some(profile("work \\ home "));
        parts.session = session("セッション/1 \u{1F600}");
        parts.parent_session = Some(session("parent session"));
        parts.stream = stream("side:tab\t1");
        parts.slot = slot(" line:7 ");
        parts.seq = Sequence::new(i64::MIN);
        parts.workspace_hint = Some(hint("/work/日本語 dir/\"x\""));
        parts.source_updated_at = Some(at(1_700_000_000_000_001));
        parts.event_time = Some(at(1_700_000_000_123_456));
        parts.observed_at = at(1_700_000_001_654_321);
        parts.raw = raw("{\"text\":\"日本語\"}".as_bytes());
    });
    let bare = tweak(fx.entry(), |parts| {
        parts.seq = Sequence::new(i64::MAX);
    });
    rig.put(vault, vec![full.clone(), bare.clone()]);

    for sent in [&full, &bare] {
        let got = some(
            rig.get(vault, sent.entry_id()),
            "a stored entry is found by its identifier",
        );
        assert_eq!(got.entry(), sent, "get_by_id: every field");
        assert_eq!(got.entry().entry_id(), sent.entry_id(), "get_by_id: the id");
        assert_eq!(got.entry().raw_size(), sent.raw_size(), "get_by_id: size");
        let scanned = rig.session_all(vault, &scan_of(sent));
        assert_eq!(scanned.len(), 1, "scan_session: the entry of its session");
        assert_eq!(scanned[0].entry(), sent, "scan_session: every field");
    }
    let by_range: Vec<Entry> = rig
        .range_all(vault, RangeFilter::default())
        .into_iter()
        .map(StoredEntry::into_entry)
        .collect();
    assert_eq!(by_range, [full, bare], "scan_range: every field");
}

/// Both times of an entry, and the time the source updated it, come back
/// exactly as they were put, from `get_by_id`, `scan_session` and `scan_range`.
///
/// A client reads the times back to place an entry, to the microsecond, so a
/// store that rounds, shifts or fills in a time would show an entry at the
/// wrong place.
pub fn times_come_back_as_put<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let timed = |event: Option<Timestamp>, observed: Timestamp| {
        tweak(fx.entry(), |parts| {
            parts.event_time = event;
            parts.observed_at = observed;
            parts.source_updated_at = event;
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
        &rig.session_all(vault, &scan_of(&batch[0])),
        &batch,
    );
    assert_times(
        "scan_range",
        &rig.range_all(vault, RangeFilter::default()),
        &batch,
    );
}

/// The raw bytes of an entry come back byte for byte, whether or not they are
/// valid UTF-8: bytes that are not text, a NUL byte, no bytes at all, a line
/// break of two characters, white space at the ends, a BOM, and the text of a
/// JSON escape as it is written.
pub fn raw_comes_back_byte_for_byte<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let raws: Vec<Vec<u8>> = vec![
        vec![0xFF, 0xFE, 0x00, 0x80],
        vec![0xC0, 0xAF],
        vec![0xE3, 0x81],
        b"a\0b".to_vec(),
        Vec::new(),
        "日本語\r\nの行\r\n".as_bytes().to_vec(),
        b"  leading and trailing  \n".to_vec(),
        vec![0xEF, 0xBB, 0xBF, b'x'],
        br#"{"k":"\u0000 \ud83d"}"#.to_vec(),
    ];
    let batch: Vec<Entry> = raws.iter().map(|bytes| with_raw(&fx, bytes)).collect();
    rig.put(vault, batch.clone());

    for (sent, bytes) in batch.iter().zip(&raws) {
        let got = some(
            rig.get(vault, sent.entry_id()),
            "a stored entry is found by its identifier",
        );
        assert_eq!(
            got.entry().raw().as_bytes(),
            bytes.as_slice(),
            "get_by_id: the bytes of {sent:?}"
        );
        assert_eq!(got.entry().raw_size(), sent.raw_size());
        assert_eq!(got.entry(), sent);
    }
    let by_range = rig.range_all(vault, RangeFilter::default());
    assert_eq!(by_range.len(), batch.len());
    for (read, bytes) in by_range.iter().zip(&raws) {
        assert_eq!(
            read.entry().raw().as_bytes(),
            bytes.as_slice(),
            "scan_range: the bytes"
        );
    }
    let by_session = rig.session_all(vault, &scan_of(&batch[0]));
    for (read, bytes) in by_session.iter().zip(&raws) {
        assert_eq!(
            read.entry().raw().as_bytes(),
            bytes.as_slice(),
            "scan_session: the bytes"
        );
    }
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
    assert!(rig.session_all(b, &scan_of(&e1)).is_empty());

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
    assert_eq!(ids(&rig.session_all(a, &scan_of(&e1))), [e1.entry_id()]);
    assert_eq!(
        ids(&rig.session_all(b, &scan_of(&e1))),
        [e1.entry_id(), e2.entry_id()]
    );
}

/// Ingest sequences rise with arrival across batches, and the range scan
/// returns the entries in that order with the sequences the puts gave.
pub fn ingest_sequences_rise_in_arrival_order<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let entries: Vec<Entry> = (0..5).map(|_| fx.entry()).collect();

    let mut seqs = stored_seqs(&rig.put(vault, entries[0..2].to_vec()));
    seqs.extend(stored_seqs(&rig.put(vault, entries[2..3].to_vec())));
    seqs.extend(stored_seqs(&rig.put(vault, entries[3..5].to_vec())));

    assert_eq!(seqs.len(), 5);
    assert!(
        strictly_rising(&seqs),
        "sequences rise across batches: {seqs:?}"
    );
    let scanned = rig.range_all(vault, RangeFilter::default());
    assert_eq!(ids(&scanned), entry_ids(&entries), "arrival order");
    let scanned_seqs: Vec<IngestSeq> = scanned.iter().map(StoredEntry::ingest_seq).collect();
    assert_eq!(
        scanned_seqs, seqs,
        "the scan shows the sequences the puts gave"
    );
}

/// A session scan returns the entries of the session in the order of stream
/// (the bytes of its text), then sequence, then ingest sequence, and leaves out
/// other sessions and other sources.
///
/// The expected order is written out by hand: streams `Zeta`, `alpha` and
/// `étude`, whose order by bytes is the order written and not the order of a
/// locale's collation, negative and positive sequences, and two revisions of
/// one slot under one sequence, where the ingest sequence breaks the tie.
pub fn scan_session_orders_by_stream_seq_ingest<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let low = stream("Zeta");
    let mid = stream("alpha");
    let high = stream("étude");

    let a = placed(&fx, &high, 1);
    let b = placed(&fx, &mid, 5);
    let c = placed(&fx, &low, 3);
    let d = placed(&fx, &low, -2);
    let e = placed(&fx, &mid, -7);
    let g = placed(&fx, &high, -1);
    // A revision of c: the same slot and the same sequence, arriving later.
    let c2 = tweak(placed(&fx, &low, 3), |parts| parts.slot = c.slot().clone());
    let other_session = tweak(placed(&fx, &low, 0), |parts| {
        parts.session = session("session-other");
    });
    let other_source = tweak(placed(&fx, &low, 0), |parts| {
        parts.source = Source::OpenCode
    });

    rig.put(
        vault,
        vec![a.clone(), b.clone(), c.clone(), other_session, d.clone()],
    );
    rig.put(vault, vec![e.clone(), other_source, c2.clone(), g.clone()]);

    let scanned = rig.session_all(vault, &scan_of(&a));

    let expected = entry_ids(&[d, c, c2, e, b, g, a]);
    assert_eq!(
        ids(&scanned),
        expected,
        "stream, then sequence, then ingest sequence"
    );
}

/// A session scan with a stream returns that stream only, in order.
pub fn scan_session_keeps_one_stream<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (x, y) = (stream("stream-x"), stream("stream-y"));
    let x2 = placed(&fx, &x, 2);
    let y0 = placed(&fx, &y, 0);
    let x1 = placed(&fx, &x, 1);
    let other_session = tweak(placed(&fx, &x, 0), |parts| {
        parts.session = session("session-other");
    });
    rig.put(
        vault,
        vec![x2.clone(), y0.clone(), x1.clone(), other_session],
    );
    let session_scan = scan_of(&x1);
    let scan = |stream: Option<StreamId>| SessionScan {
        stream,
        ..session_scan.clone()
    };

    assert_eq!(
        ids(&rig.session_all(vault, &scan(Some(x)))),
        entry_ids(&[x1, x2])
    );
    assert_eq!(
        ids(&rig.session_all(vault, &scan(Some(y)))),
        entry_ids(&[y0])
    );
    assert!(
        rig.session_all(vault, &scan(Some(stream("stream-none"))))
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
    let main = stream("page-4");
    let by_seq: Vec<Entry> = (0..7).map(|seq| placed(&fx, &main, seq)).collect();
    // Another stream of the same session, which sorts after `main`.
    let side_stream = stream("page-5");
    let side: Vec<Entry> = (0..3).map(|seq| placed(&fx, &side_stream, seq)).collect();
    let other_session = tweak(placed(&fx, &main, 3), |parts| {
        parts.session = session("session-other");
    });
    let other_source = tweak(placed(&fx, &main, 4), |parts| {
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
    let full = rig.session_all(vault, &scan);
    assert_eq!(
        ids(&full),
        entry_ids(&[by_seq.clone(), side].concat()),
        "the whole scan"
    );
    let one_stream = SessionScan {
        stream: Some(main),
        ..scan.clone()
    };
    let full_one = rig.session_all(vault, &one_stream);
    assert_eq!(ids(&full_one), entry_ids(&by_seq), "one stream");

    for limit in 1..=10 {
        let pages = rig.session_pages(vault, &scan, nz(limit));
        assert_paging(&pages, nz(limit), &full);
    }
    for limit in 1..=7 {
        let pages = rig.session_pages(vault, &one_stream, nz(limit));
        assert_paging(&pages, nz(limit), &full_one);
    }

    let nobody = SessionScan {
        session: session("session-nobody"),
        ..scan
    };
    assert_paging(&rig.session_pages(vault, &nobody, nz(2)), nz(2), &[]);
}

/// A range scan returns entries in arrival order, only those after a cursor,
/// and pages as a session scan does.
pub fn scan_range_returns_arrival_order_after_a_cursor<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let entries: Vec<Entry> = (0..5).map(|_| fx.entry()).collect();
    let mut seqs = stored_seqs(&rig.put(vault, entries[0..3].to_vec()));
    seqs.extend(stored_seqs(&rig.put(vault, entries[3..5].to_vec())));
    let default = RangeFilter::default();

    let full = rig.range_all(vault, default);
    assert_eq!(ids(&full), entry_ids(&entries), "arrival order");

    let after_second = RangeCursor::new(seqs[1]);
    let page = rig.range_page(vault, default, Some(after_second), ALL);
    assert_eq!(
        ids(page.entries()),
        entry_ids(&entries[2..]),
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
    let claude = Source::ClaudeCode;
    let batch = timed_batch(&fx, "");
    let all = entry_ids(&batch);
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

/// A search finds a text in the raw text of entries without regard to ASCII
/// letter case, as a substring, newest first; the search text is trimmed.
pub fn search_finds_a_text_without_regard_to_ascii_case<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let a = with_raw(&fx, b"Status: Hello World");
    let b = with_raw(&fx, b"nothing to see");
    let c = with_raw(&fx, b"HELLO again");
    rig.put(vault, vec![a.clone(), b, c.clone()]);
    let found = |text: &str| ids(&rig.search_all(vault, &query(text)));

    assert_eq!(found("hello"), entry_ids(&[c.clone(), a.clone()]), "lower");
    assert_eq!(found("HELLO"), entry_ids(&[c.clone(), a.clone()]), "upper");
    assert_eq!(found("hElLo"), entry_ids(&[c.clone(), a.clone()]), "mixed");
    assert_eq!(
        found("wOrLd"),
        entry_ids(std::slice::from_ref(&a)),
        "one entry"
    );
    assert_eq!(
        found("hello world"),
        entry_ids(std::slice::from_ref(&a)),
        "two words"
    );
    assert_eq!(found("ello"), entry_ids(&[c, a]), "inside a word");
    assert_eq!(found("  hello \n"), found("hello"), "the text is trimmed");
}

/// A search finds a Japanese term of three or more characters, which a
/// database's trigram index serves.
pub fn search_finds_a_japanese_term_of_three_characters<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let a = with_raw(&fx, "{\"text\":\"設計の見直しを来週に行う\"}".as_bytes());
    let b = with_raw(&fx, "{\"text\":\"見直すだけ\"}".as_bytes());
    let c = with_raw(&fx, "{\"text\":\"別の話題 見直しの結果\"}".as_bytes());
    rig.put(vault, vec![a.clone(), b, c.clone()]);
    let found = |text: &str| ids(&rig.search_all(vault, &query(text)));

    assert_eq!(
        found("見直し"),
        entry_ids(&[c, a.clone()]),
        "three characters"
    );
    assert_eq!(
        found("見直しを来週"),
        entry_ids(std::slice::from_ref(&a)),
        "six characters"
    );
    assert_eq!(found("来週に行う"), entry_ids(&[a]), "five characters");
    assert!(found("見直せ").is_empty(), "a term that is not there");
}

/// A search finds a term of two characters, and of one, which no trigram
/// serves: the answer is the same, whatever it costs.
pub fn search_finds_a_term_of_two_characters<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let a = with_raw(&fx, "{\"text\":\"設計の見直し\"}".as_bytes());
    let b = with_raw(&fx, "{\"text\":\"見直すだけ\"}".as_bytes());
    let c = with_raw(&fx, br#"{"session_id":"abc","ok":true}"#);
    rig.put(vault, vec![a.clone(), b.clone(), c.clone()]);
    let found = |text: &str| ids(&rig.search_all(vault, &query(text)));

    assert_eq!(
        found("設計"),
        entry_ids(std::slice::from_ref(&a)),
        "two Japanese characters"
    );
    assert_eq!(
        found("見直"),
        entry_ids(&[b, a.clone()]),
        "two characters, twice"
    );
    assert_eq!(
        found("ID"),
        entry_ids(std::slice::from_ref(&c)),
        "two ASCII letters, case apart"
    );
    assert_eq!(found("ok"), entry_ids(&[c]), "two ASCII letters");
    assert_eq!(found("計"), entry_ids(&[a]), "one character");
    assert!(
        found("設の").is_empty(),
        "two characters that are not adjacent"
    );
}

/// A search with no hit returns an empty page with no cursor.
pub fn search_misses_what_is_not_there<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    rig.put(
        vault,
        vec![
            with_raw(&fx, b"first line"),
            with_raw(&fx, b"second line"),
            with_raw(&fx, "三行目".as_bytes()),
        ],
    );

    let page = rig.search_page(vault, &query("absent term"), None, ALL);
    assert!(page.entries().is_empty(), "no hit");
    assert_eq!(page.next(), None, "no cursor");
    assert_eq!(page.last(), None, "no last entry");
    assert!(
        rig.search_all(vault, &query("lines")).is_empty(),
        "a term longer than the text it would be in"
    );
    assert!(
        rig.search_all(vault, &query("line two")).is_empty(),
        "words that are not together"
    );
}

/// A search keeps the entries that pass the filter: the source, the host, the
/// profile and the session, alone and together. Every entry holds the searched
/// word, so only the filter tells them apart.
///
/// Arrival order: 0 claude-code on `h1`, profile `p1`, session `s1`; 1
/// claude-code `h2` `p1` `s1`; 2 opencode `h1` no profile `s2`; 3 claude-code
/// `h1` `p2` `s2`; 4 opencode `h2` `p1` `s1` (the session text of entry 0 under
/// another source); 5 holds no needle, whatever its fields.
pub fn search_filters_by_source_host_profile_and_session<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let claude = Source::ClaudeCode;
    let opencode = Source::OpenCode;
    let make = |source: Source,
                host_text: &str,
                profile_text: Option<&str>,
                session_text: &str,
                raw_text: &str| {
        tweak(with_raw(&fx, raw_text.as_bytes()), |parts| {
            parts.source = source;
            parts.host = host(host_text);
            parts.profile = profile_text.map(profile);
            parts.session = session(session_text);
        })
    };
    let batch = vec![
        make(claude, "h1", Some("p1"), "s1", "a needle zero"),
        make(claude, "h2", Some("p1"), "s1", "a needle one"),
        make(opencode, "h1", None, "s2", "a needle two"),
        make(claude, "h1", Some("p2"), "s2", "a needle three"),
        make(opencode, "h2", Some("p1"), "s1", "a needle four"),
        make(claude, "h1", Some("p1"), "s1", "only hay"),
    ];
    let all = entry_ids(&batch);
    rig.put(vault, batch);
    // Newest first: the entries are written in falling order of arrival.
    let pick = |which: &[usize]| -> Vec<EntryId> { which.iter().map(|&i| all[i]).collect() };
    let run = |source: Option<Source>,
               host_text: Option<&str>,
               profile_text: Option<&str>,
               session_text: Option<&str>| {
        let filter = ok(
            "SearchFilter::new",
            SearchFilter::new(
                source,
                host_text.map(host),
                profile_text.map(profile),
                session_text.map(session),
                None,
                None,
            ),
        );
        let search = SearchQuery::new(search_text("needle"), filter);
        check_search_paging(&rig, vault, &search);
        ids(&rig.search_all(vault, &search))
    };

    assert_eq!(
        run(None, None, None, None),
        pick(&[4, 3, 2, 1, 0]),
        "no filter"
    );
    assert_eq!(
        run(Some(claude), None, None, None),
        pick(&[3, 1, 0]),
        "source"
    );
    assert_eq!(
        run(Some(opencode), None, None, None),
        pick(&[4, 2]),
        "other source"
    );
    assert_eq!(run(None, Some("h1"), None, None), pick(&[3, 2, 0]), "host");
    assert_eq!(
        run(None, None, Some("p1"), None),
        pick(&[4, 1, 0]),
        "profile"
    );
    assert_eq!(
        run(None, None, Some("p2"), None),
        pick(&[3]),
        "other profile"
    );
    assert_eq!(
        run(None, None, None, Some("s1")),
        pick(&[4, 1, 0]),
        "session"
    );
    assert_eq!(
        run(None, None, None, Some("s2")),
        pick(&[3, 2]),
        "other session"
    );
    assert_eq!(
        run(Some(claude), None, None, Some("s1")),
        pick(&[1, 0]),
        "source and session"
    );
    assert_eq!(
        run(None, Some("h1"), Some("p1"), None),
        pick(&[0]),
        "host and profile"
    );
    assert_eq!(
        run(Some(opencode), Some("h2"), None, Some("s1")),
        pick(&[4]),
        "source, host and session"
    );
    assert!(
        run(None, None, Some("nobody"), None).is_empty(),
        "a profile no entry has"
    );
    assert!(
        run(None, Some("h1"), Some("p2"), Some("s1")).is_empty(),
        "fields that no entry has together"
    );
}

/// A search keeps the entries whose time is in the window `since` (held) to
/// `until` (not held), at the effective time, the same rule a range scan keeps.
/// Every entry holds the searched word, so only the window tells them apart.
///
/// The batch is the one of [`scan_range_filters_by_source_and_time`], and the
/// expected sets are written out by hand, newest first.
pub fn search_filters_by_the_time_window<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let since = at(1_000);
    let until = at(2_000);
    let claude = Source::ClaudeCode;
    let batch = timed_batch(&fx, "needle ");
    let all = entry_ids(&batch);
    rig.put(vault, batch);
    let pick = |which: &[usize]| -> Vec<EntryId> { which.iter().map(|&i| all[i]).collect() };
    let run = |source: Option<Source>, since: Option<Timestamp>, until: Option<Timestamp>| {
        let filter = ok(
            "SearchFilter::new",
            SearchFilter::new(source, None, None, None, since, until),
        );
        let search = SearchQuery::new(search_text("needle"), filter);
        check_search_paging(&rig, vault, &search);
        ids(&rig.search_all(vault, &search))
    };

    assert_eq!(
        run(Some(claude), Some(since), Some(until)),
        pick(&[7, 4, 2, 0]),
        "claude-code in [1000, 2000)"
    );
    assert_eq!(
        run(None, Some(since), None),
        pick(&[8, 7, 5, 4, 2, 1, 0]),
        "since 1000 only"
    );
    assert_eq!(
        run(None, None, Some(until)),
        pick(&[8, 7, 6, 4, 3, 2, 0]),
        "until 2000 only"
    );
    assert_eq!(
        run(None, None, None),
        pick(&[8, 7, 6, 5, 4, 3, 2, 1, 0]),
        "no window"
    );
}

/// A search lists the entries newest first and pages: for every limit the pages
/// hold at most `limit` entries, `next` is `Some` exactly when more follow, the
/// page after a `next` holds the entries that arrived before it, and the pages
/// together are the whole answer. A `before` that names an entry the search
/// would not return still cuts the answer at that place in the arrival order.
pub fn search_lists_newest_first_and_pages<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let hit = |n: u32| with_raw(&fx, format!("a hit number {n}").as_bytes());
    let miss = |n: u32| with_raw(&fx, format!("a miss number {n}").as_bytes());
    let (m0, m1, m2, m3, m4, m5, m6) = (hit(0), hit(1), hit(2), hit(3), hit(4), hit(5), hit(6));
    let (n0, n1, n2) = (miss(0), miss(1), miss(2));
    // The arrival order, in two batches, with the misses in between.
    let arrival = vec![
        m0.clone(),
        n0,
        m1.clone(),
        m2.clone(),
        n1,
        m3.clone(),
        m4.clone(),
        m5.clone(),
        n2,
        m6.clone(),
    ];
    let mut seqs = stored_seqs(&rig.put(vault, arrival[..6].to_vec()));
    seqs.extend(stored_seqs(&rig.put(vault, arrival[6..].to_vec())));
    assert_eq!(seqs.len(), 10);
    let search = query("a hit number");

    let full = rig.search_all(vault, &search);
    assert_eq!(
        ids(&full),
        entry_ids(&[m6, m5, m4, m3.clone(), m2.clone(), m1.clone(), m0.clone()]),
        "newest first"
    );
    for limit in 1..=7 {
        let pages = rig.search_pages(vault, &search, nz(limit));
        assert_paging(&pages, nz(limit), &full);
    }

    // After the third hit of the first page, the hits that arrived before it.
    let page = rig.search_page(vault, &search, Some(full[2].search_cursor()), ALL);
    assert_eq!(
        ids(page.entries()),
        entry_ids(&[m3, m2.clone(), m1.clone(), m0.clone()]),
        "before the third entry returned"
    );
    assert_eq!(page.next(), None);

    // Before an entry that is no hit: the miss `n1`, which arrived between
    // `m2` and `m3`.
    let before_miss = SearchCursor::new(seqs[4]);
    let page = rig.search_page(vault, &search, Some(before_miss), ALL);
    assert_eq!(
        ids(page.entries()),
        entry_ids(&[m2, m1, m0]),
        "before a miss: the hits that arrived earlier"
    );

    // Before the first entry that arrived, nothing is left, and the cursor
    // leaves out the entry it names.
    let page = rig.search_page(vault, &search, Some(SearchCursor::new(seqs[0])), ALL);
    assert!(
        page.entries().is_empty(),
        "nothing arrived before the first"
    );
    assert_eq!(page.next(), None);
}

/// A search reads one vault: a vault with no entry answers an empty page with
/// no cursor, an entry put in the other vault is not found, and the same entry
/// in both vaults is found in each, once.
pub fn search_keeps_vaults_apart<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let [a, b] = rig.vaults;
    let e1 = with_raw(&fx, b"shared word one");
    let e2 = with_raw(&fx, b"shared word two");

    let empty = rig.search_page(b, &query("shared word"), None, ALL);
    assert!(empty.entries().is_empty(), "an empty vault has no hit");
    assert_eq!(empty.next(), None, "an empty vault has no cursor");
    assert_eq!(empty.last(), None, "an empty vault has no last entry");

    rig.put(a, vec![e1.clone()]);

    assert!(
        rig.search_all(b, &query("shared word")).is_empty(),
        "b holds nothing of a"
    );

    rig.put(b, vec![e1.clone(), e2.clone()]);
    assert_eq!(
        ids(&rig.search_all(a, &query("shared word"))),
        entry_ids(std::slice::from_ref(&e1))
    );
    assert_eq!(
        ids(&rig.search_all(b, &query("shared word"))),
        entry_ids(&[e2, e1]),
        "the entry in both vaults is found once in b"
    );
}

/// A NUL character is not part of the text a search reads
/// ([`Raw::search_text`](crate::domain::Raw::search_text)): a raw of `a`, a NUL
/// and `b` is found by `ab`, and `get_by_id` returns the bytes with the NUL.
pub fn a_nul_in_the_raw_is_not_part_of_the_search_text<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let with_nul = with_raw(&fx, b"a\0b");
    let other = with_raw(&fx, b"nothing here");
    rig.put(vault, vec![with_nul.clone(), other]);

    assert_eq!(
        ids(&rig.search_all(vault, &query("ab"))),
        entry_ids(std::slice::from_ref(&with_nul)),
        "a text across the NUL"
    );
    assert_eq!(
        ids(&rig.search_all(vault, &query("a"))),
        entry_ids(std::slice::from_ref(&with_nul)),
        "a text before the NUL"
    );
    let got = some(
        rig.get(vault, with_nul.entry_id()),
        "a stored entry is found by its identifier",
    );
    assert_eq!(
        got.entry().raw().as_bytes(),
        b"a\0b",
        "the bytes are as put"
    );
}

/// A raw that is not valid UTF-8 is read as its lossy text by a search (each
/// invalid sequence is U+FFFD), and `get_by_id` still returns the bytes as they
/// were put.
pub fn search_reads_a_raw_that_is_not_utf8_as_lossy_text<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let binary = with_raw(&fx, b"abc \xFF def");
    let other = with_raw(&fx, b"\xFF\xFE binary tail");
    let text = with_raw(&fx, b"plain def text");
    rig.put(vault, vec![binary.clone(), other.clone(), text.clone()]);
    let found = |term: &str| ids(&rig.search_all(vault, &query(term)));

    assert_eq!(
        found("def"),
        entry_ids(&[text, binary.clone()]),
        "the text around"
    );
    assert_eq!(
        found("abc"),
        entry_ids(std::slice::from_ref(&binary)),
        "the text before"
    );
    assert_eq!(
        found("tail"),
        entry_ids(std::slice::from_ref(&other)),
        "the text after"
    );
    assert_eq!(
        found("\u{FFFD}"),
        entry_ids(&[other.clone(), binary.clone()]),
        "the replacement character"
    );

    for sent in [&binary, &other] {
        let got = some(
            rig.get(vault, sent.entry_id()),
            "a stored entry is found by its identifier",
        );
        assert_eq!(
            got.entry().raw().as_bytes(),
            sent.raw().as_bytes(),
            "the bytes come back as put"
        );
    }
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
                    let batch: Vec<Entry> = (0..PER_BATCH).map(|_| fx.entry()).collect();
                    mine.extend(entry_ids(&batch));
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
                    seen.push((seq, entry.entry().entry_id()));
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

/// A search keeps to the tags the store derived for each entry (the rules of
/// Claude Code, `infra::derive`): one tag, several values of one name (any of
/// them), several names (all of them); a value is compared whole; an entry of
/// a harness without rules has no tag. With no tag filter the search answers as
/// before.
pub fn search_keeps_to_the_tags_of_an_entry<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let prompt = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"user","message":{"role":"user","content":"marker: please read the file"}}"#,
    );
    let call = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"/work/marker.rs"}}]}}"#,
    );
    let failed = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"marker missing","is_error":true}]}}"#,
    );
    let answer = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"The marker is gone."}]}}"#,
    );
    let reminder = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"user","isMeta":true,"message":{"role":"user","content":"a marker in a reminder"}}"#,
    );
    let traffic = line(
        &fx,
        "s-tags",
        "main",
        r#"{"type":"api-request-blob","message":{"content":[{"type":"text","text":"marker sent"}]}}"#,
    );
    let other_harness = tweak(
        line(
            &fx,
            "s-tags",
            "main",
            r#"{"type":"user","message":{"role":"user","content":"marker"}}"#,
        ),
        |parts| parts.source = Source::OpenCode,
    );
    rig.put(
        vault,
        vec![
            prompt.clone(),
            call.clone(),
            failed.clone(),
            answer.clone(),
            reminder.clone(),
            traffic.clone(),
            other_harness.clone(),
        ],
    );
    let find = |tags: &[&str]| ids(&rig.search_all(vault, &tagged("marker", tags, &[])));

    assert_eq!(
        find(&[]),
        entry_ids(&[
            other_harness,
            traffic.clone(),
            reminder.clone(),
            answer.clone(),
            failed.clone(),
            call.clone(),
            prompt.clone(),
        ]),
        "no tag filter: every hit"
    );
    assert_eq!(
        find(&["layer=conversation"]),
        entry_ids(&[
            reminder.clone(),
            answer.clone(),
            failed.clone(),
            call.clone(),
            prompt.clone(),
        ])
    );
    assert_eq!(
        find(&["speaker=user"]),
        entry_ids(std::slice::from_ref(&prompt))
    );
    assert_eq!(
        find(&["speaker=user", "speaker=assistant"]),
        entry_ids(&[answer, prompt.clone()]),
        "two values of one name: either"
    );
    assert_eq!(
        find(&["layer=conversation", "speaker=harness"]),
        entry_ids(&[reminder]),
        "two names: both"
    );
    assert_eq!(find(&["tool=Read"]), entry_ids(std::slice::from_ref(&call)));
    assert_eq!(find(&["path=/work/marker.rs"]), entry_ids(&[call]));
    assert_eq!(find(&["failed=true"]), entry_ids(&[failed]));
    assert_eq!(find(&["layer=api"]), entry_ids(&[traffic]));
    assert!(
        find(&["layer=conv"]).is_empty(),
        "a value is compared whole"
    );
    assert!(find(&["speaker=user", "tool=Read"]).is_empty());
    check_search_paging(&rig, vault, &tagged("marker", &["layer=conversation"], &[]));
}

/// A search keeps to the tags of each entry's session, folded from all its
/// entries across batches: the driver, the directory it started in, the paths
/// it touched, the title (the harness's over the first prompt), and the number
/// of its sub-agent streams. Entry tags and session tags combine.
pub fn search_keeps_to_the_tags_of_a_session<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let person_prompt = line(
        &fx,
        "s-person",
        "main",
        r#"{"type":"user","cwd":"/work/p","entrypoint":"cli","message":{"role":"user","content":"note one: fix the parser"}}"#,
    );
    let person_read = line(
        &fx,
        "s-person",
        "main",
        r#"{"type":"assistant","cwd":"/work/p","entrypoint":"cli","message":{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"file_path":"/work/p/a.rs"}}],"note":"note"}}"#,
    );
    let program_prompt = line(
        &fx,
        "s-program",
        "main",
        r#"{"type":"user","cwd":"/work/q","entrypoint":"sdk-cli","message":{"role":"user","content":"note two: run the check"}}"#,
    );
    rig.put(
        vault,
        vec![
            person_prompt.clone(),
            person_read.clone(),
            program_prompt.clone(),
        ],
    );
    let find = |entry: &[&str], session: &[&str]| {
        ids(&rig.search_all(vault, &tagged("note", entry, session)))
    };

    assert_eq!(
        find(&[], &["driver=person"]),
        entry_ids(&[person_read.clone(), person_prompt.clone()])
    );
    assert_eq!(
        find(&[], &["driver=automation"]),
        entry_ids(std::slice::from_ref(&program_prompt))
    );
    assert_eq!(
        find(&[], &["path=/work/p/a.rs"]),
        entry_ids(&[person_read.clone(), person_prompt.clone()]),
        "every entry of a session that touched the path"
    );
    assert_eq!(
        find(&[], &["directory=/work/q"]),
        entry_ids(std::slice::from_ref(&program_prompt))
    );
    assert_eq!(
        find(&[], &["title=note one: fix the parser"]),
        entry_ids(&[person_read.clone(), person_prompt.clone()]),
        "the first prompt is the title"
    );
    assert_eq!(
        find(&["speaker=user"], &["driver=person"]),
        entry_ids(std::slice::from_ref(&person_prompt)),
        "entry tags and session tags combine"
    );

    // Later batches: a sub-agent of the first session, and a title of the
    // harness for the second.
    let subagent = line(
        &fx,
        "s-person",
        "subagent:a1",
        r#"{"type":"user","isSidechain":true,"message":{"role":"user","content":"note: look around"}}"#,
    );
    let harness_title = line(
        &fx,
        "s-program",
        "main",
        r#"{"type":"ai-title","aiTitle":"Run the nightly check","note":"note"}"#,
    );
    rig.put(vault, vec![subagent.clone()]);
    rig.put(vault, vec![harness_title.clone()]);
    assert_eq!(
        find(&[], &["subagents=1"]),
        entry_ids(&[subagent.clone(), person_read.clone(), person_prompt.clone()])
    );
    assert_eq!(
        find(&[], &["subagent=subagent:a1"]),
        entry_ids(&[subagent.clone(), person_read.clone(), person_prompt.clone()]),
        "a sub-agent stream is a value of its session"
    );
    assert_eq!(
        find(&[], &["subagents=0"]),
        entry_ids(&[harness_title.clone(), program_prompt.clone()])
    );
    assert_eq!(
        find(&[], &["title=Run the nightly check"]),
        entry_ids(&[harness_title, program_prompt.clone()]),
        "the harness's title takes the place of the first prompt"
    );
    assert!(find(&[], &["title=note two: run the check"]).is_empty());
    assert_eq!(
        find(&["speaker=user"], &[]),
        entry_ids(&[program_prompt, person_prompt]),
        "the prompts of the main streams; a sub-agent's prompt is no user's"
    );
}

/// A search with a tag filter and no text finds every entry that passes the
/// filters, newest first, and pages like any search.
pub fn search_finds_by_tags_without_a_text<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let first = line(
        &fx,
        "s-plain",
        "main",
        r#"{"type":"user","message":{"role":"user","content":"alpha"}}"#,
    );
    let second = line(&fx, "s-plain", "main", r#"{"type":"mode","mode":"normal"}"#);
    let third = line(
        &fx,
        "s-plain",
        "main",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"beta"}]}}"#,
    );
    rig.put(vault, vec![first.clone(), second.clone(), third.clone()]);
    let conversation = tagged_only(&["layer=conversation"], &[]);
    assert_eq!(
        ids(&rig.search_all(vault, &conversation)),
        entry_ids(&[third, first])
    );
    assert_eq!(
        ids(&rig.search_all(vault, &tagged_only(&["layer=bookkeeping"], &[]))),
        entry_ids(&[second])
    );
    check_search_paging(&rig, vault, &conversation);
}

/// A search by time lists the entries that match newest first by effective
/// time (the event time, else the observed time), then by ingest sequence,
/// whatever order they arrived in; pages in every size with none skipped or
/// repeated; and `before` leaves out the entry it names and every one placed
/// after it. The same query by arrival lists them by arrival.
pub fn search_by_time_lists_by_effective_time_and_pages<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let make = |event: Option<i64>, observed: i64| {
        tweak(with_raw(&fx, b"a timed hit"), |parts| {
            parts.event_time = event.map(at);
            parts.observed_at = at(observed);
        })
    };
    // In arrival order; the effective time of each in the comment.
    let e300 = make(Some(300), 0); // 300
    let e100 = make(Some(100), 900); // 100
    let o200 = make(None, 200); // 200 (observed)
    let e200 = make(Some(200), 0); // 200, arrives after o200
    let e500 = make(Some(500), 0); // 500
    let o050 = make(None, 50); // 50 (observed)
    let miss = tweak(with_raw(&fx, b"no such text"), |parts| {
        parts.event_time = Some(at(400));
    });
    rig.put(vault, vec![e300.clone(), e100.clone(), o200.clone()]);
    rig.put(vault, vec![e200.clone(), e500.clone(), miss, o050.clone()]);
    let search = query("a timed hit");

    let full = rig.time_all(vault, &search);
    assert_eq!(
        ids(&full),
        entry_ids(&[
            e500.clone(),
            e300.clone(),
            e200.clone(),
            o200.clone(),
            e100.clone(),
            o050.clone(),
        ]),
        "newest first by time, the later arrival first among equal times"
    );
    for limit in 1..=6 {
        let pages = rig.time_pages(vault, &search, nz(limit));
        assert_paging(&pages, nz(limit), &full);
    }
    let third = some(full.get(2), "a third entry");
    let page = rig.time_page(vault, &search, Some(third.time_cursor()), ALL);
    assert_eq!(
        ids(page.entries()),
        entry_ids(&[o200.clone(), e100.clone(), o050.clone()]),
        "before the third: the entries placed before it"
    );
    assert_eq!(page.next(), None);
    assert_eq!(
        ids(&rig.search_all(vault, &search)),
        entry_ids(&[o050, e500, e200, o200, e100, e300]),
        "the same query by arrival, newest first"
    );
}

/// A page limit large enough to hold a whole scan.
const ALL: NonZeroU32 = NonZeroU32::MAX;

/// The most pages a read may take to reach its end, so that a store that never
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

impl<C: PageCursor> Seen<C> {
    fn of(page: Page<C>) -> Self {
        let next = page.next();
        let last = page.last();
        Self {
            entries: page.into_entries(),
            next,
            last,
        }
    }
}

/// Every page of a read, following `next`: `fetch` reads the page after the
/// cursor it is given.
fn follow<C: PageCursor + Clone>(
    what: &str,
    mut fetch: impl FnMut(Option<C>) -> Page<C>,
) -> Vec<Seen<C>> {
    let mut seen = Vec::new();
    let mut after: Option<C> = None;
    for _ in 0..MAX_PAGES {
        let page = Seen::of(fetch(after.clone()));
        after = page.next.clone();
        seen.push(page);
        if after.is_none() {
            return seen;
        }
    }
    panic!("{what} did not end after {MAX_PAGES} pages");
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

    fn put(&self, vault: VaultId, batch: Vec<Entry>) -> PutOutcome {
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
        scan: &SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Page<SessionCursor> {
        ok(
            "scan_session",
            self.h
                .block_on(self.store.scan_session(vault, scan.clone(), after, limit)),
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

    fn search_page(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        before: Option<SearchCursor>,
        limit: NonZeroU32,
    ) -> Page<SearchCursor> {
        ok(
            "search",
            self.h
                .block_on(self.store.search(vault, query, limit, before)),
        )
    }

    /// Every page of a session scan, following `next`.
    fn session_pages(
        &self,
        vault: VaultId,
        scan: &SessionScan,
        limit: NonZeroU32,
    ) -> Vec<Seen<SessionCursor>> {
        follow("a session scan", |after| {
            self.session_page(vault, scan, after, limit)
        })
    }

    /// Every page of a range scan, following `next`.
    fn range_pages(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        limit: NonZeroU32,
    ) -> Vec<Seen<RangeCursor>> {
        follow("a range scan", |after| {
            self.range_page(vault, filter, after, limit)
        })
    }

    /// Every page of a search, following `next`.
    fn search_pages(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
    ) -> Vec<Seen<SearchCursor>> {
        follow("a search", |before| {
            self.search_page(vault, query, before, limit)
        })
    }

    fn session_all(&self, vault: VaultId, scan: &SessionScan) -> Vec<StoredEntry> {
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

    fn search_all(&self, vault: VaultId, query: &SearchQuery) -> Vec<StoredEntry> {
        self.search_pages(vault, query, ALL)
            .into_iter()
            .flat_map(|page| page.entries)
            .collect()
    }

    fn time_page(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        before: Option<TimeCursor>,
        limit: NonZeroU32,
    ) -> Page<TimeCursor> {
        ok(
            "search_by_time",
            self.h
                .block_on(self.store.search_by_time(vault, query, limit, before)),
        )
    }

    /// Every page of a search by time, following `next`.
    fn time_pages(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
    ) -> Vec<Seen<TimeCursor>> {
        follow("a search by time", |before| {
            self.time_page(vault, query, before, limit)
        })
    }

    fn time_all(&self, vault: VaultId, query: &SearchQuery) -> Vec<StoredEntry> {
        self.time_pages(vault, query, ALL)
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

/// Checks the pages of one read against the whole read: each page holds at most
/// `limit` entries, a page that continues is full and its `next` is its `last`,
/// the final page has no `next` and has a `last`, and together the pages are
/// the whole read.
fn assert_paging<C: Debug + PartialEq>(pages: &[Seen<C>], limit: NonZeroU32, full: &[StoredEntry]) {
    let limit = ok("a limit as usize", usize::try_from(limit.get()));
    let (final_page, earlier) = some(pages.split_last(), "a read has at least one page");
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
        "the final page has a last unless the read is empty"
    );
    let together: Vec<StoredEntry> = pages
        .iter()
        .flat_map(|page| page.entries.iter().cloned())
        .collect();
    assert_eq!(together, full, "the pages together are the whole read");
}

/// Pages a search with every limit up to the size of its answer, and checks
/// each against the whole answer.
fn check_search_paging<H: Harness>(rig: &Rig<'_, H>, vault: VaultId, search: &SearchQuery) {
    let full = rig.search_all(vault, search);
    let most = ok("a count", u32::try_from(full.len())).max(2);
    for limit in 1..=most {
        assert_paging(
            &rig.search_pages(vault, search, nz(limit)),
            nz(limit),
            &full,
        );
    }
}

/// Checks that `got` holds every entry of `put` with the same times.
fn assert_times(via: &str, got: &[StoredEntry], put: &[Entry]) {
    assert_eq!(got.len(), put.len(), "{via}: every entry comes back");
    for sent in put {
        let back = some(
            got.iter()
                .find(|stored| stored.entry().entry_id() == sent.entry_id()),
            &format!("{via}: every entry that was put"),
        );
        assert_eq!(
            back.entry().event_time(),
            sent.event_time(),
            "{via}: event time"
        );
        assert_eq!(
            back.entry().observed_at(),
            sent.observed_at(),
            "{via}: observed time"
        );
        assert_eq!(
            back.entry().source_updated_at(),
            sent.source_updated_at(),
            "{via}: source update time"
        );
    }
}

/// The identifiers of the stored entries, in order.
fn ids(entries: &[StoredEntry]) -> Vec<EntryId> {
    entries
        .iter()
        .map(|stored| stored.entry().entry_id())
        .collect()
}

/// The identifiers of the entries, in order.
fn entry_ids(entries: &[Entry]) -> Vec<EntryId> {
    entries.iter().map(Entry::entry_id).collect()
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

fn host(text: &str) -> Host {
    ok("a host", Host::new(text))
}

fn profile(text: &str) -> Profile {
    ok("a profile", Profile::new(text))
}

fn session(text: &str) -> SessionId {
    ok("a session", SessionId::new(text))
}

fn stream(text: &str) -> StreamId {
    ok("a stream", StreamId::new(text))
}

fn slot(text: &str) -> SlotId {
    ok("a slot", SlotId::new(text))
}

fn hint(text: &str) -> WorkspaceHint {
    ok("a workspace hint", WorkspaceHint::new(text))
}

fn raw(bytes: &[u8]) -> Raw {
    ok("a raw entry", Raw::new(bytes.to_vec()))
}

fn search_text(text: &str) -> SearchText {
    ok("a search text", SearchText::new(text))
}

/// A search for `text` with no filter.
fn query(text: &str) -> SearchQuery {
    SearchQuery::new(search_text(text), SearchFilter::default())
}

/// A tag filter of tags written `name=value`.
fn tag_filter(tags: &[&str]) -> TagFilter {
    tags.iter()
        .map(|text| ok("a tag", text.parse::<Tag>()))
        .collect()
}

/// A search for `text` whose entries have `tags` and whose sessions have
/// `session_tags`.
fn tagged(text: &str, tags: &[&str], session_tags: &[&str]) -> SearchQuery {
    ok(
        "a tagged query",
        SearchQuery::tagged(
            Some(search_text(text)),
            SearchFilter::default(),
            tag_filter(tags),
            tag_filter(session_tags),
        ),
    )
}

/// A search with no text, by tags alone.
fn tagged_only(tags: &[&str], session_tags: &[&str]) -> SearchQuery {
    ok(
        "a query by tags",
        SearchQuery::tagged(
            None,
            SearchFilter::default(),
            tag_filter(tags),
            tag_filter(session_tags),
        ),
    )
}

/// A new entry of Claude Code in `session` and `stream` whose raw bytes are
/// `raw`: a line written by hand in the form of the harness's records.
fn line(fx: &Fixtures, session_text: &str, stream_text: &str, raw_text: &str) -> Entry {
    tweak(fx.entry(), |parts| {
        parts.session = session(session_text);
        parts.stream = stream(stream_text);
        parts.raw = raw(raw_text.as_bytes());
    })
}

/// The scan of the session an entry is in, over all its streams.
fn scan_of(entry: &Entry) -> SessionScan {
    SessionScan {
        source: entry.source(),
        session: entry.session().clone(),
        stream: None,
    }
}

/// The entry with a change made to its parts.
fn tweak(entry: Entry, change: impl FnOnce(&mut EntryParts)) -> Entry {
    let mut parts = entry.into_parts();
    change(&mut parts);
    Entry::new(parts)
}

/// A new entry of the default session and stream with `bytes` as its raw
/// bytes.
fn with_raw(fx: &Fixtures, bytes: &[u8]) -> Entry {
    tweak(fx.entry(), |parts| parts.raw = raw(bytes))
}

/// A new entry of the default session, in a stream position the case gives.
fn placed(fx: &Fixtures, stream: &StreamId, seq: i64) -> Entry {
    tweak(fx.entry(), |parts| {
        parts.stream = stream.clone();
        parts.seq = Sequence::new(seq);
    })
}

/// The entries of the time cases, in arrival order, with `prefix` before the
/// text of each. Where each stands for a window of [1000, 2000), by effective
/// time:
///
/// ```text
/// 0 claude-code event 1000                in (at since)
/// 1 claude-code event 2000                out (at until)
/// 2 claude-code event 1999                in (just before until)
/// 3 claude-code event 999                 out (just before since)
/// 4 claude-code no event, observed 1500   in (observed inside)
/// 5 claude-code no event, observed 2500   out (observed after)
/// 6 claude-code event 500, observed 1500  out (event before, observed inside)
/// 7 claude-code event 1500, observed 9000 in (event inside, observed after)
/// 8 opencode    event 1500, observed 1500 in (inside, another source)
/// ```
fn timed_batch(fx: &Fixtures, prefix: &str) -> Vec<Entry> {
    // The raw text is the same for every entry: the slot, which the fixture
    // numbers, tells their identifiers apart.
    let make = |source: Source, event: Option<i64>, observed: i64| {
        tweak(with_raw(fx, format!("{prefix}timed").as_bytes()), |parts| {
            parts.source = source;
            parts.event_time = event.map(at);
            parts.observed_at = at(observed);
        })
    };
    let claude = Source::ClaudeCode;
    vec![
        make(claude, Some(1_000), 0),
        make(claude, Some(2_000), 0),
        make(claude, Some(1_999), 0),
        make(claude, Some(999), 0),
        make(claude, None, 1_500),
        make(claude, None, 2_500),
        make(claude, Some(500), 1_500),
        make(claude, Some(1_500), 9_000),
        make(Source::OpenCode, Some(1_500), 1_500),
    ]
}

/// Makes entries with identifiers from a counter, so no two are alike.
struct Fixtures {
    next: AtomicU64,
}

impl Fixtures {
    fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// A new entry of claude-code in the default session and stream, at
    /// sequence 0, with no event time. Its slot and its raw text come from the
    /// counter, so its identifier is its own.
    fn entry(&self) -> Entry {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: host("host-a"),
            profile: None,
            session: session("session-a"),
            parent_session: None,
            stream: stream("stream-b"),
            slot: slot(&format!("slot-{n}")),
            seq: Sequence::new(0),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: at(1),
            raw: raw(format!("fixture entry {n}").as_bytes()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use super::super::{EntryIdSet, Holding, PutPlan, StoreError};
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

        fn put(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
            let nth = self.batches.fetch_add(1, Ordering::SeqCst) + 1;
            let (plan, firsts) = PutPlan::from_batch(batch);
            let mut taken = Vec::new();
            {
                let mut state = self.state();
                for entry in firsts {
                    let held = state.vaults.get(&vault).is_some_and(|rows| {
                        rows.iter()
                            .any(|row| row.entry().entry_id() == entry.entry_id())
                    });
                    if held {
                        continue;
                    }
                    state.last += 1;
                    let seq = IngestSeq::new(state.last).expect("the counter starts at 1");
                    taken.push(StoredEntry::new(entry, seq, at(0)));
                }
            }
            if nth.is_multiple_of(2) {
                thread::sleep(Duration::from_millis(2));
            }
            let outcome = plan.finish(
                taken
                    .iter()
                    .map(|stored| (stored.entry().entry_id(), stored.ingest_seq())),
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
            batch: Vec<Entry>,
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
                .find(|row| row.entry().entry_id() == entry_id))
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
                .filter(|row| scan.matches(row.entry()))
                .collect();
            rows.sort_by_key(StoredEntry::session_cursor);
            let rows = rows
                .into_iter()
                .filter(|row| {
                    after
                        .as_ref()
                        .is_none_or(|cursor| row.session_cursor() > *cursor)
                })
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
                .filter(|row| filter.matches(row.entry()))
                .take(over_fetch(limit))
                .collect();
            Ok(Page::from_overfetch(rows, limit))
        }

        async fn search(
            &self,
            vault: VaultId,
            query: &SearchQuery,
            limit: NonZeroU32,
            before: Option<SearchCursor>,
        ) -> Result<Page<SearchCursor>, StoreError> {
            let rows = self
                .rows(vault)
                .into_iter()
                .rev()
                .filter(|row| before.is_none_or(|cursor| row.search_cursor() < cursor))
                .filter(|row| query.matches(row.entry(), &[], &[]))
                .take(over_fetch(limit))
                .collect();
            Ok(Page::from_overfetch(rows, limit))
        }

        async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
            let rows = self.rows(vault);
            let held = ids
                .ids()
                .iter()
                .filter(|id| rows.iter().any(|row| row.entry().entry_id() == **id))
                .copied();
            Holding::from_rows(ids, held)
        }

        // The concurrent case reads no search by time.
        async fn search_by_time(
            &self,
            _vault: VaultId,
            _query: &SearchQuery,
            limit: NonZeroU32,
            _before: Option<TimeCursor>,
        ) -> Result<Page<TimeCursor>, StoreError> {
            Ok(Page::from_overfetch(Vec::new(), limit))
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
