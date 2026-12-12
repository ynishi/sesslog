//! An entry sealed with this crate, carried through the in-memory store and the
//! stream format of `sesslog-core`, opens to what was sealed.
//!
//! This is an integration test of `sesslog-crypto` because `sesslog-core` does
//! not depend on the crypto crate; the tests compose the core's carriers with
//! [`seal`] and [`open`].
//!
//! - A store gives an envelope back as it was put: `get_by_id`, `scan_session`
//!   and `scan_range` each return envelopes that open, for entries with no event
//!   time, with times of every microsecond digit, before 1970, and at the
//!   earliest and latest time of the domain.
//! - The stream writer and reader carry stored entries and unnumbered
//!   envelopes to the end of a stream, and they open.
//! - An export and an import, from one store through a stream into another,
//!   keeps the entries openable.
//! - A property test holds the whole path to any event time and observed time.
//! - A control moves a time by one microsecond, or cuts it to the millisecond,
//!   and the envelope no longer opens: a carrier that rounded or shifted a time
//!   would fail the tests above in the same way.

use std::num::NonZeroU32;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use sesslog_core::app::contract::block_on_ready;
use sesslog_core::app::{RangeFilter, SessionScan, Store, StoredEntry};
use sesslog_core::domain::{Envelope, EnvelopeParts, Sequence, Source, SourceVersion, Timestamp};
use sesslog_core::infra::InMemoryStore;
use sesslog_core::infra::stream::{StreamReader, StreamWriter};
use sesslog_crypto::{
    EntryHeader, EnvelopeError, EnvelopeField, Keyring, RandomError, RandomSource, RawEntry,
    RawSessionId, RawStreamId, SlotId, open, seal,
};

/// A test-only random source: its bytes count up and wrap at 256.
struct Counting(u8);

impl RandomSource for Counting {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn keyring() -> Keyring {
    Keyring::create(&mut Counting(1)).unwrap()
}

fn time(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap()
}

fn store() -> InMemoryStore {
    InMemoryStore::new(|| time(1_700_000_000_000_000))
}

fn limit() -> NonZeroU32 {
    NonZeroU32::new(10_000).unwrap()
}

/// An entry of one source, session and stream; `slot` tells entries apart.
fn entry(event: Option<Timestamp>, observed: Timestamp, slot: &str) -> RawEntry {
    RawEntry {
        header: EntryHeader {
            source: Source::ClaudeCode,
            session: RawSessionId::new("session-1".to_owned()).unwrap(),
            stream: RawStreamId::new("main".to_owned()).unwrap(),
            parent_session: None,
            slot: SlotId::new(slot.to_owned()).unwrap(),
            host: "host-1".to_owned(),
            profile: None,
            workspace_hint: None,
            source_updated_at: None,
        },
        raw: format!(r#"{{"slot":"{slot}"}}"#).into_bytes(),
        source_version: SourceVersion::from_harness("2.0.1"),
        seq: Sequence::new(1),
        event_time: event,
        observed_at: observed,
    }
}

/// Entries with the times the tests are about, each in a slot of its own.
fn entries() -> Vec<RawEntry> {
    let times = [
        (None, 1_700_000_001_654_321),
        (Some(1_700_000_000_123_457), 1_700_000_001_654_321),
        (Some(1_234_567_890_123_456), 1_234_567_890_654_321),
        (Some(-1), -86_400_000_001),
        (Some(-86_400_000_001), -1),
        (None, Timestamp::MIN.unix_micros()),
        (None, Timestamp::MAX.unix_micros()),
        (
            Some(Timestamp::MIN.unix_micros()),
            Timestamp::MAX.unix_micros(),
        ),
        (
            Some(Timestamp::MAX.unix_micros()),
            Timestamp::MIN.unix_micros(),
        ),
    ];
    times
        .iter()
        .enumerate()
        .map(|(index, &(event, observed))| {
            entry(event.map(time), time(observed), &format!("line:{index}"))
        })
        .collect()
}

fn seal_all(keyring: &Keyring, entries: &[RawEntry]) -> Vec<Envelope> {
    let mut rng = Counting(100);
    entries
        .iter()
        .map(|entry| seal(keyring, entry, &mut rng).unwrap())
        .collect()
}

/// The envelope opens, and to what was sealed.
fn assert_opens(keyring: &Keyring, envelope: &Envelope, sealed: &RawEntry) {
    let opened = open(keyring, envelope).unwrap();
    assert_eq!(opened.header, sealed.header);
    assert_eq!(opened.raw, sealed.raw);
    assert_eq!(opened.source_version, sealed.source_version);
    assert_eq!(opened.seq, sealed.seq);
    assert_eq!(opened.event_time, sealed.event_time);
    assert_eq!(opened.observed_at, sealed.observed_at);
}

/// Every envelope of `got` is one of `sealed`, opens to it, and none is missing.
fn assert_all_open(
    keyring: &Keyring,
    sealed: &[RawEntry],
    envelopes: &[Envelope],
    got: &[Envelope],
) {
    assert_eq!(got.len(), sealed.len());
    for (entry, envelope) in sealed.iter().zip(envelopes) {
        let back = got
            .iter()
            .find(|back| back.entry_id() == envelope.entry_id())
            .expect("an entry is missing");
        assert_opens(keyring, back, entry);
    }
}

fn put(store: &InMemoryStore, keyring: &Keyring, envelopes: &[Envelope]) {
    let outcome = block_on_ready(store.put_batch(keyring.vault_id(), envelopes.to_vec())).unwrap();
    assert_eq!(outcome.stored().len(), envelopes.len());
}

fn get_by_id(store: &InMemoryStore, keyring: &Keyring, envelopes: &[Envelope]) -> Vec<Envelope> {
    envelopes
        .iter()
        .map(|envelope| {
            block_on_ready(store.get_by_id(keyring.vault_id(), envelope.entry_id()))
                .unwrap()
                .expect("a stored entry is missing")
                .into_envelope()
        })
        .collect()
}

fn scan_session(store: &InMemoryStore, keyring: &Keyring, first: &Envelope) -> Vec<StoredEntry> {
    let scan = SessionScan {
        source: first.source(),
        session_key: first.session_key(),
        stream_key: None,
    };
    block_on_ready(store.scan_session(keyring.vault_id(), scan, None, limit()))
        .unwrap()
        .into_entries()
}

fn scan_range(store: &InMemoryStore, keyring: &Keyring) -> Vec<StoredEntry> {
    block_on_ready(store.scan_range(keyring.vault_id(), RangeFilter::default(), None, limit()))
        .unwrap()
        .into_entries()
}

fn envelopes_of(stored: &[StoredEntry]) -> Vec<Envelope> {
    stored
        .iter()
        .map(|entry| entry.envelope().clone())
        .collect()
}

/// Writes `stored` as stored records and `unnumbered` as envelopes no store
/// numbered, and ends the stream.
fn write_stream(keyring: &Keyring, stored: &[StoredEntry], unnumbered: &[Envelope]) -> Vec<u8> {
    let mut writer = StreamWriter::new(Vec::new(), keyring.vault_id()).unwrap();
    for entry in stored {
        writer.write_stored(entry).unwrap();
    }
    for envelope in unnumbered {
        writer.write_envelope(envelope).unwrap();
    }
    writer.finish().unwrap()
}

/// Reads every record of a whole stream, and then the end.
fn read_stream(bytes: &[u8]) -> Vec<Envelope> {
    let mut reader = StreamReader::new(bytes).unwrap();
    let mut envelopes = Vec::new();
    while let Some(envelope) = reader.next_record().unwrap() {
        envelopes.push(envelope);
    }
    assert!(reader.next_record().unwrap().is_none());
    envelopes
}

#[test]
fn entries_open_after_the_store_gives_them_back() {
    let keyring = keyring();
    let sealed = entries();
    let envelopes = seal_all(&keyring, &sealed);
    let store = store();
    put(&store, &keyring, &envelopes);

    assert_all_open(
        &keyring,
        &sealed,
        &envelopes,
        &get_by_id(&store, &keyring, &envelopes),
    );
    assert_all_open(
        &keyring,
        &sealed,
        &envelopes,
        &envelopes_of(&scan_session(&store, &keyring, &envelopes[0])),
    );
    assert_all_open(
        &keyring,
        &sealed,
        &envelopes,
        &envelopes_of(&scan_range(&store, &keyring)),
    );
}

#[test]
fn entries_open_after_the_stream_writes_and_reads_them() {
    let keyring = keyring();
    let sealed = entries();
    let envelopes = seal_all(&keyring, &sealed);
    let store = store();
    put(&store, &keyring, &envelopes);
    let stored = scan_range(&store, &keyring);

    let bytes = write_stream(&keyring, &stored, &envelopes);
    let read = read_stream(&bytes);

    // The stored records come first, then the unnumbered ones.
    assert_eq!(read.len(), 2 * sealed.len());
    let (from_stored, from_unnumbered) = read.split_at(sealed.len());
    assert_all_open(&keyring, &sealed, &envelopes, from_stored);
    assert_all_open(&keyring, &sealed, &envelopes, from_unnumbered);
}

#[test]
fn an_export_and_an_import_keep_the_entries_openable() {
    let keyring = keyring();
    let sealed = entries();
    let envelopes = seal_all(&keyring, &sealed);
    let from = store();
    put(&from, &keyring, &envelopes);

    let bytes = write_stream(&keyring, &scan_range(&from, &keyring), &[]);
    let imported = read_stream(&bytes);

    let to = store();
    put(&to, &keyring, &imported);
    assert_all_open(
        &keyring,
        &sealed,
        &envelopes,
        &get_by_id(&to, &keyring, &envelopes),
    );
}

#[test]
fn any_event_time_and_observed_time_survive_the_whole_path() {
    let keyring = keyring();
    let micros = Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros();
    let strategy = (proptest::option::of(micros.clone()), micros);
    let config = Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new(config)
        .run(&strategy, |(event, observed)| {
            let sealed = entry(event.map(time), time(observed), "line:0");
            let envelope = seal(&keyring, &sealed, &mut Counting(7)).unwrap();

            // A fresh store each case: the entry identifier does not depend on
            // time, so a reused store would skip a later case as stored.
            let store = store();
            put(&store, &keyring, std::slice::from_ref(&envelope));
            let stored = block_on_ready(store.get_by_id(keyring.vault_id(), envelope.entry_id()))
                .unwrap()
                .unwrap();

            let bytes = write_stream(&keyring, &[stored], &[]);
            let read = read_stream(&bytes);
            prop_assert_eq!(read.len(), 1);
            let opened = open(&keyring, &read[0]).unwrap();
            prop_assert_eq!(opened.event_time, sealed.event_time);
            prop_assert_eq!(opened.observed_at, sealed.observed_at);
            Ok(())
        })
        .unwrap();
}

/// An envelope that went through the store and the stream, with times away
/// from the ends of the domain that are not whole milliseconds.
fn envelope_from_the_path(keyring: &Keyring) -> Envelope {
    let sealed = entry(
        Some(time(1_700_000_000_123_457)),
        time(1_700_000_001_654_321),
        "line:0",
    );
    let envelope = seal(keyring, &sealed, &mut Counting(7)).unwrap();
    let store = store();
    put(&store, keyring, std::slice::from_ref(&envelope));
    let read = read_stream(&write_stream(keyring, &scan_range(&store, keyring), &[]));
    let envelope = read.into_iter().next().unwrap();
    assert_opens(keyring, &envelope, &sealed);
    envelope
}

/// The time one microsecond later.
fn moved(at: Timestamp) -> Timestamp {
    time(at.unix_micros() + 1)
}

/// The time cut to the millisecond; the times of the path are not whole
/// milliseconds, so this changes them.
fn cut(at: Timestamp) -> Timestamp {
    let micros = at.unix_micros();
    assert_ne!(micros % 1000, 0);
    time(micros - micros % 1000)
}

/// An envelope from the path with one time changed does not open, and the
/// refusal names that field.
fn assert_refused(change: impl FnOnce(&mut EnvelopeParts), field: EnvelopeField) {
    let keyring = keyring();
    let mut parts = envelope_from_the_path(&keyring).into_parts();
    change(&mut parts);
    assert_eq!(
        open(&keyring, &Envelope::new(parts)).unwrap_err(),
        EnvelopeError::Mismatch { what: field }
    );
}

#[test]
fn an_event_time_moved_by_a_microsecond_does_not_open() {
    assert_refused(
        |parts| parts.event_time = parts.event_time.map(moved),
        EnvelopeField::EventTime,
    );
}

#[test]
fn an_event_time_cut_to_the_millisecond_does_not_open() {
    assert_refused(
        |parts| parts.event_time = parts.event_time.map(cut),
        EnvelopeField::EventTime,
    );
}

#[test]
fn an_observed_time_moved_by_a_microsecond_does_not_open() {
    assert_refused(
        |parts| parts.observed_at = moved(parts.observed_at),
        EnvelopeField::ObservedAt,
    );
}

#[test]
fn an_observed_time_cut_to_the_millisecond_does_not_open() {
    assert_refused(
        |parts| parts.observed_at = cut(parts.observed_at),
        EnvelopeField::ObservedAt,
    );
}
