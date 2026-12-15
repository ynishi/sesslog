//! Entries and values for the unit tests of this module's files, built by hand
//! from invented text.

use std::num::NonZeroU32;

use crate::domain::{
    Entry, EntryParts, Host, IngestSeq, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source,
    StreamId, Timestamp,
};

/// The value a fixture is built from, or a panic that says what refused it: a
/// fixture that cannot be built is a mistake in the test, not a case of it.
fn must<T, E: std::fmt::Debug>(built: Result<T, E>) -> T {
    match built {
        Ok(value) => value,
        Err(refusal) => panic!("a fixture value was refused: {refusal:?}"),
    }
}

pub(crate) fn time(micros: i64) -> Timestamp {
    must(Timestamp::from_unix_micros(micros))
}

pub(crate) fn ingest(n: i64) -> IngestSeq {
    must(IngestSeq::new(n))
}

pub(crate) fn limit(n: u32) -> NonZeroU32 {
    must(NonZeroU32::new(n).ok_or("a limit of zero"))
}

pub(crate) fn stream(text: &str) -> StreamId {
    must(StreamId::new(text))
}

pub(crate) fn session(text: &str) -> SessionId {
    must(SessionId::new(text))
}

/// An entry with number `n`: its text is `entry n`, its slot `slot-n`, its
/// sequence `n`; claude-code, host `host-a`, session `session-a`, stream
/// `main`, no event time, observed at time 0.
pub(crate) fn entry(n: u8) -> Entry {
    entry_with_raw(format!("entry {n}").as_bytes(), n)
}

/// An entry like [`entry`] with `raw` as its bytes, and `n` for its slot and
/// sequence.
pub(crate) fn entry_with_raw(raw: &[u8], n: u8) -> Entry {
    Entry::new(EntryParts {
        schema_version: SchemaVersion::V1,
        source: Source::ClaudeCode,
        source_version: None,
        host: must(Host::new("host-a")),
        profile: None,
        session: session("session-a"),
        parent_session: None,
        stream: stream("main"),
        slot: must(SlotId::new(format!("slot-{n}"))),
        seq: Sequence::new(i64::from(n)),
        workspace_hint: None,
        source_updated_at: None,
        event_time: None,
        observed_at: time(0),
        raw: must(Raw::new(raw.to_vec())),
    })
}

/// The entry with a change made to its parts.
pub(crate) fn tweak(entry: Entry, change: impl FnOnce(&mut EntryParts)) -> Entry {
    let mut parts = entry.into_parts();
    change(&mut parts);
    Entry::new(parts)
}

/// An entry of `source` whose times are the given microseconds.
pub(crate) fn entry_at(source: Source, event: Option<i64>, observed: i64) -> Entry {
    tweak(entry(1), |parts| {
        parts.source = source;
        parts.event_time = event.map(time);
        parts.observed_at = time(observed);
    })
}

/// An entry of `source` in the session `session_text` and the stream
/// `stream_text`.
pub(crate) fn entry_in(source: Source, session_text: &str, stream_text: &str) -> Entry {
    tweak(entry(1), |parts| {
        parts.source = source;
        parts.session = session(session_text);
        parts.stream = stream(stream_text);
    })
}
