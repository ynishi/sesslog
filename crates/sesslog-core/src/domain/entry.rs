//! The entry: one log line of a harness, with where it came from, and its
//! identifier.

use sha2::{Digest, Sha256};

use super::ids::EntryId;
use super::raw::Raw;
use super::schema::SchemaVersion;
use super::sequence::{RawSize, Sequence};
use super::source::{Source, SourceVersion};
use super::text::{Host, Profile, SessionId, SlotId, StreamId, WorkspaceHint};
use super::time::Timestamp;

/// The text that starts the input of an entry identifier, with the version of
/// the formula. A changed formula gets a new version, so two formulas never
/// hash the same input.
const ENTRY_LABEL: &[u8] = b"sesslog:entry:v1\0";

/// Separates the parts of the input of an entry identifier. No part holds a NUL
/// (the labels refuse it, a source name has none), so the parts cannot be moved
/// across a separator to make the same input.
const SEPARATOR: [u8; 1] = [0];

impl EntryId {
    /// The identifier of an entry: the SHA-256 of
    /// `"sesslog:entry:v1\0"`, the source's name, the session, the stream and
    /// the slot, each followed by a NUL byte, and then the raw bytes.
    ///
    /// It depends on those five and on nothing else: not the host, the profile,
    /// the workspace hint, the parent session, the source's update time or any
    /// time. The same raw entry in the same slot has the same identifier on
    /// every machine, and a changed raw entry in the same slot has another
    /// identifier. [`Entry::new`] calls it, so an entry whose identifier
    /// disagrees with its content cannot be built.
    pub fn of(
        source: Source,
        session: &SessionId,
        stream: &StreamId,
        slot: &SlotId,
        raw: &Raw,
    ) -> EntryId {
        let mut hasher = Sha256::new();
        hasher.update(ENTRY_LABEL);
        hasher.update(source.as_str().as_bytes());
        hasher.update(SEPARATOR);
        hasher.update(session.as_str().as_bytes());
        hasher.update(SEPARATOR);
        hasher.update(stream.as_str().as_bytes());
        hasher.update(SEPARATOR);
        hasher.update(slot.as_str().as_bytes());
        hasher.update(SEPARATOR);
        hasher.update(raw.as_bytes());
        let digest: [u8; EntryId::LEN] = hasher.finalize().into();
        EntryId::from_array(digest)
    }
}

/// The parts of an entry, one public field each.
///
/// It exists to build an [`Entry`] with [`Entry::new`] (a constructor of this
/// many arguments could not be read at a call) and to take one apart with
/// [`Entry::into_parts`]. Every field is already a checked type, so a public
/// field bypasses no rule; an entry itself keeps the parts private.
///
/// The entry identifier is not a part: it is derived from the parts. The ingest
/// sequence and the time of ingest are given by the store, and are not parts
/// of an entry either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryParts {
    /// The schema this entry is written in.
    pub schema_version: SchemaVersion,
    /// The harness the entry came from.
    pub source: Source,
    /// The version the harness wrote, or `None` when it wrote none.
    pub source_version: Option<SourceVersion>,
    /// The machine the entry was read on.
    pub host: Host,
    /// The account or profile of the harness the entry was read under, if any.
    pub profile: Option<Profile>,
    /// What the harness calls the session the entry belongs to.
    pub session: SessionId,
    /// The session this one was started from, if the entry says.
    pub parent_session: Option<SessionId>,
    /// The stream within the session.
    pub stream: StreamId,
    /// The slot within the stream, shared by an entry and its later revisions.
    pub slot: SlotId,
    /// The position of the entry within the stream, as the harness gave it.
    pub seq: Sequence,
    /// A hint at the workspace the session ran in, if any.
    pub workspace_hint: Option<WorkspaceHint>,
    /// When the source last updated the entry, if it says.
    pub source_updated_at: Option<Timestamp>,
    /// When the event happened, if the entry says; `None` when it does not.
    pub event_time: Option<Timestamp>,
    /// When the collector observed the entry, which always exists.
    pub observed_at: Timestamp,
    /// The bytes of the entry as the harness wrote them.
    pub raw: Raw,
}

/// An entry as it is stored: one line of a harness's log, the fields that say
/// where it came from, and its identifier.
///
/// An entry is not altered after it is built. Its parts are private and there
/// is no way to borrow it mutably, so one shared with a store or returned by a
/// scan cannot be changed in place. To change a part, take the parts out with
/// [`Entry::into_parts`] and build again with [`Entry::new`]: that is a new
/// entry, the identifier is computed again, and each part's type still checks
/// what it holds. A change at the source is a new entry in the same slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    parts: EntryParts,
    entry_id: EntryId,
}

impl Entry {
    /// Builds an entry from its parts and computes its identifier with
    /// [`EntryId::of`]. It cannot fail: no rule spans parts, and each part's
    /// type has checked its own.
    pub fn new(parts: EntryParts) -> Self {
        let entry_id = EntryId::of(
            parts.source,
            &parts.session,
            &parts.stream,
            &parts.slot,
            &parts.raw,
        );
        Self { parts, entry_id }
    }

    /// Takes the parts out, to build a different entry from them.
    pub fn into_parts(self) -> EntryParts {
        self.parts
    }

    /// The identifier of the entry: the stable reference to it, and what makes
    /// sending it again harmless. See [`EntryId::of`].
    pub fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// See [`EntryParts::schema_version`].
    pub fn schema_version(&self) -> SchemaVersion {
        self.parts.schema_version
    }

    /// See [`EntryParts::source`].
    pub fn source(&self) -> Source {
        self.parts.source
    }

    /// See [`EntryParts::source_version`].
    pub fn source_version(&self) -> Option<&SourceVersion> {
        self.parts.source_version.as_ref()
    }

    /// See [`EntryParts::host`].
    pub fn host(&self) -> &Host {
        &self.parts.host
    }

    /// See [`EntryParts::profile`].
    pub fn profile(&self) -> Option<&Profile> {
        self.parts.profile.as_ref()
    }

    /// See [`EntryParts::session`].
    pub fn session(&self) -> &SessionId {
        &self.parts.session
    }

    /// See [`EntryParts::parent_session`].
    pub fn parent_session(&self) -> Option<&SessionId> {
        self.parts.parent_session.as_ref()
    }

    /// See [`EntryParts::stream`].
    pub fn stream(&self) -> &StreamId {
        &self.parts.stream
    }

    /// See [`EntryParts::slot`].
    pub fn slot(&self) -> &SlotId {
        &self.parts.slot
    }

    /// See [`EntryParts::seq`].
    pub fn seq(&self) -> Sequence {
        self.parts.seq
    }

    /// See [`EntryParts::workspace_hint`].
    pub fn workspace_hint(&self) -> Option<&WorkspaceHint> {
        self.parts.workspace_hint.as_ref()
    }

    /// See [`EntryParts::source_updated_at`].
    pub fn source_updated_at(&self) -> Option<Timestamp> {
        self.parts.source_updated_at
    }

    /// See [`EntryParts::event_time`].
    pub fn event_time(&self) -> Option<Timestamp> {
        self.parts.event_time
    }

    /// See [`EntryParts::observed_at`].
    pub fn observed_at(&self) -> Timestamp {
        self.parts.observed_at
    }

    /// The time the entry is placed at when entries are selected by time: the
    /// event time, or the observed time when the entry has no event time.
    ///
    /// It is decided here so that every store selects by the same time. A store
    /// that filters in its own query writes the same rule there.
    pub fn effective_time(&self) -> Timestamp {
        self.parts.event_time.unwrap_or(self.parts.observed_at)
    }

    /// See [`EntryParts::raw`].
    pub fn raw(&self) -> &Raw {
        &self.parts.raw
    }

    /// The size of the raw bytes. It is derived from them, never given.
    pub fn raw_size(&self) -> RawSize {
        self.parts.raw.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(text: &str) -> SessionId {
        SessionId::new(text).unwrap()
    }

    fn stream(text: &str) -> StreamId {
        StreamId::new(text).unwrap()
    }

    fn slot(text: &str) -> SlotId {
        SlotId::new(text).unwrap()
    }

    fn raw(bytes: &[u8]) -> Raw {
        Raw::new(bytes.to_vec()).unwrap()
    }

    fn parts() -> EntryParts {
        EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: SourceVersion::from_harness("2.0"),
            host: Host::new("host-1").unwrap(),
            profile: Some(Profile::new("personal").unwrap()),
            session: session("session-a"),
            parent_session: Some(session("session-0")),
            stream: stream("main"),
            slot: slot("line:7"),
            seq: Sequence::new(-1),
            workspace_hint: Some(WorkspaceHint::new("/work/demo").unwrap()),
            source_updated_at: Some(Timestamp::MIN),
            event_time: Some(Timestamp::MIN),
            observed_at: Timestamp::MAX,
            raw: raw(br#"{"type":"user","n":1}"#),
        }
    }

    #[test]
    fn the_entry_id_is_the_sha256_of_the_documented_input() {
        // The sum of the input as `sha256sum` reads it:
        // printf 'sesslog:entry:v1\0claude-code\0session-a\0main\0line:7\0{"type":"user","n":1}'
        let id = Entry::new(parts()).entry_id();
        assert_eq!(
            format!("{id:?}"),
            "EntryId(df7eb43b71fad5ecd96d0b291fc1d5ceb17aa5ac14991e60d9b12118ced42890)"
        );
    }

    #[test]
    fn an_empty_raw_entry_has_the_documented_input_too() {
        // `printf 'sesslog:entry:v1\0opencode\0s\0t\0u\0' | sha256sum`
        let id = EntryId::of(
            Source::OpenCode,
            &session("s"),
            &stream("t"),
            &slot("u"),
            &raw(b""),
        );
        assert_eq!(
            format!("{id:?}"),
            "EntryId(3726a7cc63b0887e9cfbf7d55533aadc59c655c7446437b0844c53c04295a8e3)"
        );
    }

    #[test]
    fn the_entry_id_depends_on_the_five_and_on_nothing_else() {
        let base = Entry::new(parts()).entry_id();
        let changed_elsewhere = Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source_version: None,
            host: Host::new("another-host").unwrap(),
            profile: None,
            parent_session: None,
            seq: Sequence::new(99),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: Timestamp::MIN,
            ..parts()
        });
        assert_eq!(changed_elsewhere.entry_id(), base);

        let other = |change: fn(&mut EntryParts)| {
            let mut p = parts();
            change(&mut p);
            Entry::new(p).entry_id()
        };
        assert_ne!(other(|p| p.source = Source::OpenCode), base);
        assert_ne!(other(|p| p.session = session("session-b")), base);
        assert_ne!(other(|p| p.stream = stream("side")), base);
        assert_ne!(other(|p| p.slot = slot("line:8")), base);
        assert_ne!(other(|p| p.raw = raw(b"{}")), base);
    }

    #[test]
    fn the_separator_keeps_neighbouring_parts_apart() {
        let id = |session_text: &str, stream_text: &str| {
            EntryId::of(
                Source::ClaudeCode,
                &session(session_text),
                &stream(stream_text),
                &slot("s"),
                &raw(b"r"),
            )
        };
        assert_ne!(id("a", "bc"), id("ab", "c"));
        assert_ne!(id("a", "b"), id("a\u{1}", "b"));
    }

    #[test]
    fn getters_return_the_parts() {
        let p = parts();
        let e = Entry::new(p.clone());
        assert_eq!(e.schema_version(), p.schema_version);
        assert_eq!(e.source(), p.source);
        assert_eq!(e.source_version(), p.source_version.as_ref());
        assert_eq!(e.host(), &p.host);
        assert_eq!(e.profile(), p.profile.as_ref());
        assert_eq!(e.session(), &p.session);
        assert_eq!(e.parent_session(), p.parent_session.as_ref());
        assert_eq!(e.stream(), &p.stream);
        assert_eq!(e.slot(), &p.slot);
        assert_eq!(e.seq(), p.seq);
        assert_eq!(e.workspace_hint(), p.workspace_hint.as_ref());
        assert_eq!(e.source_updated_at(), p.source_updated_at);
        assert_eq!(e.event_time(), p.event_time);
        assert_eq!(e.observed_at(), p.observed_at);
        assert_eq!(e.raw(), &p.raw);
        assert_eq!(e.raw_size(), RawSize::try_from(21_i64).unwrap());
    }

    #[test]
    fn effective_time_is_the_event_time_or_else_the_observed_time() {
        let with_event = Entry::new(parts());
        assert_eq!(with_event.effective_time(), Timestamp::MIN);

        let without_event = Entry::new(EntryParts {
            event_time: None,
            ..parts()
        });
        assert_eq!(without_event.effective_time(), Timestamp::MAX);
    }

    #[test]
    fn into_parts_returns_what_was_given_and_a_rebuild_is_equal() {
        let entry = Entry::new(parts());
        let rebuilt = Entry::new(entry.clone().into_parts());
        assert_eq!(entry.clone().into_parts(), parts());
        assert_eq!(rebuilt, entry);
    }
}
