//! What the rules of a harness make of one entry ([`Derived`]), and how a
//! session's tags are made from what its entries say of it ([`SessionClues`]).
//!
//! The tags of an entry come from that entry alone. The tags of a session come
//! from all its entries, which arrive in batches, in any order, over days. What
//! an entry says of its session is split in two:
//!
//! - **What is folded** ([`SessionFacts`]): the latest title the harness wrote,
//!   the earliest first prompt and directory, whether a person or a program
//!   drove the session, whether the rules know its streams. Each is placed by the
//!   entry's [`Position`]. The facts are bounded however long the session is.
//! - **What is a set** ([`SessionClues::values`]): each `path` the session
//!   touched and each `subagent` stream it has. A store keeps them as they come,
//!   a value once, and never folds them.
//!
//! # Flow
//!
//! ```text
//! entry ──> rules of its harness (infra::derive) ──> Derived { tags, clues }
//!                                                              │
//!            ┌─────────────────────────────────────────────────┴───────────────┐
//!            ▼ placed at (effective time, ingest sequence)                     ▼
//! SessionFacts::add / merge (bounded)                        SessionClues::values (a set)
//!            │                                                                 │ count of `subagent`
//!            ▼                                                                 ▼
//! SessionFacts::tags(subagents) ──> title, directory, driver, subagents  +  path, subagent
//! ```
//!
//! # Invariants
//!
//! - [`SessionFacts::merge`] is commutative and associative, and
//!   [`SessionFacts::add`] is a merge of the facts of one entry, so the facts of
//!   a session are the same whichever batches its entries came in and in
//!   whatever order. A position is unique to an entry (its ingest sequence is),
//!   so "the earliest" and "the latest" never tie.
//! - The facts hold a fixed number of values, each at most a [`TagValue`] long,
//!   so a store that reads and writes them for every batch does a bounded work.
//! - [`SessionFacts::tags`] is the one place a session's single-valued tags are
//!   made: the title is the harness's title, else the first prompt; a program
//!   wins over a person; the number of sub-agent streams is given when the rules
//!   know what a stream is. [`SessionClues::values`] is the one place its
//!   many-valued tags are made.
//! - A change of the fold, of these tags, or of the form a store keeps the facts
//!   in raises the version of the rules of every harness (`infra::derive`), so
//!   what is stored is made again.

use super::sequence::IngestSeq;
use super::tag::{Driver, TagName, TagValue, Tags};
use super::text::StreamId;
use super::time::Timestamp;

/// Where an entry is placed among the entries of its session: its effective
/// time, then its ingest sequence. The derived [`Ord`] is that order, the same
/// as [`TimeCursor`](super::TimeCursor)'s; the two are kept apart as types and
/// must order alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position {
    time: Timestamp,
    ingest_seq: IngestSeq,
}

impl Position {
    /// The position of an entry at `time` (its effective time) with the ingest
    /// sequence the store gave it.
    pub const fn new(time: Timestamp, ingest_seq: IngestSeq) -> Self {
        Self { time, ingest_seq }
    }

    /// The effective time.
    pub const fn time(self) -> Timestamp {
        self.time
    }

    /// The ingest sequence.
    pub const fn ingest_seq(self) -> IngestSeq {
        self.ingest_seq
    }
}

/// Where a candidate for a session's title came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TitleSource {
    /// A title the harness wrote for the session.
    Harness,
    /// The first thing the user said in the session.
    FirstPrompt,
}

/// A candidate for a session's title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleClue {
    /// Where it came from.
    pub source: TitleSource,
    /// The title.
    pub text: TagValue,
}

/// What the rules know of the stream an entry is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamKind {
    /// The main stream of the session.
    Main,
    /// The stream of a sub-agent of the session.
    Subagent(StreamId),
}

/// What one entry says about its session. Every field is a checked type and no
/// rule spans them, so the fields are public; the default says nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionClues {
    /// A candidate for the title.
    pub title: Option<TitleClue>,
    /// The directory the harness was in when it wrote the entry.
    pub directory: Option<TagValue>,
    /// The paths the entry touched.
    pub paths: std::collections::BTreeSet<TagValue>,
    /// Who drove the session, as far as this entry shows.
    pub driver: Option<Driver>,
    /// The stream the entry is in, when the rules know what it is.
    pub stream: Option<StreamKind>,
}

impl SessionClues {
    /// The many-valued tags this entry gives its session: a `path` for each
    /// path it touched, and a `subagent` for the stream of a sub-agent it is in.
    /// A store keeps them as a set; they are not folded.
    pub fn values(&self) -> Tags {
        let mut values = Tags::new();
        for path in &self.paths {
            values.insert(TagName::PATH, path.clone());
        }
        if let Some(StreamKind::Subagent(stream)) = &self.stream
            && let Ok(value) = TagValue::new(stream.as_str())
        {
            values.insert(TagName::SUBAGENT, value);
        }
        values
    }
}

/// What the rules of a harness make of one entry: its tags, and its clues to
/// its session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Derived {
    /// The tags of the entry.
    pub tags: Tags,
    /// What it says about its session.
    pub clues: SessionClues,
}

/// A value placed at the position of the entry it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The position of the entry.
    pub at: Position,
    /// The value.
    pub value: TagValue,
}

/// The parts of [`SessionFacts`], one public field each, for a store that
/// writes them and reads them back. Every field is a checked type, and no rule
/// spans them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionFactsParts {
    /// How many entries were folded in.
    pub entries: u64,
    /// The latest title the harness wrote.
    pub harness_title: Option<Placed>,
    /// The earliest first prompt.
    pub first_prompt: Option<Placed>,
    /// The earliest directory.
    pub directory: Option<Placed>,
    /// Whether an entry shows a person driving.
    pub person: bool,
    /// Whether an entry shows a program driving.
    pub automation: bool,
    /// Whether the rules knew the stream of an entry.
    pub streams_known: bool,
}

/// The bounded facts of a session folded from the clues of its entries. The
/// module doc states the fold.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionFacts {
    parts: SessionFactsParts,
}

/// The later of two placed values.
fn latest(left: Option<Placed>, right: Option<Placed>) -> Option<Placed> {
    match (left, right) {
        (Some(left), Some(right)) => Some(if right.at > left.at { right } else { left }),
        (left, None) => left,
        (None, right) => right,
    }
}

/// The earlier of two placed values.
fn earliest(left: Option<Placed>, right: Option<Placed>) -> Option<Placed> {
    match (left, right) {
        (Some(left), Some(right)) => Some(if right.at < left.at { right } else { left }),
        (left, None) => left,
        (None, right) => right,
    }
}

impl SessionFacts {
    /// No entry folded in.
    pub fn new() -> Self {
        Self::default()
    }

    /// Facts from their parts, as a store read them.
    pub fn from_parts(parts: SessionFactsParts) -> Self {
        Self { parts }
    }

    /// The parts, borrowed, for a store that writes them.
    pub fn parts(&self) -> &SessionFactsParts {
        &self.parts
    }

    /// How many entries were folded in.
    pub fn entries(&self) -> u64 {
        self.parts.entries
    }

    /// The facts of one entry at `at`. Its set values are not facts: see
    /// [`SessionClues::values`].
    pub fn of_entry(at: Position, clues: &SessionClues) -> Self {
        let placed = |value: &TagValue| Placed {
            at,
            value: value.clone(),
        };
        let (harness_title, first_prompt) = match &clues.title {
            Some(TitleClue {
                source: TitleSource::Harness,
                text,
            }) => (Some(placed(text)), None),
            Some(TitleClue {
                source: TitleSource::FirstPrompt,
                text,
            }) => (None, Some(placed(text))),
            None => (None, None),
        };
        Self::from_parts(SessionFactsParts {
            entries: 1,
            harness_title,
            first_prompt,
            directory: clues.directory.as_ref().map(placed),
            person: clues.driver == Some(Driver::Person),
            automation: clues.driver == Some(Driver::Automation),
            streams_known: clues.stream.is_some(),
        })
    }

    /// Folds in the clues of one more entry, at `at`.
    pub fn add(&mut self, at: Position, clues: &SessionClues) {
        self.merge(Self::of_entry(at, clues));
    }

    /// Folds in the facts of other entries of the same session.
    pub fn merge(&mut self, other: SessionFacts) {
        let mine = std::mem::take(&mut self.parts);
        let theirs = other.parts;
        self.parts = SessionFactsParts {
            entries: mine.entries.saturating_add(theirs.entries),
            harness_title: latest(mine.harness_title, theirs.harness_title),
            first_prompt: earliest(mine.first_prompt, theirs.first_prompt),
            directory: earliest(mine.directory, theirs.directory),
            person: mine.person || theirs.person,
            automation: mine.automation || theirs.automation,
            streams_known: mine.streams_known || theirs.streams_known,
        };
    }

    /// The single-valued tags of the session, given how many `subagent`
    /// values it has: the one statement of what they are made of.
    pub fn tags(&self, subagents: u64) -> Tags {
        let parts = &self.parts;
        let mut tags = Tags::new();
        if let Some(title) = parts.harness_title.as_ref().or(parts.first_prompt.as_ref()) {
            tags.insert(TagName::TITLE, title.value.clone());
        }
        if let Some(directory) = &parts.directory {
            tags.insert(TagName::DIRECTORY, directory.value.clone());
        }
        let driver = if parts.automation {
            Some(Driver::Automation)
        } else if parts.person {
            Some(Driver::Person)
        } else {
            None
        };
        if let Some(driver) = driver {
            tags.insert(TagName::DRIVER, driver.value());
        }
        if parts.streams_known {
            tags.insert(TagName::SUBAGENTS, TagValue::count(subagents));
        }
        tags
    }

    /// Every derived tag of the session: its single-valued tags and its set
    /// `values`, the number of sub-agent streams being the number of
    /// `subagent` values. A store that keeps the set elsewhere and counts it
    /// itself makes the same tags with [`SessionFacts::tags`].
    pub fn tags_with(&self, values: &Tags) -> Tags {
        let subagents = values.values(&TagName::SUBAGENT).count();
        let mut tags = self.tags(u64::try_from(subagents).map_or(u64::MAX, |count| count));
        tags.merge(values);
        tags
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn at(time: i64, seq: i64) -> Position {
        Position::new(
            Timestamp::from_unix_micros(time).unwrap(),
            IngestSeq::new(seq).unwrap(),
        )
    }

    fn value(text: &str) -> TagValue {
        TagValue::new(text).unwrap()
    }

    fn title(source: TitleSource, text: &str) -> SessionClues {
        SessionClues {
            title: Some(TitleClue {
                source,
                text: value(text),
            }),
            ..SessionClues::default()
        }
    }

    /// The clues of a small session, each with its position.
    fn clues() -> Vec<(Position, SessionClues)> {
        vec![
            (
                at(10, 1),
                SessionClues {
                    directory: Some(value("/work/start")),
                    driver: Some(Driver::Person),
                    stream: Some(StreamKind::Main),
                    ..title(TitleSource::FirstPrompt, "first words")
                },
            ),
            (
                at(20, 2),
                SessionClues {
                    directory: Some(value("/work/later")),
                    paths: BTreeSet::from([value("/work/a.rs")]),
                    ..title(TitleSource::FirstPrompt, "second words")
                },
            ),
            (at(5, 3), title(TitleSource::Harness, "old title")),
            (at(6, 4), title(TitleSource::Harness, "new title")),
            (
                at(30, 5),
                SessionClues {
                    paths: BTreeSet::from([value("/work/b.rs"), value("/work/a.rs")]),
                    stream: Some(StreamKind::Subagent(StreamId::new("subagent:x").unwrap())),
                    ..SessionClues::default()
                },
            ),
            (
                at(31, 6),
                SessionClues {
                    stream: Some(StreamKind::Subagent(StreamId::new("subagent:x").unwrap())),
                    ..SessionClues::default()
                },
            ),
        ]
    }

    fn fold(order: &[usize]) -> SessionFacts {
        let all = clues();
        let mut facts = SessionFacts::new();
        for &index in order {
            let (position, clue) = &all[index];
            facts.add(*position, clue);
        }
        facts
    }

    fn values(order: &[usize]) -> Tags {
        let all = clues();
        let mut values = Tags::new();
        for &index in order {
            values.merge(&all[index].1.values());
        }
        values
    }

    fn pairs(tags: &Tags) -> Vec<String> {
        tags.pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    }

    #[test]
    fn the_tags_of_a_session_are_its_title_directory_paths_driver_and_subagents() {
        let facts = fold(&[0, 1, 2, 3, 4, 5]);
        assert_eq!(facts.entries(), 6);
        assert_eq!(
            pairs(&facts.tags_with(&values(&[0, 1, 2, 3, 4, 5]))),
            [
                "directory=/work/start",
                "driver=person",
                "path=/work/a.rs",
                "path=/work/b.rs",
                "subagent=subagent:x",
                "subagents=1",
                "title=new title",
            ]
        );
        assert_eq!(
            pairs(&facts.tags(3)),
            [
                "directory=/work/start",
                "driver=person",
                "subagents=3",
                "title=new title"
            ]
        );
    }

    #[test]
    fn the_fold_is_the_same_in_any_order_and_any_grouping() {
        let whole = fold(&[0, 1, 2, 3, 4, 5]);
        assert_eq!(fold(&[5, 4, 3, 2, 1, 0]), whole);
        assert_eq!(fold(&[3, 0, 5, 1, 4, 2]), whole);
        // Two batches merged either way round.
        let mut first = fold(&[0, 3, 5]);
        let second = fold(&[1, 2, 4]);
        let mut other = second.clone();
        first.merge(second);
        other.merge(fold(&[0, 3, 5]));
        assert_eq!(first, whole);
        assert_eq!(other, whole);
        assert_eq!(values(&[4, 1]), values(&[1, 4, 5]));
    }

    #[test]
    fn the_facts_hold_no_set_however_many_paths_and_streams_come() {
        let mut facts = SessionFacts::new();
        for n in 1..=200 {
            facts.add(
                at(n, n),
                &SessionClues {
                    paths: BTreeSet::from([value(&format!("/work/{n}.rs"))]),
                    stream: Some(StreamKind::Subagent(
                        StreamId::new(format!("subagent:{n}")).unwrap(),
                    )),
                    ..SessionClues::default()
                },
            );
        }
        assert_eq!(
            facts.parts(),
            &SessionFactsParts {
                entries: 200,
                streams_known: true,
                ..SessionFactsParts::default()
            }
        );
    }

    #[test]
    fn the_first_prompt_is_the_title_when_the_harness_wrote_none_and_a_program_wins() {
        let facts = fold(&[1, 0]);
        let tags = facts.tags(0);
        assert_eq!(
            tags.values(&TagName::TITLE).collect::<Vec<_>>(),
            [&value("first words")]
        );
        let mut driven = facts;
        driven.add(
            at(40, 7),
            &SessionClues {
                driver: Some(Driver::Automation),
                ..SessionClues::default()
            },
        );
        assert_eq!(
            driven.tags(0).values(&TagName::DRIVER).collect::<Vec<_>>(),
            [&value("automation")]
        );
    }

    #[test]
    fn nothing_known_gives_no_tag_and_parts_round_trip() {
        let mut facts = SessionFacts::new();
        facts.add(at(1, 1), &SessionClues::default());
        assert!(facts.tags(0).is_empty());
        assert!(SessionClues::default().values().is_empty());
        assert_eq!(facts.entries(), 1);
        let whole = fold(&[0, 1, 2, 3, 4, 5]);
        assert_eq!(SessionFacts::from_parts(whole.parts().clone()), whole);
        let position = at(3, 9);
        assert_eq!(position.time(), Timestamp::from_unix_micros(3).unwrap());
        assert_eq!(position.ingest_seq(), IngestSeq::new(9).unwrap());
        assert!(at(1, 9) < at(2, 1));
        assert!(at(1, 1) < at(1, 2));
    }
}
