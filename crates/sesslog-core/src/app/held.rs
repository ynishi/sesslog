//! What a store is asked before entries are sent: which of a set of entry
//! identifiers a vault holds ([`Store::held`](super::Store::held)).
//!
//! A collector asks the store before it sends: the entries it built go into a
//! [`Question`], the store answers with a [`Holding`], and
//! [`Holding::split`] alone decides which entries are sent and which the vault
//! holds already. The store is the truth; nothing is kept on the machine.
//!
//! # Flow
//!
//! ```text
//! entries of a unit ──> Question::from_entries (repeats folded, the limit checked)
//!                          │ Question::ids: an EntryIdSet
//!                          ▼
//!                Store::held(vault, &EntryIdSet)
//!                          │ the rows the store holds of the set
//!                          ▼
//!                Holding::from_rows (an identifier that was not asked: StoreError)
//!                          │
//!                          ▼
//!                Holding::split(Question) ──> Split { to_send (in order), held }
//! ```
//!
//! # Invariants
//!
//! - **The answer says what is held, never what is missing.** An identifier the
//!   answer leaves out is sent, so an answer that lost a row sends an entry
//!   again, which the store skips, and never loses one. An answer that named an
//!   identifier the question did not ask is refused.
//! - **A set is what a store can answer.** An [`EntryIdSet`] is not empty, has
//!   no repeat and holds at most [`QUESTION_MAX_IDS`] identifiers; nothing else
//!   can be built. A [`Question`] holds at most as many entries, so its set
//!   does too.
//! - **One judgement.** [`Holding::split`] is the one place that decides what is
//!   sent: the entries keep their order, and an entry is sent exactly when its
//!   identifier is not held. Two entries of one identifier go the same way.
//!
//! # Errors
//!
//! - [`SetError`]: a set or a question that breaks the rules above. A caller
//!   that builds its question within the limit, from at least one entry, never
//!   meets it; the service answers a question that breaks them with `400`.
//! - [`StoreError::Backend`] from [`Holding::from_rows`]: the store answered an
//!   identifier that was not asked, which is a fault of the store.

use std::collections::HashSet;

use crate::domain::{Entry, EntryId};

use super::store::StoreError;

/// The most identifiers one question holds, and the most entries one
/// [`Question`] is made of: 10,000.
///
/// It is the one number of the size of a question, for the set, for the unit a
/// collector gathers, and for the limit of the body of the service's route,
/// which is derived from it and is not a setting. The value: a run over a log of
/// some 800,000 entries asks about 80 questions, well inside the burst of 100
/// requests a key may make at once, while one question is a body of under half
/// a mebibyte and an answer of 1,250 bytes of bitmap.
pub const QUESTION_MAX_IDS: usize = 10_000;

/// Why a set of identifiers, or a question, cannot be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetError {
    /// The set, or the question, holds nothing.
    #[error("a question holds at least one identifier")]
    Empty,
    /// More than [`QUESTION_MAX_IDS`] identifiers, or entries.
    #[error("a question holds at most {QUESTION_MAX_IDS} identifiers, not {count}")]
    TooMany {
        /// How many there were.
        count: usize,
    },
    /// An identifier is in the set twice.
    #[error("an identifier is in the set twice")]
    Repeated,
}

/// A set of entry identifiers that a store can be asked about: not empty, no
/// repeat, at most [`QUESTION_MAX_IDS`], in the order they were given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIdSet {
    ids: Vec<EntryId>,
}

impl EntryIdSet {
    /// The set of these identifiers, in this order.
    ///
    /// # Errors
    ///
    /// [`SetError::Empty`], [`SetError::TooMany`] or [`SetError::Repeated`].
    pub fn new(ids: Vec<EntryId>) -> Result<Self, SetError> {
        if ids.is_empty() {
            return Err(SetError::Empty);
        }
        if ids.len() > QUESTION_MAX_IDS {
            return Err(SetError::TooMany { count: ids.len() });
        }
        let mut seen = HashSet::with_capacity(ids.len());
        if !ids.iter().all(|id| seen.insert(*id)) {
            return Err(SetError::Repeated);
        }
        Ok(Self { ids })
    }

    /// The identifiers, in the order of the set.
    pub fn ids(&self) -> &[EntryId] {
        &self.ids
    }

    /// How many identifiers the set holds: at least one.
    pub fn count(&self) -> usize {
        self.ids.len()
    }
}

/// The entries a collector asks about, in their order, with the set of their
/// identifiers. It is the one place that folds repeated identifiers and checks
/// the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    entries: Vec<Entry>,
    ids: EntryIdSet,
}

impl Question {
    /// The question of these entries: their identifiers, each once, in the
    /// order of its first entry.
    ///
    /// # Errors
    ///
    /// [`SetError::Empty`] for no entry, and [`SetError::TooMany`] for more than
    /// [`QUESTION_MAX_IDS`] entries, however many of them repeat.
    pub fn from_entries(entries: Vec<Entry>) -> Result<Self, SetError> {
        if entries.len() > QUESTION_MAX_IDS {
            return Err(SetError::TooMany {
                count: entries.len(),
            });
        }
        let mut seen = HashSet::with_capacity(entries.len());
        let ids: Vec<EntryId> = entries
            .iter()
            .map(Entry::entry_id)
            .filter(|id| seen.insert(*id))
            .collect();
        let ids = EntryIdSet::new(ids)?;
        Ok(Self { entries, ids })
    }

    /// The set a store is asked about.
    pub fn ids(&self) -> &EntryIdSet {
        &self.ids
    }

    /// How many entries the question holds, repeats counted.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

/// The identifiers of an asked set that a store holds. It is made only from
/// the store's rows and the set asked, so it names nothing that was not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    held: HashSet<EntryId>,
}

/// The entries of a question, split by a [`Holding`]: those to send, in their
/// order, and how many the vault held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    /// The entries whose identifier the vault does not hold, in the order of
    /// the question.
    pub to_send: Vec<Entry>,
    /// How many entries of the question the vault holds, repeats counted.
    pub held: u64,
}

impl Holding {
    /// What the store holds of `asked`, from the identifiers of the rows it
    /// found. A row named twice counts once.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when a row names an identifier that `asked` does
    /// not hold: the store answered what it was not asked.
    pub fn from_rows(
        asked: &EntryIdSet,
        rows: impl IntoIterator<Item = EntryId>,
    ) -> Result<Self, StoreError> {
        let asked_ids: HashSet<&EntryId> = asked.ids().iter().collect();
        let mut held = HashSet::new();
        for id in rows {
            if !asked_ids.contains(&id) {
                return Err(StoreError::Backend(
                    "the store answered an identifier that was not asked".into(),
                ));
            }
            held.insert(id);
        }
        Ok(Self { held })
    }

    /// Whether the vault holds the entry of this identifier.
    pub fn holds(&self, id: &EntryId) -> bool {
        self.held.contains(id)
    }

    /// How many identifiers of the set the vault holds.
    pub fn count(&self) -> usize {
        self.held.len()
    }

    /// Splits the entries of `question`, in their order, into those to send and
    /// those the vault holds: the one judgement of what is sent. Given the
    /// holding of another question, an entry it does not name is sent, so a
    /// mistaken pairing sends more and never less.
    pub fn split(&self, question: Question) -> Split {
        let mut to_send = Vec::new();
        let mut held: u64 = 0;
        for entry in question.entries {
            if self.holds(&entry.entry_id()) {
                held += 1;
            } else {
                to_send.push(entry);
            }
        }
        Split { to_send, held }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::entry;
    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; EntryId::LEN])
    }

    #[test]
    fn a_set_is_not_empty_has_no_repeat_and_keeps_to_the_limit() {
        assert_eq!(EntryIdSet::new(Vec::new()), Err(SetError::Empty));
        assert_eq!(
            EntryIdSet::new(vec![id(1), id(2), id(1)]),
            Err(SetError::Repeated)
        );
        let most: Vec<EntryId> = (0..QUESTION_MAX_IDS).map(counted).collect();
        assert_eq!(
            EntryIdSet::new(most.clone()).unwrap().count(),
            QUESTION_MAX_IDS
        );
        let mut over = most;
        over.push(counted(QUESTION_MAX_IDS));
        assert_eq!(
            EntryIdSet::new(over),
            Err(SetError::TooMany {
                count: QUESTION_MAX_IDS + 1
            })
        );
        let set = EntryIdSet::new(vec![id(3), id(1)]).unwrap();
        assert_eq!(set.ids(), [id(3), id(1)], "the order is kept");
    }

    /// The identifier of a number, distinct for every number below 2^64.
    fn counted(n: usize) -> EntryId {
        let mut bytes = [0; EntryId::LEN];
        bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
        EntryId::from_array(bytes)
    }

    #[test]
    fn a_question_folds_repeats_and_keeps_its_entries() {
        let (a, b) = (entry(1), entry(2));
        let question = Question::from_entries(vec![a.clone(), b.clone(), a.clone()]).unwrap();
        assert_eq!(question.ids().ids(), [a.entry_id(), b.entry_id()]);
        assert_eq!(question.entry_count(), 3);
        assert_eq!(Question::from_entries(Vec::new()), Err(SetError::Empty));
        let over = vec![a; QUESTION_MAX_IDS + 1];
        assert_eq!(
            Question::from_entries(over),
            Err(SetError::TooMany {
                count: QUESTION_MAX_IDS + 1
            }),
            "the limit is on entries, repeats counted"
        );
    }

    #[test]
    fn a_holding_names_only_what_was_asked() {
        let set = EntryIdSet::new(vec![id(1), id(2)]).unwrap();
        let holding = Holding::from_rows(&set, [id(2), id(2)]).unwrap();
        assert!(holding.holds(&id(2)));
        assert!(!holding.holds(&id(1)));
        assert_eq!(holding.count(), 1);
        assert!(matches!(
            Holding::from_rows(&set, [id(3)]),
            Err(StoreError::Backend(_))
        ));
    }

    #[test]
    fn split_sends_what_is_not_held_in_order_and_counts_the_rest() {
        let (a, b, c) = (entry(1), entry(2), entry(3));
        let question =
            Question::from_entries(vec![a.clone(), b.clone(), c.clone(), b.clone(), a.clone()])
                .unwrap();
        let holding = Holding::from_rows(question.ids(), [b.entry_id()]).unwrap();
        let split = holding.split(question);
        assert_eq!(split.to_send, vec![a.clone(), c, a.clone()]);
        assert_eq!(split.held, 2, "both entries of the held identifier");
        // Nothing held: everything is sent, in order.
        let question = Question::from_entries(vec![b.clone(), a.clone()]).unwrap();
        let none = Holding::from_rows(question.ids(), []).unwrap();
        assert_eq!(none.split(question).to_send, vec![b, a]);
    }
}
