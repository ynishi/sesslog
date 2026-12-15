//! What a `put_batch` answers: one result per entry, and the plan that builds
//! the answer for every store alike.

use std::collections::{HashMap, HashSet};

use crate::domain::{Entry, EntryId, IngestSeq};

use super::store::StoreError;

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
/// A store does not compare a skipped entry with the one it holds. A skipped
/// entry has the identifier of the stored one, so it differs from it in at
/// most the fields the identifier leaves out (see
/// [`EntryId::of`](crate::domain::EntryId::of)). The stored entry stays as it
/// was.
#[derive(Debug)]
pub struct PutPlan {
    slots: Vec<Slot>,
    firsts: HashSet<EntryId>,
}

impl PutPlan {
    /// Splits a batch into the plan and the entries to store: the first entry
    /// of each identifier, in the order they first occur, moved out of the
    /// batch without a copy.
    pub fn from_batch(batch: Vec<Entry>) -> (PutPlan, Vec<Entry>) {
        let mut slots = Vec::with_capacity(batch.len());
        let mut firsts = HashSet::with_capacity(batch.len());
        let mut to_store = Vec::with_capacity(batch.len());
        for entry in batch {
            let id = entry.entry_id();
            if firsts.insert(id) {
                slots.push(Slot::First(id));
                to_store.push(entry);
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

#[cfg(test)]
mod tests {
    use super::super::fixtures::{entry, ingest};
    use super::*;

    fn id(n: u8) -> EntryId {
        entry(n).entry_id()
    }

    fn is_backend_fault(error: &StoreError, words: &str) -> bool {
        matches!(error, StoreError::Backend(cause) if cause.to_string().contains(words))
    }

    #[test]
    fn plan_hands_back_the_first_entry_of_each_identifier() {
        let batch = vec![entry(1), entry(2), entry(1), entry(3)];
        let (_plan, to_store) = PutPlan::from_batch(batch);
        let ids: Vec<EntryId> = to_store.iter().map(Entry::entry_id).collect();
        assert_eq!(ids, [id(1), id(2), id(3)]);
    }

    #[test]
    fn finish_answers_one_put_per_entry_in_batch_order() {
        // Batch order 1, 2, 1, 3, 2. The store stored 2 and 3 now; 1 was there.
        let batch = vec![entry(1), entry(2), entry(1), entry(3), entry(2)];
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
        let (plan, _) = PutPlan::from_batch(vec![entry(1), entry(1)]);
        let error = plan.finish([(id(9), ingest(1))]).unwrap_err();
        assert!(
            is_backend_fault(&error, "not a first entry"),
            "got {error:?}"
        );
    }

    #[test]
    fn finish_refuses_an_identifier_given_twice() {
        let (plan, _) = PutPlan::from_batch(vec![entry(1)]);
        let error = plan
            .finish([(id(1), ingest(1)), (id(1), ingest(2))])
            .unwrap_err();
        assert!(is_backend_fault(&error, "twice"), "got {error:?}");
    }
}
