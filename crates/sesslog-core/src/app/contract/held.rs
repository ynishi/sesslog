//! The cases of [`Store::held`]: an identifier is held exactly when a put of its
//! entry answered it stored or already stored, in that vault, and asking
//! changes nothing.

use super::*;
use crate::app::{EntryIdSet, QUESTION_MAX_IDS};

impl<H: Harness> Rig<'_, H> {
    /// The identifiers of `ids` the store says `vault` holds, in the order
    /// asked.
    fn held(&self, vault: VaultId, ids: &[EntryId]) -> Vec<EntryId> {
        let set = ok("a set the case builds", EntryIdSet::new(ids.to_vec()));
        let holding = ok("held", self.h.block_on(self.store.held(vault, &set)));
        ids.iter().filter(|id| holding.holds(id)).copied().collect()
    }
}

/// An identifier that no entry of the suite has: the number in the first bytes
/// of an array that no SHA-256 the suite computes is.
fn made_up(n: usize) -> EntryId {
    let mut bytes = [0xA5; EntryId::LEN];
    // arch-lint: allow(no-silent-result-drop) reason="a count of the suite is far below 2^64; the bound only keeps the conversion total"
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    EntryId::from_array(bytes)
}

/// Every identifier a put answered stored, and every one it answered already
/// stored, is held; one that was never put is not.
pub fn held_answers_what_put_stored_or_found_stored<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (e1, e2, e3, e4) = (fx.entry(), fx.entry(), fx.entry(), fx.entry());
    rig.put(vault, vec![e1.clone(), e2.clone()]);
    let again = rig.put(vault, vec![e2.clone(), e3.clone()]);
    assert_eq!(
        again.puts()[0].result,
        PutResult::Skipped(Skip::AlreadyStored),
        "the second put found e2 stored"
    );

    let asked = [e4.entry_id(), e1.entry_id(), e2.entry_id(), e3.entry_id()];
    assert_eq!(
        rig.held(vault, &asked),
        [e1.entry_id(), e2.entry_id(), e3.entry_id()],
        "what a put stored or found stored is held, and nothing else"
    );
}

/// What was never put is not held, and asking stores nothing.
pub fn held_answers_nothing_that_was_never_put<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (e1, e2, e3) = (fx.entry(), fx.entry(), fx.entry());
    assert!(
        rig.held(vault, &[e1.entry_id()]).is_empty(),
        "an empty vault holds nothing"
    );
    rig.put(vault, vec![e1.clone()]);

    assert!(
        rig.held(vault, &[e2.entry_id(), e3.entry_id(), made_up(1)])
            .is_empty(),
        "what was never put is not held"
    );
    assert_eq!(
        ids(&rig.range_all(vault, RangeFilter::default())),
        [e1.entry_id()],
        "asking stored nothing"
    );
}

/// An identifier held in one vault is not held in another.
pub fn held_keeps_vaults_apart<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let e1 = fx.entry();
    rig.put(rig.vaults[0], vec![e1.clone()]);

    assert_eq!(rig.held(rig.vaults[0], &[e1.entry_id()]), [e1.entry_id()]);
    assert!(
        rig.held(rig.vaults[1], &[e1.entry_id()]).is_empty(),
        "another vault does not hold it"
    );
}

/// A set of the most identifiers a question holds is answered, and the held
/// ones among them are named wherever they stand.
pub fn held_answers_a_set_of_the_most_identifiers<H: Harness>(h: &H) {
    let fx = Fixtures::new();
    let rig = Rig::new(h);
    let vault = rig.vaults[0];
    let (e1, e2) = (fx.entry(), fx.entry());
    rig.put(vault, vec![e1.clone(), e2.clone()]);

    let mut asked: Vec<EntryId> = vec![e1.entry_id()];
    asked.extend((0..QUESTION_MAX_IDS - 2).map(made_up));
    asked.push(e2.entry_id());
    assert_eq!(asked.len(), QUESTION_MAX_IDS);
    assert_eq!(
        rig.held(vault, &asked),
        [e1.entry_id(), e2.entry_id()],
        "the first and the last of the most identifiers are held, and none between"
    );
}
