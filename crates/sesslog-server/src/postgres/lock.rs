//! The lock of a vault: the decision that within a vault the order of ingest
//! sequences is the order of commits, written in one place.
//!
//! A batch takes a transaction-level advisory lock keyed by its vault as the
//! first statement of its transaction, before the first sequence number is
//! taken, and holds it to the commit or the rollback. PostgreSQL releases the
//! lock only after the commit is visible, so a later batch of the vault takes
//! its numbers after every number of an earlier one is visible. The finishing
//! step of a session of the task of `serve` (`tags`, `fold_write`) takes the
//! same lock, so its writes of the session's derived rows and a batch's do not
//! meet.
//!
//! # Flow
//!
//! ```text
//! begin ──> lock_vault ──> VaultLocked<'tx> ──> the insert (consumes it) ──> commit
//!              │                 │ holds the vault and the borrow of the
//!              │                 │ transaction's connection
//!              ▼                 ▼
//!   pg_advisory_xact_lock(class, key)     the insert can run only for the
//!                                         vault locked, in the transaction
//!                                         that holds the lock
//! ```
//!
//! # Invariants
//!
//! - The key is the two-`int4` form of the advisory lock, `(class, key)`. The
//!   `class` is a constant of this store, and the `key` is the 16 bytes of the
//!   vault identifier folded to 32 bits (the exclusive or of its four
//!   big-endian words). The two-key form lives in a different key space from
//!   the one-`bigint` form, which other users of advisory locks take, among them
//!   the migrations of sqlx, so this store shares no key with them.
//! - Two vaults can fold to one key. They then wait for each other, which costs
//!   time and breaks no rule.
//! - [`VaultLocked`] is made by [`lock_vault`] only. It holds the `&mut`
//!   borrow of the connection the lock was taken on, so nothing else runs on
//!   that transaction while the token lives, and the insert consumes it.
//!
//! # Errors
//!
//! [`lock_vault`] fails with the store error of the database error that refused
//! the statement (see `row::store_error`). The transaction is then rolled back,
//! which releases the lock, and nothing of it is stored. What bounds each holder
//! of the lock, and each that waits for it:
//!
//! - **A batch** sets no limit: no `lock_timeout`, so it waits for the lock as
//!   long as its holder holds it, and no limit on the time it does nothing, for
//!   it runs its statements one after another and commits. It takes its
//!   connection of the pool before it waits.
//! - **The finishing step of the task** (`fold_write`, the only place the task
//!   holds the lock) sets, at the head of its transaction, a wait for the lock
//!   of at most the task's `lock_wait`, a limit of `finish_statement` on each
//!   statement, a limit of `idle` on the time it does nothing (after which the
//!   database ends the connection, which releases the lock), and a limit of
//!   `send` on data sent and not acknowledged. A wait that runs out is the
//!   database's error `55P03`, a failed step to the task.
//! - **The longest the task can hold the lock** is
//!   [`Pace::worst_lock_hold`](crate::reconcile::Pace::worst_lock_hold): the
//!   finishing step's clock, and after the clock drops it, the running
//!   statement's limit and the larger of a blocked send and of doing nothing.
//!   With the default values that is 10 + 10 + 15 = 35 seconds; other values
//!   change it by the same sum, which `Pace::new` keeps shorter than the time of
//!   a request. It does not depend on the size of a session, which is read
//!   without the lock.
//! - **What that does to batches.** A batch of that vault waits for the lock
//!   that long at worst, which alone does not make it a `503`. But while it
//!   waits it holds a connection of the pool and its reservation of the memory
//!   of bodies, so many batches of one vault waiting can drain the pool or the
//!   budget, and requests of other vaults then wait for a connection
//!   (`acquire_timeout`) or are answered `503 server_busy`: the effect is not
//!   confined to that vault. Batches waiting for each other have this property
//!   as well; the task adds one holder of bounded time.

use sesslog_core::app::StoreError;
use sesslog_core::domain::VaultId;
use sqlx::{PgConnection, PgTransaction};

use super::row::store_error;

/// The class of the two-key lock: a constant of this store.
const LOCK_CLASS: i32 = 0x5345_5353;

/// Takes the lock of a vault until the end of the transaction it runs in.
const LOCK_VAULT: &str = "SELECT pg_advisory_xact_lock($1::int4, $2::int4)";

/// The proof that the lock of one vault is held in one transaction, and the way
/// to run a statement in that transaction.
///
/// Only [`lock_vault`] makes one. The statement that inserts a batch takes it by
/// value, so that insert runs only for the vault that is locked and in the
/// transaction that holds the lock.
pub(super) struct VaultLocked<'tx> {
    vault: VaultId,
    connection: &'tx mut PgConnection,
}

impl<'tx> VaultLocked<'tx> {
    /// The vault that is locked and the connection of the transaction that holds
    /// the lock, for the one statement that runs under it.
    pub(super) fn into_parts(self) -> (VaultId, &'tx mut PgConnection) {
        (self.vault, self.connection)
    }
}

/// The two integers of the advisory lock of a vault.
fn lock_key(vault: VaultId) -> (i32, i32) {
    let folded = vault
        .as_array()
        .chunks_exact(4)
        .map(|word| {
            word.iter()
                .fold(0_u32, |value, &byte| (value << 8) | u32::from(byte))
        })
        .fold(0_u32, |folded, word| folded ^ word);
    // The bits of the folded key, as the signed integer the lock takes.
    (LOCK_CLASS, i32::from_be_bytes(folded.to_be_bytes()))
}

/// Takes the lock of `vault` in `tx`, as the first statement of a batch, or
/// after the limits of the task's finishing step.
///
/// The lock is held until `tx` commits or rolls back. A caller that is waiting
/// behind another writer of the vault waits here, as long as the limits of its
/// transaction allow.
pub(super) async fn lock_vault<'tx>(
    tx: &'tx mut PgTransaction<'_>,
    vault: VaultId,
) -> Result<VaultLocked<'tx>, StoreError> {
    let (class, key) = lock_key(vault);
    let connection: &'tx mut PgConnection = tx;
    sqlx::query(LOCK_VAULT)
        .bind(class)
        .bind(key)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
    Ok(VaultLocked { vault, connection })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_of_a_vault_is_its_four_words_folded_with_the_class_of_the_store() {
        // The words are 0x8000_0000, 0x0000_0001, 0x0000_0200 and 0x0004_0000,
        // which fold to 0x8004_0201: the sign bit is set, so the integer is
        // negative, and no bit is lost to the sign.
        let vault =
            VaultId::from_array([0x80, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0x02, 0, 0, 0x04, 0, 0]);
        assert_eq!(lock_key(vault), (0x5345_5353, -2_147_220_991));
    }
}
