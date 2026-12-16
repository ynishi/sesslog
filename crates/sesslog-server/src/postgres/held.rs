//! `held` over PostgreSQL: which identifiers of a set a vault holds.
//!
//! One statement, [`HELD`], over the unique index of `(vault_id, entry_id)` of
//! `raw_entries`, run on the pool in its own READ COMMITTED transaction. It takes
//! no lock of the vault: the lock orders the ingest sequences of the batches of a
//! vault by their commit, which a question does not touch, and a question that
//! runs beside a batch answers from what is committed, so an entry of a batch not
//! yet committed is not held and is sent again, which the batch skips.
//!
//! # Flow
//!
//! ```text
//! held(vault, set) ──> HELD (vault, the set's identifiers as bytea[]) ──> the rows' entry_id
//!                  ──> each 32 bytes, or a fault of the store ──> Holding::from_rows(set, rows)
//! ```
//!
//! # Errors
//!
//! A database error is the port's [`StoreError`] (`row::store_error`); a row whose
//! identifier is not 32 bytes, and a row the set does not hold, are
//! [`StoreError::Backend`]: a fault of the database or of the statement.

use sesslog_core::app::{EntryIdSet, Holding, StoreError};
use sesslog_core::domain::{EntryId, VaultId};
use sqlx::PgPool;

use super::row::{fault, store_error, vault_uuid};

/// The identifiers of a set that a vault holds. The index of the unique key
/// `uq_raw_entries_entry (vault_id, entry_id)` answers it.
pub(super) const HELD: &str =
    "SELECT entry_id FROM raw_entries WHERE vault_id = $1 AND entry_id = ANY($2::bytea[])";

/// What `vault` holds of `ids`.
pub(super) async fn held(
    pool: &PgPool,
    vault: VaultId,
    ids: &EntryIdSet,
) -> Result<Holding, StoreError> {
    let binds: Vec<Vec<u8>> = ids.ids().iter().map(|id| id.as_array().to_vec()).collect();
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(HELD)
        .bind(vault_uuid(vault))
        .bind(binds)
        .fetch_all(pool)
        .await
        .map_err(store_error)?;
    let held = rows
        .into_iter()
        .map(|(bytes,)| {
            EntryId::try_from(bytes.as_slice()).map_err(|_| {
                fault("an entry identifier the store holds is not 32 bytes".to_owned())
            })
        })
        .collect::<Result<Vec<EntryId>, StoreError>>()?;
    Holding::from_rows(ids, held)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_statement_reads_the_unique_key_of_the_vault_and_takes_no_lock() {
        assert!(HELD.starts_with("SELECT entry_id FROM raw_entries WHERE vault_id = $1"));
        assert!(HELD.contains("entry_id = ANY($2::bytea[])"));
        for word in ["FOR UPDATE", "FOR SHARE", "pg_advisory", "LOCK"] {
            assert!(!HELD.contains(word), "{word}");
        }
    }
}
