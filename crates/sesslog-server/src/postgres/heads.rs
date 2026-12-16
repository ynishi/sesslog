//! The session list on PostgreSQL: [`SessionList`] for [`PgStore`], read from
//! `session_heads`.
//!
//! # Flow
//!
//! ```text
//! list_sessions(vault, before, limit)
//!      │  one of two fixed statements (with and without the cursor), limit + 1
//!      │  rows, through idx_session_heads_vault_last_ingest_seq; for each, the
//!      │  tag objects of its rows of session_tags (every origin) by their key
//!      ▼
//! HeadRow ──> page::checked_heads_page ──> SessionHeadPage::from_overfetch
//!                  │ every row of the vault, last_ingest_seq strictly falling
//!                  │ and below the cursor; a row that breaks it is Backend
//!                  ▼
//!             the page
//! ```
//!
//! # Invariants
//!
//! - The statements are constants of [`sql`](super::sql); no value is formatted
//!   into them.
//! - A page is checked before it is a page, as the pages of the scans are.
//! - The statement runs under the store's read timeout
//!   ([`PgStore::with_read_timeout`]), as a search does.
//! - A session shows its single-valued tags and a bounded part of its value
//!   rows, the bounds of [`SessionHead`](crate::sessions::SessionHead), which a
//!   test here ties to the text of the statements.
//!
//! # Errors
//!
//! [`StoreError::Backend`] and [`StoreError::Corrupt`], as everywhere in the
//! store: the doc of [`PgStore`] says what each means.

use std::num::NonZeroU32;

use sesslog_core::app::StoreError;
use sesslog_core::domain::VaultId;

use super::row::{HeadRow, fetch_limit, store_error, vault_uuid};
use super::sql::{SESSION_HEADS_BEFORE, SESSION_HEADS_FIRST};
use super::{PgStore, page};
#[cfg(test)]
use crate::sessions::SessionHead;
use crate::sessions::{SessionHeadCursor, SessionHeadPage, SessionList};

impl SessionList for PgStore {
    async fn list_sessions(
        &self,
        vault: VaultId,
        before: Option<SessionHeadCursor>,
        limit: NonZeroU32,
    ) -> Result<SessionHeadPage, StoreError> {
        let fetch = fetch_limit(limit);
        let mut tx = self.read_transaction().await?;
        let rows = match before {
            None => {
                sqlx::query_as::<_, HeadRow>(SESSION_HEADS_FIRST)
                    .bind(vault_uuid(vault))
                    .bind(fetch)
                    .fetch_all(&mut *tx)
                    .await
            }
            Some(before) => {
                sqlx::query_as::<_, HeadRow>(SESSION_HEADS_BEFORE)
                    .bind(vault_uuid(vault))
                    .bind(before.ingest_seq().get())
                    .bind(fetch)
                    .fetch_all(&mut *tx)
                    .await
            }
        }
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        page::checked_heads_page(vault, before, limit, rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_statements_show_the_bounds_of_a_session_head() {
        let values = format!("v.nth <= {}", SessionHead::SHOWN_VALUES);
        let names = format!("v.name_rank <= {}", SessionHead::SHOWN_NAMES);
        for statement in [SESSION_HEADS_FIRST, SESSION_HEADS_BEFORE] {
            assert_eq!(statement.matches(&values).count(), 2, "{statement}");
            assert_eq!(statement.matches(&names).count(), 2, "{statement}");
        }
    }
}
