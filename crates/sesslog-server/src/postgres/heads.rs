//! The session list on PostgreSQL: [`SessionList`] for [`PgStore`], read from
//! `session_heads`.
//!
//! # Flow
//!
//! ```text
//! list_sessions(vault, before, limit)
//!      │  one of two fixed statements (with and without the cursor), limit + 1
//!      │  rows, through idx_session_heads_vault_last_ingest_seq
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
use crate::sessions::{SessionHeadCursor, SessionHeadPage, SessionList};

impl SessionList for PgStore {
    async fn list_sessions(
        &self,
        vault: VaultId,
        before: Option<SessionHeadCursor>,
        limit: NonZeroU32,
    ) -> Result<SessionHeadPage, StoreError> {
        let fetch = fetch_limit(limit);
        let rows = match before {
            None => {
                sqlx::query_as::<_, HeadRow>(SESSION_HEADS_FIRST)
                    .bind(vault_uuid(vault))
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            Some(before) => {
                sqlx::query_as::<_, HeadRow>(SESSION_HEADS_BEFORE)
                    .bind(vault_uuid(vault))
                    .bind(before.ingest_seq().get())
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
        }
        .map_err(store_error)?;
        page::checked_heads_page(vault, before, limit, rows)
    }
}
