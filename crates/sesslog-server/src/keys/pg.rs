//! The key store on PostgreSQL: [`KeyStore`] for [`PgStore`], and the one
//! constructor of the deployment-wide reach.
//!
//! This module is a child of `keys` so that it can see what the module tree
//! keeps private to `keys`: the constructor of [`DeploymentReach`], the fields
//! of [`VaultReach`] and the sealed [`Reach`]. `http`, a sibling, cannot.
//!
//! It owns the table `api_keys`: its statements (the insert here, the others in
//! `statements`), the mapping between its rows and the domain, and the mapping
//! of a database error to a [`KeyStoreError`]. The helpers for times and the
//! `ensure_vault!()` fragment are the store's own (`postgres::row` and
//! `postgres::sql`), shared so that a time and a vault's row have one rule.
//!
//! It also writes the audit event of each key change, because the change and its
//! event are stored together or not at all: both run in one transaction, and the
//! event is inserted through the one function of `audit::pg` that does it. The
//! module doc of `audit` says what the event holds; this module only chooses
//! its constructor, from the reach and the row the statement answered.
//!
//! # Flow
//!
//! ```text
//! find_key(&hash)     one statement, the unique index on secret_hash ──> KeyRow ──> ApiKey
//! record_use(&use)    acquire a connection, one UPDATE by primary key (GREATEST)
//! insert_key(&reach)  BEGIN ── one statement: ensure_vault!() beside the insert, so the
//!                     vault's row exists before its first entry ── the event of the issue ── COMMIT
//! list_keys(&reach)   the vault's statement or the whole table's, by reach.scope()
//! store_first_key(&DeploymentReach, vault, label, &digest, now)    inherent, not of the port
//!                     BEGIN ── ensure the vault's row ── lock it (FOR NO KEY UPDATE) ── read the vault's keys ──
//!                     usable_admin(&keys, now): one usable ──> nothing stored (the transaction ends unused)
//!                                               none ──> the insert of the key (scope admin alone) and its event ── COMMIT
//! revoke_key(&reach)  BEGIN ── one statement: lock the row within the reach, COALESCE the time;
//!                     it answers the row's vault too ──┬─ no row: NotFound, nothing written
//!                                                      └─ the event of the revoke ── COMMIT
//!                     an event that cannot be written rolls the change back: Backend
//! ```
//!
//! # Invariants
//!
//! - A statement that acts on keys is bounded by the reach it is given: the
//!   vault of a [`VaultReach`] is bound as `$1` of the insert, the list and the
//!   revoke, and a [`DeploymentReach`] binds none. Nothing here takes a vault of
//!   its own.
//! - A key change is stored with its audit event or not at all, and a revoke
//!   that finds no key records nothing. A future dropped half way rolls its
//!   transaction back, so the same holds when the caller gives up.
//! - The use record writes `last_used_at` by the primary key and nothing else,
//!   so it can neither revoke nor extend a key.
//! - A row is read as the primitives the schema fixes, and every judgement of
//!   meaning (a hash length, a scope, a label, a time) is made by the domain's
//!   constructors: a stored value that is no domain value is
//!   [`KeyStoreError::Corrupt`] and never a panic.
//!
//! # Errors
//!
//! Every database error is [`KeyStoreError::Backend`], whatever its cause (a
//! lost connection, a pool that timed out, a refused statement, a role that may
//! not insert the audit event): the HTTP layer does not tell them apart. A
//! stored key that is no domain value is [`KeyStoreError::Corrupt`].

mod statements;

use std::error::Error;

use sesslog_core::app::StoreError;
use sesslog_core::domain::{DomainError, Timestamp, VaultId};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use self::statements::{FIND, LIST_ALL, LIST_VAULT, LOCK_VAULT, RECORD_USE, REVOKE};
use super::{
    DeploymentReach, FirstKeyError, FirstKeyOutcome, KeyStore, KeyStoreError, NewKey, NewKeyParts,
    Reach, ReachScope, RevokeOutcome, VaultReach, draw_key_id, usable_admin,
};
use crate::PgStore;
use crate::audit::AuditEvent;
use crate::audit::pg::insert_event;
use crate::auth::{
    ApiKey, KeyId, KeyLabel, KeyPrefix, KeyUse, Scope, Scopes, TokenDigest, TokenHash,
};
use crate::postgres::row::{from_db_time, to_db_time, vault_of, vault_uuid};
use crate::postgres::sql::ensure_vault;

/// Stores a key: `$1` the vault (also what `ensure_vault!()` binds), `$2` the key,
/// `$3` the prefix, `$4` the hash, `$5` the label, `$6` the scopes, `$7` the
/// time it was made, `$8` its expiry or null, `$9` the key that issued it or
/// null.
///
/// One statement makes the vault exist and inserts the row. The foreign key is
/// checked at the end of the statement, after the vault's row is in.
const INSERT: &str = concat!(
    "WITH vault AS ( ",
    ensure_vault!(),
    " ) INSERT INTO api_keys ( \
         key_id, vault_id, key_prefix, secret_hash, label, scopes, created_at, expires_at, \
         issued_by \
     ) VALUES ( \
         $2::uuid, $1::uuid, $3::text, $4::bytea, $5::text, $6::text[], $7::timestamptz, \
         $8::timestamptz, $9::uuid \
     )"
);

impl PgStore {
    /// The reach that spans every vault, for the command line: with it
    /// [`KeyStore::list_keys`] lists the keys of every vault and
    /// [`KeyStore::revoke_key`] revokes a key of any, and
    /// [`DeploymentReach::for_vault`] narrows it to one vault to issue a key.
    ///
    /// This is the only place a [`DeploymentReach`] is made. The handlers of
    /// the HTTP layer are generic over the ports and never hold a `PgStore`,
    /// so they cannot call it.
    pub fn deployment_reach(&self) -> DeploymentReach {
        DeploymentReach::new()
    }
}

/// Makes the vault's row when it is not there: `$1` the vault. The first key's
/// transaction runs it alone, before it locks the row; the insert of a key
/// carries it too.
const ENSURE_VAULT: &str = ensure_vault!();

impl PgStore {
    /// Stores the first key of `vault`, in one transaction, when no key of the
    /// vault is usable for `admin` at `now`; otherwise stores nothing.
    ///
    /// The transaction makes the vault's row when it is not there and locks it
    /// (so two stores for one vault take turns, and the second reads the key
    /// of the first), reads the vault's keys, and asks [`usable_admin`] of them,
    /// which asks [`check_usable`](crate::auth::check_usable) of each, the
    /// judgement a request is authenticated by. The SQL compares no time and no
    /// scope. When none is usable it inserts one key of the scope `admin`
    /// alone, with the prefix and the hash of `digest`, the label, no expiry
    /// and no issuer, with the audit event of a key issued by the deployment,
    /// and commits. When one is usable it ends the transaction unused and
    /// answers that key's identifier.
    ///
    /// It is not a method of the port: only the deployment's reach, which this
    /// store alone makes, reaches it, so no route does.
    ///
    /// # Errors
    ///
    /// [`FirstKeyError::Store`] when the database failed or a stored key is no
    /// domain value, [`FirstKeyError::Random`] when the key's identifier could
    /// not be drawn. Nothing is stored then.
    pub async fn store_first_key(
        &self,
        reach: &DeploymentReach,
        vault: VaultId,
        label: KeyLabel,
        digest: &TokenDigest,
        now: Timestamp,
    ) -> Result<FirstKeyOutcome, FirstKeyError> {
        let backend = |error: sqlx::Error| FirstKeyError::Store(key_store_error(error));
        let mut tx = self.pool.begin().await.map_err(backend)?;
        sqlx::query(ENSURE_VAULT)
            .bind(vault_uuid(vault))
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        sqlx::query(LOCK_VAULT)
            .bind(vault_uuid(vault))
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        let rows = sqlx::query_as::<_, KeyRow>(LIST_VAULT)
            .bind(vault_uuid(vault))
            .fetch_all(&mut *tx)
            .await
            .map_err(backend)?;
        let keys = rows
            .into_iter()
            .map(KeyRow::into_key)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(usable) = usable_admin(&keys, now) {
            // The transaction ends unused: the vault's row, if this made it,
            // is not kept either.
            return Ok(FirstKeyOutcome::HasUsableAdmin(usable));
        }
        let key_id = draw_key_id(now).map_err(|_| FirstKeyError::Random)?;
        let new = NewKey::new(NewKeyParts {
            key_id,
            prefix: digest.prefix().clone(),
            secret_hash: digest.hash(),
            label,
            scopes: Scopes::only(Scope::Admin),
            created_at: now,
            expires_at: None,
        });
        let key_reach = reach.for_vault(vault);
        write_key(&mut tx, &key_reach, &new).await?;
        tx.commit().await.map_err(backend)?;
        Ok(FirstKeyOutcome::Stored(ApiKey {
            key_id,
            vault,
            prefix: new.prefix().clone(),
            secret_hash: *new.secret_hash(),
            label: new.label().clone(),
            scopes: new.scopes(),
            created_at: now,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        }))
    }
}

/// Writes a key and the audit event of its issue on the connection of a
/// transaction the caller owns, which commits both or neither.
async fn write_key(
    connection: &mut PgConnection,
    reach: &VaultReach,
    key: &NewKey,
) -> Result<(), KeyStoreError> {
    let created_at = to_db_time(key.created_at()).map_err(helper_error)?;
    let expires_at = key
        .expires_at()
        .map(to_db_time)
        .transpose()
        .map_err(helper_error)?;
    let scopes: Vec<String> = key
        .scopes()
        .names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    sqlx::query(INSERT)
        .bind(vault_uuid(reach.vault()))
        .bind(key.key_id().as_uuid())
        .bind(key.prefix().as_str())
        .bind(&key.secret_hash().as_bytes()[..])
        .bind(key.label().as_str())
        .bind(scopes)
        .bind(created_at)
        .bind(expires_at)
        .bind(reach.issuer().map(|issuer| issuer.as_uuid()))
        .execute(&mut *connection)
        .await
        .map_err(key_store_error)?;
    insert_event(connection, &AuditEvent::key_issued(reach, key))
        .await
        .map_err(event_failed)?;
    Ok(())
}

/// The error of a database error.
fn key_store_error(error: sqlx::Error) -> KeyStoreError {
    KeyStoreError::Backend(Box::new(error))
}

/// The error of a fault the store's helpers report of themselves (a time that
/// cannot be sent).
fn helper_error(error: StoreError) -> KeyStoreError {
    match error {
        StoreError::Backend(cause) => KeyStoreError::Backend(cause),
        other => KeyStoreError::Backend(Box::new(other)),
    }
}

/// The error of an audit event that could not be stored with its key change:
/// the change was not made, so the key store failed.
fn event_failed(error: crate::audit::AuditError) -> KeyStoreError {
    KeyStoreError::Backend(Box::new(error))
}

/// The error of a stored value that is no domain value.
fn corrupt(error: DomainError) -> KeyStoreError {
    KeyStoreError::Corrupt(Box::new(error))
}

/// A key as the database holds it, in the primitives the schema fixes.
///
/// It has no `Debug`: it holds the hash of a token, which is not for a log
/// line.
#[derive(sqlx::FromRow)]
struct KeyRow {
    key_id: Uuid,
    vault_id: Uuid,
    key_prefix: String,
    secret_hash: Vec<u8>,
    label: String,
    scopes: Vec<String>,
    created_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    last_used_at: Option<OffsetDateTime>,
    issued_by: Option<Uuid>,
}

impl KeyRow {
    /// The key the row holds, or [`KeyStoreError::Corrupt`] when a value of it
    /// is no domain value.
    fn into_key(self) -> Result<ApiKey, KeyStoreError> {
        self.into_domain().map_err(KeyStoreError::Corrupt)
    }

    fn into_domain(self) -> Result<ApiKey, Box<dyn Error + Send + Sync>> {
        Ok(ApiKey {
            key_id: KeyId::from_uuid(self.key_id),
            vault: vault_of(self.vault_id),
            prefix: KeyPrefix::from_stored(self.key_prefix),
            secret_hash: TokenHash::from_slice(&self.secret_hash)?,
            label: KeyLabel::new(self.label)?,
            scopes: Scopes::from_names(self.scopes.iter().map(String::as_str))?,
            created_at: from_db_time(self.created_at)?,
            expires_at: self.expires_at.map(from_db_time).transpose()?,
            revoked_at: self.revoked_at.map(from_db_time).transpose()?,
            last_used_at: self.last_used_at.map(from_db_time).transpose()?,
            issued_by: self.issued_by.map(KeyId::from_uuid),
        })
    }
}

/// What the revoke statement answers: the time of revocation before it, and
/// after it, and the vault of the key.
#[derive(sqlx::FromRow)]
struct RevokeRow {
    previous: Option<OffsetDateTime>,
    revoked_at: OffsetDateTime,
    vault_id: Uuid,
}

impl KeyStore for PgStore {
    async fn find_key(&self, hash: &TokenHash) -> Result<Option<ApiKey>, KeyStoreError> {
        let row = sqlx::query_as::<_, KeyRow>(FIND)
            .bind(&hash.as_bytes()[..])
            .fetch_optional(&self.pool)
            .await
            .map_err(key_store_error)?;
        row.map(KeyRow::into_key).transpose()
    }

    async fn record_use(&self, usage: &KeyUse) -> Result<(), KeyStoreError> {
        let at = to_db_time(usage.at()).map_err(helper_error)?;
        let mut connection = self.pool.acquire().await.map_err(key_store_error)?;
        sqlx::query(RECORD_USE)
            .bind(usage.key_id().as_uuid())
            .bind(at)
            .execute(&mut *connection)
            .await
            .map_err(key_store_error)?;
        Ok(())
    }

    async fn insert_key(&self, reach: &VaultReach, key: NewKey) -> Result<(), KeyStoreError> {
        // The key and the event of its issue commit together. A transaction that
        // is dropped before its commit rolls back, whichever step returns early.
        let mut tx = self.pool.begin().await.map_err(key_store_error)?;
        write_key(&mut tx, reach, &key).await?;
        tx.commit().await.map_err(key_store_error)?;
        Ok(())
    }

    async fn list_keys(&self, reach: &impl Reach) -> Result<Vec<ApiKey>, KeyStoreError> {
        let rows = match reach.scope() {
            ReachScope::Vault(vault) => {
                sqlx::query_as::<_, KeyRow>(LIST_VAULT)
                    .bind(vault_uuid(vault))
                    .fetch_all(&self.pool)
                    .await
            }
            ReachScope::Deployment => {
                sqlx::query_as::<_, KeyRow>(LIST_ALL)
                    .fetch_all(&self.pool)
                    .await
            }
        }
        .map_err(key_store_error)?;
        rows.into_iter().map(KeyRow::into_key).collect()
    }

    async fn revoke_key(
        &self,
        reach: &impl Reach,
        key_id: KeyId,
        now: Timestamp,
    ) -> Result<RevokeOutcome, KeyStoreError> {
        let at = to_db_time(now).map_err(helper_error)?;
        let vault = match reach.scope() {
            ReachScope::Vault(vault) => Some(vault_uuid(vault)),
            ReachScope::Deployment => None,
        };
        // The revoke and its event commit together. No row is a key outside the
        // reach, for which nothing is written: the transaction ends unused.
        let mut tx = self.pool.begin().await.map_err(key_store_error)?;
        let row = sqlx::query_as::<_, RevokeRow>(REVOKE)
            .bind(vault)
            .bind(key_id.as_uuid())
            .bind(at)
            .fetch_optional(&mut *tx)
            .await
            .map_err(key_store_error)?;
        let Some(row) = row else {
            return Ok(RevokeOutcome::NotFound);
        };
        let revoked_at = from_db_time(row.revoked_at).map_err(corrupt)?;
        let first = row.previous.is_none();
        let event = AuditEvent::key_revoked(reach, vault_of(row.vault_id), key_id, now, first);
        insert_event(&mut tx, &event).await.map_err(event_failed)?;
        tx.commit().await.map_err(key_store_error)?;
        Ok(if first {
            RevokeOutcome::Revoked(revoked_at)
        } else {
            RevokeOutcome::AlreadyRevoked(revoked_at)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Token, TokenEnv};

    fn time(micros: i64) -> OffsetDateTime {
        to_db_time(Timestamp::from_unix_micros(micros).unwrap()).unwrap()
    }

    fn row() -> KeyRow {
        let token = Token::generate(&TokenEnv::default(), [3; 32]);
        KeyRow {
            key_id: Uuid::from_bytes([1; 16]),
            vault_id: vault_uuid(VaultId::from_array([2; VaultId::LEN])),
            key_prefix: token.prefix().to_string(),
            secret_hash: token.hash().as_bytes().to_vec(),
            label: "collector".to_owned(),
            scopes: vec!["ingest".to_owned(), "read".to_owned()],
            created_at: time(10),
            expires_at: Some(time(20)),
            revoked_at: None,
            last_used_at: Some(time(15)),
            issued_by: Some(Uuid::from_bytes([4; 16])),
        }
    }

    #[test]
    fn a_row_maps_to_the_key_it_holds() {
        let key = row().into_key().unwrap();
        assert_eq!(key.key_id.as_uuid(), Uuid::from_bytes([1; 16]));
        assert_eq!(key.vault, VaultId::from_array([2; VaultId::LEN]));
        assert_eq!(key.scopes.names(), ["ingest", "read"]);
        assert!(key.scopes.contains(Scope::Read));
        assert_eq!(
            key.expires_at,
            Some(Timestamp::from_unix_micros(20).unwrap())
        );
        assert_eq!(key.revoked_at, None);
        assert_eq!(
            key.last_used_at,
            Some(Timestamp::from_unix_micros(15).unwrap())
        );
        assert_eq!(
            key.issued_by,
            Some(KeyId::from_uuid(Uuid::from_bytes([4; 16])))
        );
    }

    #[test]
    fn a_stored_value_that_is_no_domain_value_is_corrupt() {
        let mut unknown_scope = row();
        unknown_scope.scopes = vec!["root".to_owned()];
        assert!(matches!(
            unknown_scope.into_key(),
            Err(KeyStoreError::Corrupt(_))
        ));

        let mut no_scope = row();
        no_scope.scopes = Vec::new();
        assert!(matches!(
            no_scope.into_key(),
            Err(KeyStoreError::Corrupt(_))
        ));

        let mut short_hash = row();
        short_hash.secret_hash = vec![0; 31];
        assert!(matches!(
            short_hash.into_key(),
            Err(KeyStoreError::Corrupt(_))
        ));

        let mut empty_label = row();
        empty_label.label = String::new();
        assert!(matches!(
            empty_label.into_key(),
            Err(KeyStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn the_deployment_reach_is_the_one_this_module_makes() {
        assert_eq!(DeploymentReach::new().scope(), ReachScope::Deployment);
    }

    #[test]
    fn a_fault_of_the_stores_helpers_is_a_backend_error() {
        let fault = StoreError::Backend("a time that cannot be sent".into());
        assert!(matches!(helper_error(fault), KeyStoreError::Backend(_)));
        assert!(matches!(
            helper_error(StoreError::SequenceExhausted),
            KeyStoreError::Backend(_)
        ));
    }
}
