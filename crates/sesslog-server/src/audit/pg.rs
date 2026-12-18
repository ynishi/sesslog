//! The audit log on PostgreSQL: [`AuditLog`] for [`PgStore`], the insert the key
//! store calls inside its transactions, and the prune.
//!
//! It owns the table `audit_events`: its statements (in `statements`), the
//! mapping between its rows and the domain's [`AuditEvent`], and the mapping of
//! a database error to an [`AuditError`]. The times and the vault identifiers
//! are the store's own helpers (`postgres::row`), shared so that a time and a
//! vault have one rule. What an event holds, the coalescing rule and the bound
//! on the flood are in the doc of the parent module `audit`.
//!
//! # Flow
//!
//! ```text
//! record_failure(&failure)   AuditEvent::of_failure ──> acquire a connection ──> INSERT ... ON CONFLICT DO NOTHING
//!                            (no conflict target: the unique index of the window is what conflicts)
//! insert_event(conn, &event) INSERT on the connection of a transaction the caller owns: the key store's,
//!                            so the event commits with the change or the change does not
//! list_events(&reach, ..)    the vault's statement or the whole table's, by reach.scope(); limit + 1 rows,
//!                            newest first ──> EventRow ──> AuditEvent ──> AuditPage::from_overfetch
//! prune_audit_events(..)     one DELETE of the events older than the cut-off
//! ```
//!
//! # Invariants
//!
//! - The event of a failure and the event of a key change are written by the
//!   same insert, from the column values of [`AuditEvent`] and from nowhere
//!   else. The service never chooses the identifier.
//! - A list is bounded by the reach it is given: the vault of a vault reach is
//!   bound as `$1`, and only the deployment reach has a statement without one.
//! - A row is read as the primitives the schema fixes, and every judgement of
//!   meaning is made by the domain's constructors and by the shape of the
//!   event's kind: a stored name no enum knows, a pair of kind and outcome the
//!   table would refuse, or a row that breaks its variant's shape is
//!   [`AuditError::Corrupt`] and never a panic.
//! - Pruning is an inherent method of [`PgStore`] taking the deployment reach,
//!   not a method of the port.
//!
//! # Errors
//!
//! Every database error is [`AuditError::Backend`], whatever its cause (a lost
//! connection, a pool that timed out, a refused statement, a role that may not
//! insert or delete). A stored row that is not an event is
//! [`AuditError::Corrupt`].

mod statements;

use std::num::NonZeroU32;

use sesslog_core::domain::Timestamp;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use self::statements::{
    INSERT, INSERT_FAILURE, LIST_ALL_BEFORE, LIST_ALL_FIRST, LIST_VAULT_BEFORE, LIST_VAULT_FIRST,
    PRUNE,
};
use super::{
    Actor, ActorKind, AuditError, AuditEvent, AuditEventId, AuditKind, AuditLog, AuditOutcome,
    AuditPage, RecordedEvent,
};
use crate::PgStore;
use crate::auth::{AuthFailure, KeyId, KeyRefusal, Scope, Scopes};
use crate::keys::{DeploymentReach, Reach, ReachScope};
use crate::postgres::row::{from_db_time, to_db_time, vault_of, vault_uuid};

/// The error of a database error.
fn backend(error: sqlx::Error) -> AuditError {
    AuditError::Backend(Box::new(error))
}

/// A time of the domain as the database's, or the fault the helper reports of
/// itself.
fn db_time(time: Timestamp) -> Result<OffsetDateTime, AuditError> {
    to_db_time(time).map_err(|error| AuditError::Backend(Box::new(error)))
}

/// Why a stored row is not an event. It holds a fixed text, never a value of
/// the row.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Broken(&'static str);

fn corrupt(reason: &'static str) -> AuditError {
    AuditError::Corrupt(Box::new(Broken(reason)))
}

/// Checks that a row has the shape of its kind.
fn shape(holds: bool) -> Result<(), AuditError> {
    if holds {
        Ok(())
    } else {
        Err(corrupt("a stored audit event breaks the shape of its kind"))
    }
}

/// The values an event binds to the insert, in the primitives the schema
/// fixes. They are read out of the event by its own methods.
struct Columns {
    occurred_at: OffsetDateTime,
    kind: &'static str,
    outcome: &'static str,
    vault: Option<Uuid>,
    actor: &'static str,
    actor_key: Option<Uuid>,
    target_key: Option<Uuid>,
    scope: Option<&'static str>,
    granted: Option<Vec<String>>,
    window_start: Option<OffsetDateTime>,
}

impl Columns {
    fn of(event: &AuditEvent) -> Result<Self, AuditError> {
        Ok(Self {
            occurred_at: db_time(event.occurred_at())?,
            kind: event.kind().as_str(),
            outcome: event.outcome().as_str(),
            vault: event.vault().map(vault_uuid),
            actor: event.actor_kind().as_str(),
            actor_key: event.actor_key().map(|key| key.as_uuid()),
            target_key: event.target_key().map(|key| key.as_uuid()),
            scope: event.scope().map(Scope::as_str),
            granted: event.granted_scopes().map(|scopes| {
                scopes
                    .names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<String>>()
            }),
            window_start: event.window().map(db_time).transpose()?,
        })
    }
}

/// Runs an insert of `statement` for `event` on `connection`.
async fn execute(
    statement: &'static str,
    event: &AuditEvent,
    connection: &mut PgConnection,
) -> Result<(), AuditError> {
    let columns = Columns::of(event)?;
    sqlx::query(statement)
        .bind(columns.occurred_at)
        .bind(columns.kind)
        .bind(columns.outcome)
        .bind(columns.vault)
        .bind(columns.actor)
        .bind(columns.actor_key)
        .bind(columns.target_key)
        .bind(columns.scope)
        .bind(columns.granted)
        .bind(columns.window_start)
        .execute(connection)
        .await
        .map_err(backend)?;
    Ok(())
}

/// Inserts the event of a key change on the connection of the transaction that
/// makes the change, so the two commit together or not at all. The key store's
/// adapter is its one caller.
pub(crate) async fn insert_event(
    connection: &mut PgConnection,
    event: &AuditEvent,
) -> Result<(), AuditError> {
    execute(INSERT, event, connection).await
}

/// An event as the database holds it, in the primitives the schema fixes.
#[derive(sqlx::FromRow)]
struct EventRow {
    event_id: i64,
    occurred_at: OffsetDateTime,
    kind: String,
    outcome: String,
    vault_id: Option<Uuid>,
    actor: String,
    actor_key_id: Option<Uuid>,
    target_key_id: Option<Uuid>,
    scope: Option<String>,
    granted_scopes: Option<Vec<String>>,
    window_start: Option<OffsetDateTime>,
}

/// Who acted, from the actor column and the acting key column together: none
/// for an unidentified actor, and an error for a pair the table would refuse.
fn actor_of(actor: ActorKind, key: Option<KeyId>) -> Result<Option<Actor>, AuditError> {
    match (actor, key) {
        (ActorKind::Key, Some(key)) => Ok(Some(Actor::Key(key))),
        (ActorKind::Command, None) => Ok(Some(Actor::Command)),
        (ActorKind::Unidentified, None) => Ok(None),
        _ => Err(corrupt(
            "a stored audit event has an actor that does not match its key",
        )),
    }
}

impl EventRow {
    /// The event the row holds, with its identifier, or
    /// [`AuditError::Corrupt`].
    fn into_recorded(self) -> Result<RecordedEvent, AuditError> {
        let id = AuditEventId::new(self.event_id)
            .map_err(|_| corrupt("a stored audit event has an identifier below 1"))?;
        Ok(RecordedEvent::new(id, self.into_event()?))
    }

    fn into_event(self) -> Result<AuditEvent, AuditError> {
        let kind = AuditKind::from_name(&self.kind)
            .ok_or_else(|| corrupt("a stored audit event has a kind no version knows"))?;
        let outcome = AuditOutcome::from_name(&self.outcome)
            .ok_or_else(|| corrupt("a stored audit event has an outcome no version knows"))?;
        let actor_kind = ActorKind::from_name(&self.actor)
            .ok_or_else(|| corrupt("a stored audit event has an actor no version knows"))?;
        shape(outcome.kind() == kind)?;
        let at =
            from_db_time(self.occurred_at).map_err(|error| AuditError::Corrupt(Box::new(error)))?;
        let scope = self
            .scope
            .as_deref()
            .map(|name| {
                name.parse::<Scope>()
                    .map_err(|error| AuditError::Corrupt(Box::new(error)))
            })
            .transpose()?;
        let granted = self
            .granted_scopes
            .as_ref()
            .map(|names| {
                Scopes::from_names(names.iter().map(String::as_str))
                    .map_err(|error| AuditError::Corrupt(Box::new(error)))
            })
            .transpose()?;
        let windowed = self.window_start.is_some();
        let vault = self.vault_id.map(vault_of);
        let target = self.target_key_id.map(KeyId::from_uuid);
        let who = actor_of(actor_kind, self.actor_key_id.map(KeyId::from_uuid))?;
        let missing = || corrupt("a stored audit event lacks a value its kind has");
        match outcome {
            AuditOutcome::UnknownKey => {
                shape(who.is_none() && vault.is_none() && target.is_none())?;
                shape(granted.is_none() && windowed)?;
                Ok(AuditEvent::UnknownKey {
                    scope: scope.ok_or_else(missing)?,
                    at,
                })
            }
            AuditOutcome::RevokedKey | AuditOutcome::ExpiredKey | AuditOutcome::MissingScope => {
                let Some(Actor::Key(key)) = who else {
                    return Err(missing());
                };
                shape(target.is_none() && granted.is_none() && windowed)?;
                let reason = match outcome {
                    AuditOutcome::RevokedKey => KeyRefusal::Revoked,
                    AuditOutcome::ExpiredKey => KeyRefusal::Expired,
                    _ => KeyRefusal::MissingScope,
                };
                Ok(AuditEvent::KeyRefused {
                    key,
                    vault: vault.ok_or_else(missing)?,
                    reason,
                    scope: scope.ok_or_else(missing)?,
                    at,
                })
            }
            AuditOutcome::Issued => {
                shape(scope.is_none() && !windowed)?;
                Ok(AuditEvent::KeyIssued {
                    vault: vault.ok_or_else(missing)?,
                    actor: who.ok_or_else(missing)?,
                    key: target.ok_or_else(missing)?,
                    scopes: granted.ok_or_else(missing)?,
                    at,
                })
            }
            AuditOutcome::Revoked | AuditOutcome::AlreadyRevoked => {
                shape(scope.is_none() && granted.is_none() && !windowed)?;
                Ok(AuditEvent::KeyRevoked {
                    vault: vault.ok_or_else(missing)?,
                    actor: who.ok_or_else(missing)?,
                    key: target.ok_or_else(missing)?,
                    first: outcome == AuditOutcome::Revoked,
                    at,
                })
            }
        }
    }
}

impl AuditLog for PgStore {
    async fn record_failure(&self, failure: &AuthFailure) -> Result<(), AuditError> {
        let event = AuditEvent::of_failure(failure);
        let mut connection = self.pool.acquire().await.map_err(backend)?;
        execute(INSERT_FAILURE, &event, &mut connection).await
    }

    async fn list_events(
        &self,
        reach: &impl Reach,
        before: Option<AuditEventId>,
        limit: NonZeroU32,
    ) -> Result<AuditPage, AuditError> {
        // One row more than the page, so the page knows whether more follow.
        let fetch = i64::from(limit.get()) + 1;
        let before = before.map(AuditEventId::get);
        let rows = match (reach.scope(), before) {
            (ReachScope::Vault(vault), None) => {
                sqlx::query_as::<_, EventRow>(LIST_VAULT_FIRST)
                    .bind(vault_uuid(vault))
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (ReachScope::Vault(vault), Some(before)) => {
                sqlx::query_as::<_, EventRow>(LIST_VAULT_BEFORE)
                    .bind(vault_uuid(vault))
                    .bind(before)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (ReachScope::Deployment, None) => {
                sqlx::query_as::<_, EventRow>(LIST_ALL_FIRST)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (ReachScope::Deployment, Some(before)) => {
                sqlx::query_as::<_, EventRow>(LIST_ALL_BEFORE)
                    .bind(before)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
        }
        .map_err(backend)?;
        let events = rows
            .into_iter()
            .map(EventRow::into_recorded)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AuditPage::from_overfetch(events, limit))
    }
}

impl PgStore {
    /// Deletes the audit events older than `before`, and returns how many.
    ///
    /// It takes the deployment reach, which only the command line can make, so
    /// the HTTP layer cannot prune. It is one `DELETE` by the index on the
    /// time. The table's triggers let only a member of the table's owner
    /// delete: through the runtime role the statement fails with
    /// [`AuditError::Backend`], and the command says to run it with the owner
    /// role.
    pub async fn prune_audit_events(
        &self,
        _reach: &DeploymentReach,
        before: Timestamp,
    ) -> Result<u64, AuditError> {
        let cutoff = db_time(before)?;
        let done = sqlx::query(PRUNE)
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(done.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::VaultId;
    use sqlx::PgPool;
    use uuid::Uuid;

    use super::*;
    use crate::auth::{Admin, ApiKey, KeyLabel, Principal, Read, Token, TokenEnv, authenticate};
    use crate::keys::{VaultReach, issue_key};
    use crate::postgres::Ahead;

    const NOW: i64 = 1_700_000_000_000_000;
    const VAULT: VaultId = VaultId::from_array([0xA; VaultId::LEN]);
    const OTHER_VAULT: VaultId = VaultId::from_array([0xB; VaultId::LEN]);

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn key_id(n: u128) -> KeyId {
        KeyId::from_uuid(Uuid::from_u128(n))
    }

    /// A store over a pool that never connects: enough to make the
    /// deployment's reach, which only a `PgStore` makes.
    fn offline_store() -> PgStore {
        let pool =
            PgPool::connect_lazy("postgres://nobody@127.0.0.1:1/none").expect("a URL that parses");
        PgStore {
            pool,
            read_timeout: None,
            behind_notice: None,
            ahead: Ahead::default(),
        }
    }

    fn admin_principal(vault: VaultId) -> Principal<Admin> {
        let token = Token::generate(&TokenEnv::default(), [6; 32]);
        let row = ApiKey {
            key_id: key_id(0xAD),
            vault,
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new("admin").unwrap(),
            scopes: Scopes::new([Scope::Admin]).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        };
        authenticate::<Admin>(Some(&row), &token.hash(), time(NOW)).unwrap()
    }

    /// The new key a reach issues, and the event the issue is recorded as.
    async fn issued_event(reach: &VaultReach, scopes: &[Scope]) -> AuditEvent {
        let recorder = Recorder::default();
        let request = crate::keys::IssueRequest {
            label: KeyLabel::new("new").unwrap(),
            scopes: Scopes::new(scopes.iter().copied()).unwrap(),
            expires_at: None,
            env: TokenEnv::default(),
        };
        issue_key(&recorder, reach, time(NOW), request)
            .await
            .unwrap();
        recorder.0.lock().unwrap().take().expect("an event")
    }

    /// A key store that stores nothing and keeps the event the real one would
    /// write for the key it was given, built with the public constructor.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Option<AuditEvent>>);

    impl crate::keys::KeyStore for Recorder {
        async fn find_key(
            &self,
            _hash: &crate::auth::TokenHash,
        ) -> Result<Option<ApiKey>, crate::keys::KeyStoreError> {
            Ok(None)
        }

        async fn record_use(
            &self,
            _usage: &crate::auth::KeyUse,
        ) -> Result<(), crate::keys::KeyStoreError> {
            Ok(())
        }

        async fn insert_key(
            &self,
            reach: &VaultReach,
            key: crate::keys::NewKey,
        ) -> Result<(), crate::keys::KeyStoreError> {
            *self.0.lock().unwrap() = Some(AuditEvent::key_issued(reach, &key));
            Ok(())
        }

        async fn list_keys(
            &self,
            _reach: &impl Reach,
        ) -> Result<Vec<ApiKey>, crate::keys::KeyStoreError> {
            Ok(Vec::new())
        }

        async fn revoke_key(
            &self,
            _reach: &impl Reach,
            _key_id: KeyId,
            _now: Timestamp,
        ) -> Result<crate::keys::RevokeOutcome, crate::keys::KeyStoreError> {
            Ok(crate::keys::RevokeOutcome::NotFound)
        }
    }

    #[tokio::test]
    async fn an_issue_is_by_the_command_through_its_reach_and_by_the_admin_key_through_its_own() {
        let store = offline_store();
        let command = store.deployment_reach().for_vault(VAULT);
        let by_command = issued_event(&command, &[Scope::Ingest, Scope::Read]).await;
        let AuditEvent::KeyIssued {
            vault,
            actor,
            scopes,
            at,
            ..
        } = by_command
        else {
            panic!("not an issue: {by_command:?}");
        };
        assert_eq!(vault, VAULT);
        assert_eq!(actor, Actor::Command);
        assert_eq!(scopes, Scopes::new([Scope::Ingest, Scope::Read]).unwrap());
        assert_eq!(at, time(NOW));
        assert_eq!(by_command.actor_kind(), ActorKind::Command);
        assert_eq!(by_command.actor_key(), None);

        let principal = admin_principal(OTHER_VAULT);
        let admin = VaultReach::of(&principal);
        let by_admin = issued_event(&admin, &[Scope::Read]).await;
        let AuditEvent::KeyIssued { vault, actor, .. } = by_admin else {
            panic!("not an issue: {by_admin:?}");
        };
        assert_eq!(vault, OTHER_VAULT);
        assert_eq!(actor, Actor::Key(principal.key_id()));
        assert_eq!(by_admin.actor_kind(), ActorKind::Key);
        assert_eq!(by_admin.actor_key(), Some(principal.key_id()));
    }

    #[tokio::test]
    async fn a_revoke_says_whether_it_made_the_revocation_and_whose_vault_it_was_in() {
        let store = offline_store();
        let everywhere = store.deployment_reach();
        let principal = admin_principal(VAULT);
        let admin = VaultReach::of(&principal);
        let key = key_id(1);

        let first = AuditEvent::key_revoked(&admin, OTHER_VAULT, key, time(NOW), true);
        assert_eq!(first.outcome(), AuditOutcome::Revoked);
        assert_eq!(
            first.vault(),
            Some(VAULT),
            "the vault of a vault reach is the reach's, not the row's"
        );
        assert_eq!(first.actor_key(), Some(principal.key_id()));
        assert_eq!(first.target_key(), Some(key));

        let again = AuditEvent::key_revoked(&admin, VAULT, key, time(NOW), false);
        assert_eq!(again.outcome(), AuditOutcome::AlreadyRevoked);

        let by_command = AuditEvent::key_revoked(&everywhere, OTHER_VAULT, key, time(NOW), true);
        assert_eq!(
            by_command.vault(),
            Some(OTHER_VAULT),
            "under the deployment reach the vault is the found row's"
        );
        assert_eq!(by_command.actor_kind(), ActorKind::Command);
        assert_eq!(by_command.actor_key(), None);

        let one_vault = everywhere.for_vault(VAULT);
        let narrowed = AuditEvent::key_revoked(&one_vault, OTHER_VAULT, key, time(NOW), true);
        assert_eq!(narrowed.vault(), Some(VAULT));
        assert_eq!(narrowed.actor_kind(), ActorKind::Command);
    }

    /// The row the database would hold for an event.
    fn row_of(id: i64, event: &AuditEvent) -> EventRow {
        let columns = Columns::of(event).unwrap();
        EventRow {
            event_id: id,
            occurred_at: columns.occurred_at,
            kind: columns.kind.to_owned(),
            outcome: columns.outcome.to_owned(),
            vault_id: columns.vault,
            actor: columns.actor.to_owned(),
            actor_key_id: columns.actor_key,
            target_key_id: columns.target_key,
            scope: columns.scope.map(str::to_owned),
            granted_scopes: columns.granted,
            window_start: columns.window_start,
        }
    }

    fn events() -> Vec<AuditEvent> {
        let token = Token::generate(&TokenEnv::default(), [6; 32]);
        let row = |scopes: &[Scope]| ApiKey {
            key_id: key_id(0xCC),
            vault: VAULT,
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new("k").unwrap(),
            scopes: Scopes::new(scopes.iter().copied()).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        };
        let hash = token.hash();
        let mut revoked = row(&[Scope::Read]);
        revoked.revoked_at = Some(time(1));
        let mut expired = row(&[Scope::Read]);
        expired.expires_at = Some(time(1));
        let under_scoped = row(&[Scope::Ingest]);
        let failure = |found: Option<&ApiKey>| {
            AuditEvent::of_failure(&authenticate::<Read>(found, &hash, time(NOW)).unwrap_err())
        };
        let admin_failure = AuditEvent::of_failure(
            &authenticate::<Admin>(Some(&under_scoped), &hash, time(NOW + 1)).unwrap_err(),
        );
        let principal = admin_principal(VAULT);
        let admin_key = Actor::Key(principal.key_id());
        vec![
            failure(None),
            failure(Some(&revoked)),
            failure(Some(&expired)),
            admin_failure,
            AuditEvent::KeyIssued {
                vault: VAULT,
                actor: Actor::Command,
                key: key_id(2),
                scopes: Scopes::new([Scope::Ingest, Scope::Admin]).unwrap(),
                at: time(NOW),
            },
            AuditEvent::KeyIssued {
                vault: VAULT,
                actor: admin_key,
                key: key_id(3),
                scopes: Scopes::new([Scope::Read]).unwrap(),
                at: time(NOW),
            },
            AuditEvent::KeyRevoked {
                vault: VAULT,
                actor: admin_key,
                key: key_id(2),
                first: true,
                at: time(NOW),
            },
            AuditEvent::KeyRevoked {
                vault: OTHER_VAULT,
                actor: Actor::Command,
                key: key_id(4),
                first: false,
                at: time(NOW),
            },
        ]
    }

    #[test]
    fn a_row_maps_to_its_event_and_back() {
        let all = events();
        let mut pairs = Vec::new();
        for (index, event) in all.iter().enumerate() {
            let id = i64::try_from(index).unwrap() + 1;
            let recorded = row_of(id, event).into_recorded().unwrap();
            assert_eq!(recorded.id().get(), id);
            assert_eq!(recorded.event(), event, "{event:?}");
            let again = Columns::of(recorded.event()).unwrap();
            let before = Columns::of(event).unwrap();
            assert_eq!(again.kind, before.kind);
            assert_eq!(again.outcome, before.outcome);
            assert_eq!(again.vault, before.vault);
            assert_eq!(again.actor_key, before.actor_key);
            assert_eq!(again.window_start, before.window_start);
            pairs.push((event.kind(), event.outcome()));
        }
        // Every pair of kind and outcome the table accepts is produced.
        for outcome in AuditOutcome::ALL {
            assert!(
                pairs.contains(&(outcome.kind(), outcome)),
                "no event of {outcome:?}"
            );
        }
    }

    #[test]
    fn only_a_failure_has_a_window_and_it_is_the_minute_of_its_time() {
        for event in events() {
            let columns = Columns::of(&event).unwrap();
            match event {
                AuditEvent::UnknownKey { .. } | AuditEvent::KeyRefused { .. } => {
                    assert_eq!(
                        columns.window_start,
                        Some(db_time(crate::audit::window_of(event.occurred_at())).unwrap())
                    );
                }
                _ => assert_eq!(columns.window_start, None),
            }
        }
    }

    fn corrupt_row(change: impl FnOnce(&mut EventRow)) -> bool {
        let mut row = row_of(1, &events()[1]);
        change(&mut row);
        matches!(row.into_recorded(), Err(AuditError::Corrupt(_)))
    }

    #[test]
    fn a_stored_name_no_enum_knows_is_corrupt() {
        assert!(corrupt_row(|row| row.kind = "audit".to_owned()));
        assert!(corrupt_row(|row| row.outcome = "no_such_outcome".to_owned()));
        assert!(corrupt_row(|row| row.actor = "robot".to_owned()));
        assert!(corrupt_row(|row| row.scope = Some("root".to_owned())));
        assert!(corrupt_row(|row| row.event_id = 0));
    }

    #[test]
    fn a_row_that_breaks_the_shape_of_its_kind_is_corrupt() {
        // A pair the table would refuse.
        assert!(corrupt_row(|row| row.kind = "key_issue".to_owned()));
        // A refusal of a known key with no vault, no acting key, a granted
        // scope, a target key, or no scope or window.
        assert!(corrupt_row(|row| row.vault_id = None));
        assert!(corrupt_row(|row| row.actor_key_id = None));
        assert!(corrupt_row(|row| row.actor = "command".to_owned()));
        assert!(corrupt_row(
            |row| row.granted_scopes = Some(vec!["read".to_owned()])
        ));
        assert!(corrupt_row(
            |row| row.target_key_id = Some(Uuid::from_u128(1))
        ));
        assert!(corrupt_row(|row| row.scope = None));
        assert!(corrupt_row(|row| row.window_start = None));

        // An unknown token with a vault.
        let mut unknown = row_of(1, &events()[0]);
        unknown.vault_id = Some(Uuid::from_u128(9));
        assert!(matches!(
            unknown.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));

        // An issue with no granted scopes, or with a scope of a refusal.
        let issue = &events()[4];
        let mut no_grant = row_of(1, issue);
        no_grant.granted_scopes = None;
        assert!(matches!(
            no_grant.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));
        let mut empty_grant = row_of(1, issue);
        empty_grant.granted_scopes = Some(Vec::new());
        assert!(matches!(
            empty_grant.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));
        let mut with_scope = row_of(1, issue);
        with_scope.scope = Some("read".to_owned());
        assert!(matches!(
            with_scope.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));

        // A revoke with no target key, or with a window.
        let revoke = &events()[6];
        let mut no_target = row_of(1, revoke);
        no_target.target_key_id = None;
        assert!(matches!(
            no_target.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));
        let mut windowed = row_of(1, revoke);
        windowed.window_start = Some(windowed.occurred_at);
        assert!(matches!(
            windowed.into_recorded(),
            Err(AuditError::Corrupt(_))
        ));
    }

    #[test]
    fn the_failure_of_an_unknown_token_names_no_key_in_its_columns() {
        let unknown = &events()[0];
        let columns = Columns::of(unknown).unwrap();
        assert_eq!(columns.vault, None);
        assert_eq!(columns.actor, "unidentified");
        assert_eq!(columns.actor_key, None);
        assert_eq!(columns.target_key, None);
        assert_eq!(columns.granted, None);
    }
}
