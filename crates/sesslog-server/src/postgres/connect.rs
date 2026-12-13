//! Opening the store without migrating: what
//! [`PgStore::connect`](crate::PgStore::connect) checks, and why it refuses.
//!
//! `serve` and the `admin` commands run as a role that may not change the
//! schema, so they never apply a migration: only `migrate` does, with the
//! owner role. They still must not run over a schema they do not know, so they
//! compare what the database holds with what the binary embeds. The check
//! reads sqlx's own bookkeeping (`_sqlx_migrations`, through sqlx's `Migrate`
//! trait: the dirty flag and the applied versions with their checksums) and
//! writes nothing, not even the table, which sqlx alone owns and which a store
//! that was never migrated therefore does not have.
//!
//! The comparison is a pure function of two lists, so each of its outcomes is a
//! unit test; the read is the only part that touches the database.
//!
//! # Flow
//!
//! ```text
//! connect(pool)
//!   embedded()        the migrations of the binary, down migrations skipped (version, checksum)
//!   read_applied()    dirty_version, list_applied_migrations   (sqlx's Migrate; reads only)
//!        │ the table does not exist: no Applied at all
//!        ▼
//!   verify(&embedded, applied)
//!        ├─ no table ─────────────────────────────> ConnectError::NotMigrated
//!        ├─ a migration left half done ───────────> ConnectError::Dirty
//!        ├─ applied, not embedded ────────────────> ConnectError::Newer
//!        ├─ the first embedded, not applied ──────> ConnectError::Missing
//!        │  (or applied with another checksum) ──> ConnectError::Changed
//!        └─ none of these ────────────────────────> the store
//! ```
//!
//! # Invariants
//!
//! - Nothing is written: no table, no row, and nothing of the crate's own. The
//!   table `_sqlx_migrations` stays sqlx's alone.
//! - Down migrations are skipped, as sqlx's own run skips them.
//! - The first problem found is the one reported, in the order of the flow, and
//!   the embedded migrations are walked in version order, so a database that
//!   lacks several is told about the first.
//!
//! # Errors
//!
//! [`ConnectError`] says which case it is and how to fix it.

use sqlx::PgPool;
use sqlx::migrate::{AppliedMigration, Migrate, MigrateError, Migration};

use super::MIGRATOR;

/// The name of sqlx's table of applied migrations: its default, which the
/// `migrate!` of this crate does not change. The field of the `Migrator` that
/// holds it is hidden from sqlx's documentation, so it is not read here.
const MIGRATIONS_TABLE: &str = "_sqlx_migrations";

/// The code PostgreSQL gives for a table that does not exist.
const UNDEFINED_TABLE: &str = "42P01";

/// The store could not be opened over a database whose migrations it did not
/// apply: [`PgStore::connect`](crate::PgStore::connect) applies none, so the
/// database must already be migrated by a binary that embeds the same
/// migrations.
///
/// Each case says what to run. Migrations are applied by `sesslog-server
/// migrate`, with a database role that may create and change tables.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The database has no migration table: it was never migrated. Run
    /// `sesslog-server migrate` with the owner role.
    #[error("the database was never migrated: run `sesslog-server migrate` with the owner role")]
    NotMigrated,
    /// The first migration this binary embeds that the database lacks. Run
    /// `sesslog-server migrate` with the owner role.
    #[error("migration {version} is not applied: run `sesslog-server migrate` with the owner role")]
    Missing {
        /// The version of the migration.
        version: i64,
    },
    /// A migration was applied with other text than the binary embeds: a
    /// released migration was edited. Never edit a migration that was released;
    /// add a new one, and run the binary the database was migrated by.
    #[error("migration {version} was applied with other text than this binary embeds")]
    Changed {
        /// The version of the migration.
        version: i64,
    },
    /// A migration failed half way and was left in the table. Repair what it
    /// left, remove its row from `_sqlx_migrations`, and run `sesslog-server
    /// migrate` with the owner role.
    #[error("migration {version} was left half done: repair it, then run `sesslog-server migrate`")]
    Dirty {
        /// The version of the migration.
        version: i64,
    },
    /// The database has a migration this binary does not embed: it was migrated
    /// by a newer version. Run a binary at least as new as the database.
    #[error(
        "the database has migration {version}, which this binary does not embed: run a newer binary"
    )]
    Newer {
        /// The version of the migration.
        version: i64,
    },
    /// The migration table could not be read: the database failed or could not
    /// be reached, or the role may not select from `_sqlx_migrations` (the
    /// grants script of the crate grants it).
    #[error("the applied migrations could not be read")]
    Backend(#[source] sqlx::Error),
}

/// What the migration table holds, as sqlx's `Migrate` reads it.
#[derive(Debug)]
pub(super) struct Applied {
    /// The version of a migration that failed half way, if one did.
    pub(super) dirty: Option<i64>,
    /// The applied migrations, in version order.
    pub(super) list: Vec<AppliedMigration>,
}

/// The up migrations of `migrations` as their version and checksum, in the
/// order given. A down migration is skipped, as sqlx's own run skips it.
pub(super) fn embedded_of<'a>(
    migrations: impl IntoIterator<Item = &'a Migration>,
) -> Vec<(i64, &'a [u8])> {
    migrations
        .into_iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .map(|migration| (migration.version, &*migration.checksum))
        .collect()
}

/// The migrations this binary embeds.
pub(super) fn embedded() -> Vec<(i64, &'static [u8])> {
    embedded_of(MIGRATOR.iter())
}

/// Whether `error` is the database saying the table does not exist.
fn is_missing_table(error: &MigrateError) -> bool {
    let (MigrateError::Execute(error) | MigrateError::ExecuteMigration(error, _)) = error else {
        return false;
    };
    error
        .as_database_error()
        .and_then(|database| database.code())
        .is_some_and(|code| code.as_ref() == UNDEFINED_TABLE)
}

fn backend(error: MigrateError) -> ConnectError {
    match error {
        MigrateError::Execute(error) | MigrateError::ExecuteMigration(error, _) => {
            ConnectError::Backend(error)
        }
        other => ConnectError::Backend(sqlx::Error::Protocol(other.to_string())),
    }
}

/// Reads what the migration table holds, or `None` when there is no table. It
/// uses sqlx's own `Migrate` and calls none of its methods that write.
pub(super) async fn read_applied(pool: &PgPool) -> Result<Option<Applied>, ConnectError> {
    let mut connection = pool.acquire().await.map_err(ConnectError::Backend)?;
    let table = MIGRATIONS_TABLE;
    let dirty = match connection.dirty_version(table).await {
        Ok(dirty) => dirty,
        Err(error) if is_missing_table(&error) => return Ok(None),
        Err(error) => return Err(backend(error)),
    };
    let list = connection
        .list_applied_migrations(table)
        .await
        .map_err(backend)?;
    Ok(Some(Applied { dirty, list }))
}

/// Compares what the binary embeds with what the database holds. The cases and
/// their order are in the module doc.
pub(super) fn verify(
    embedded: &[(i64, &[u8])],
    applied: Option<&Applied>,
) -> Result<(), ConnectError> {
    let Some(applied) = applied else {
        return Err(ConnectError::NotMigrated);
    };
    if let Some(version) = applied.dirty {
        return Err(ConnectError::Dirty { version });
    }
    if let Some(unknown) = applied
        .list
        .iter()
        .find(|done| !embedded.iter().any(|(version, _)| *version == done.version))
    {
        return Err(ConnectError::Newer {
            version: unknown.version,
        });
    }
    for (version, checksum) in embedded {
        match applied.list.iter().find(|done| done.version == *version) {
            None => return Err(ConnectError::Missing { version: *version }),
            Some(done) if done.checksum.as_ref() != *checksum => {
                return Err(ConnectError::Changed { version: *version });
            }
            Some(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use sqlx::SqlStr;
    use sqlx::migrate::MigrationType;

    use super::*;

    fn done(version: i64, checksum: &'static [u8]) -> AppliedMigration {
        AppliedMigration {
            version,
            checksum: Cow::Borrowed(checksum),
        }
    }

    fn applied(list: Vec<AppliedMigration>) -> Applied {
        Applied { dirty: None, list }
    }

    const ONE: &[u8] = &[1];
    const TWO: &[u8] = &[2];
    const THREE: &[u8] = &[3];

    fn embedded_three() -> Vec<(i64, &'static [u8])> {
        vec![(1, ONE), (2, TWO), (3, THREE)]
    }

    #[test]
    fn a_database_that_holds_what_the_binary_embeds_passes() {
        let all = applied(vec![done(1, ONE), done(2, TWO), done(3, THREE)]);
        assert!(verify(&embedded_three(), Some(&all)).is_ok());
        assert!(verify(&[], Some(&applied(Vec::new()))).is_ok());
    }

    #[test]
    fn no_migration_table_is_a_database_never_migrated() {
        assert!(matches!(
            verify(&embedded_three(), None),
            Err(ConnectError::NotMigrated)
        ));
        // A table that exists and is empty is migrated by none, which is a
        // missing first migration, not a missing table.
        assert!(matches!(
            verify(&embedded_three(), Some(&applied(Vec::new()))),
            Err(ConnectError::Missing { version: 1 })
        ));
    }

    #[test]
    fn a_missing_migration_is_named_and_the_first_one_is_the_one_named() {
        let two_of_three = applied(vec![done(1, ONE), done(2, TWO)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&two_of_three)),
            Err(ConnectError::Missing { version: 3 })
        ));
        let gap = applied(vec![done(1, ONE), done(3, THREE)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&gap)),
            Err(ConnectError::Missing { version: 2 })
        ));
    }

    #[test]
    fn a_migration_applied_with_another_checksum_is_changed() {
        let other = applied(vec![done(1, ONE), done(2, THREE), done(3, THREE)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&other)),
            Err(ConnectError::Changed { version: 2 })
        ));
    }

    #[test]
    fn a_migration_left_half_done_is_dirty() {
        let mut half = applied(vec![done(1, ONE), done(2, TWO)]);
        half.dirty = Some(3);
        assert!(matches!(
            verify(&embedded_three(), Some(&half)),
            Err(ConnectError::Dirty { version: 3 })
        ));
    }

    #[test]
    fn a_migration_the_binary_does_not_embed_is_newer() {
        let ahead = applied(vec![
            done(1, ONE),
            done(2, TWO),
            done(3, THREE),
            done(4, ONE),
        ]);
        assert!(matches!(
            verify(&embedded_three(), Some(&ahead)),
            Err(ConnectError::Newer { version: 4 })
        ));
    }

    #[test]
    fn a_down_migration_is_skipped() {
        let migration = |version, migration_type| {
            Migration::new(
                version,
                Cow::Borrowed("probe"),
                migration_type,
                SqlStr::from_static("SELECT 1"),
                false,
            )
        };
        let list = vec![
            migration(1, MigrationType::ReversibleUp),
            migration(1, MigrationType::ReversibleDown),
            migration(2, MigrationType::Simple),
        ];
        let versions: Vec<i64> = embedded_of(&list)
            .into_iter()
            .map(|(version, _)| version)
            .collect();
        assert_eq!(versions, [1, 2]);
    }

    #[test]
    fn the_migrations_of_the_binary_are_in_version_order_and_have_checksums() {
        let all = embedded();
        assert!(all.len() >= 3, "0001, 0002 and 0003 are embedded");
        assert!(all.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(all.iter().all(|(_, checksum)| !checksum.is_empty()));
        assert_eq!(all[0].0, 1);
    }

    #[test]
    fn every_case_says_what_to_run_or_what_is_wrong() {
        assert!(ConnectError::NotMigrated.to_string().contains("migrate"));
        assert!(
            ConnectError::Missing { version: 3 }
                .to_string()
                .contains("migrate")
        );
        assert!(
            ConnectError::Dirty { version: 3 }
                .to_string()
                .contains("half done")
        );
        assert!(
            ConnectError::Newer { version: 4 }
                .to_string()
                .contains("newer binary")
        );
        assert!(
            ConnectError::Changed { version: 2 }
                .to_string()
                .contains("other text")
        );
    }
}
