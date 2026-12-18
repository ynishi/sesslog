//! Opening the store without migrating: what
//! [`PgStore::connect`](crate::PgStore::connect) checks, and why it refuses.
//!
//! `serve` and the `admin` commands run as a role that may not change the
//! schema, so they never apply a migration: only `migrate` does, with the
//! owner role. They still must not run over a schema they do not know, so they
//! compare what the database holds with what the binary embeds: every
//! migration the binary embeds must be applied, as embedded, and none left half
//! done. Migrations that only a later binary knows may be applied too: an upgrade
//! that stops between its migration and its deploy leaves the previous binary
//! running on a schema one step ahead, and it must be able to start again. The
//! check reads sqlx's own bookkeeping (`_sqlx_migrations`, through sqlx's `Migrate`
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
//!        ├─ applied, not embedded, and not later
//!        │  than every embedded version ──────────> ConnectError::Foreign
//!        ├─ the first embedded, not applied ──────> ConnectError::Missing
//!        │  (or applied with another checksum) ──> ConnectError::Changed
//!        └─ none of these ────────────────────────> Ok(Ahead): the versions applied
//!                                                   beyond every embedded one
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
//! - A migration the binary does not embed passes only when its version is
//!   greater than every embedded one. One below or between them is a database of
//!   another line, not of a newer release, and is refused. The check cannot know
//!   what a later migration does: that the binary runs on it is the rule of
//!   adding first, kept by whoever writes the migration (see
//!   [`PgStore`](crate::PgStore)).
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
/// database must already be migrated by a binary that embeds these migrations,
/// or by a later one that embeds these and more.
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
    /// The database has a migration this binary does not embed that is not later
    /// than all it embeds: the binary and the database are of different lines.
    /// Run the binary the database was migrated by.
    #[error(
        "the database has migration {version}, which this binary does not embed and which is not later than all it embeds: the binary and the database are of different lines, run the binary the database was migrated by"
    )]
    Foreign {
        /// The version of the migration.
        version: i64,
    },
    /// The migration table could not be read: the database failed or could not
    /// be reached, or the role may not select from `_sqlx_migrations` (the
    /// grants script of the crate grants it).
    #[error("the applied migrations could not be read")]
    Backend(#[source] sqlx::Error),
}

/// The versions of the applied migrations that are later than every migration
/// the binary embeds, in order: the database was migrated by a newer binary than
/// this one, and this one runs as the previous version of an upgrade. Empty when
/// the database holds exactly what the binary embeds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ahead(Vec<i64>);

impl Ahead {
    /// Whether no applied migration is later than the binary's.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The versions, in order.
    pub fn versions(&self) -> &[i64] {
        &self.0
    }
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

/// Compares what the binary embeds with what the database holds, and answers
/// which applied migrations are later than all it embeds. The cases and their
/// order are in the module doc.
pub(super) fn verify(
    embedded: &[(i64, &[u8])],
    applied: Option<&Applied>,
) -> Result<Ahead, ConnectError> {
    let Some(applied) = applied else {
        return Err(ConnectError::NotMigrated);
    };
    if let Some(version) = applied.dirty {
        return Err(ConnectError::Dirty { version });
    }
    let last = embedded.iter().map(|(version, _)| *version).max();
    let is_ahead = |version: i64| last.is_none_or(|last| version > last);
    if let Some(unknown) = applied.list.iter().find(|done| {
        !is_ahead(done.version) && !embedded.iter().any(|(version, _)| *version == done.version)
    }) {
        return Err(ConnectError::Foreign {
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
    let mut ahead: Vec<i64> = applied
        .list
        .iter()
        .map(|done| done.version)
        .filter(|version| is_ahead(*version))
        .collect();
    ahead.sort_unstable();
    Ok(Ahead(ahead))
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
        assert!(
            verify(&embedded_three(), Some(&all))
                .expect("passes")
                .is_empty()
        );
        assert!(
            verify(&[], Some(&applied(Vec::new())))
                .expect("passes")
                .is_empty()
        );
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
    fn a_later_migration_passes_and_is_listed_in_order() {
        let ahead = applied(vec![
            done(1, ONE),
            done(2, TWO),
            done(3, THREE),
            done(4, ONE),
            done(5, TWO),
        ]);
        let answer = verify(&embedded_three(), Some(&ahead)).expect("later migrations pass");
        assert_eq!(answer.versions(), [4, 5]);
        assert!(!answer.is_empty());
    }

    #[test]
    fn a_database_that_holds_exactly_the_embedded_ones_is_not_ahead() {
        let all = applied(vec![done(1, ONE), done(2, TWO), done(3, THREE)]);
        let answer = verify(&embedded_three(), Some(&all)).expect("passes");
        assert!(answer.is_empty());
        assert!(answer.versions().is_empty());
    }

    #[test]
    fn an_unknown_migration_below_or_between_the_embedded_ones_is_foreign() {
        // Below every embedded version.
        let below = applied(vec![
            done(0, ONE),
            done(1, ONE),
            done(2, TWO),
            done(3, THREE),
        ]);
        assert!(matches!(
            verify(&embedded_three(), Some(&below)),
            Err(ConnectError::Foreign { version: 0 })
        ));
        // Between embedded ones.
        let embedded: Vec<(i64, &[u8])> = vec![(1, ONE), (3, THREE)];
        let between = applied(vec![done(1, ONE), done(2, TWO), done(3, THREE)]);
        assert!(matches!(
            verify(&embedded, Some(&between)),
            Err(ConnectError::Foreign { version: 2 })
        ));
        // Also when later migrations are applied too.
        let and_later = applied(vec![
            done(1, ONE),
            done(2, TWO),
            done(3, THREE),
            done(4, ONE),
        ]);
        assert!(matches!(
            verify(&embedded, Some(&and_later)),
            Err(ConnectError::Foreign { version: 2 })
        ));
    }

    #[test]
    fn a_migration_left_half_done_is_refused_whatever_its_version() {
        let mut half = applied(vec![done(1, ONE), done(2, TWO), done(3, THREE)]);
        half.dirty = Some(4);
        assert!(matches!(
            verify(&embedded_three(), Some(&half)),
            Err(ConnectError::Dirty { version: 4 })
        ));
    }

    #[test]
    fn the_cases_are_checked_in_the_order_of_the_flow() {
        // Dirty before Foreign, Foreign before Missing, and the embedded
        // migrations are walked in version order, so the first fault is told.
        let mut dirty_and_foreign = applied(vec![done(0, ONE)]);
        dirty_and_foreign.dirty = Some(2);
        assert!(matches!(
            verify(&embedded_three(), Some(&dirty_and_foreign)),
            Err(ConnectError::Dirty { version: 2 })
        ));
        let foreign_and_missing = applied(vec![done(0, ONE), done(1, ONE)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&foreign_and_missing)),
            Err(ConnectError::Foreign { version: 0 })
        ));
        let missing_then_changed = applied(vec![done(1, ONE), done(3, TWO)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&missing_then_changed)),
            Err(ConnectError::Missing { version: 2 })
        ));
        let changed_then_missing = applied(vec![done(1, TWO), done(3, THREE)]);
        assert!(matches!(
            verify(&embedded_three(), Some(&changed_then_missing)),
            Err(ConnectError::Changed { version: 1 })
        ));
    }

    #[test]
    fn a_binary_that_embeds_nothing_passes_any_migrated_database() {
        let all = applied(vec![done(1, ONE), done(2, TWO), done(3, THREE)]);
        let answer = verify(&[], Some(&all)).expect("it has none of its own to miss");
        assert_eq!(answer.versions(), [1, 2, 3]);
        let mut half = applied(vec![done(1, ONE)]);
        half.dirty = Some(2);
        assert!(matches!(
            verify(&[], Some(&half)),
            Err(ConnectError::Dirty { version: 2 })
        ));
        assert!(matches!(verify(&[], None), Err(ConnectError::NotMigrated)));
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
        let foreign = ConnectError::Foreign { version: 2 }.to_string();
        assert!(foreign.contains("migration 2"));
        assert!(foreign.contains("different lines"));
        assert!(
            ConnectError::Changed { version: 2 }
                .to_string()
                .contains("other text")
        );
    }
}
