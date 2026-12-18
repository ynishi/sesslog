//! The grants script, and the one function that runs it.
//!
//! The runtime role is given what it needs by the script `sql/runtime_grants.sql`.
//! The crate embeds that file here, once ([`RUNTIME_GRANTS`]): the command
//! `sesslog-server grant` runs its text, the crate doc shows it, and the tests
//! read it as it is. The binary does not build a grant of its own, and it does
//! not change one word of the script: what runs is what is shown (DEC-12, DEC-32).

use sqlx::PgPool;

/// The script that grants the runtime role what it needs, as the crate ships it.
///
/// It is plain SQL with no command of a client, so it runs through any
/// connection as the owner of the tables, after the migrations and again after
/// any migration that adds a table. It is idempotent.
pub const RUNTIME_GRANTS: &str = include_str!("../../sql/runtime_grants.sql");

/// The grants could not be applied; nothing was changed.
///
/// The source is the error of sqlx, which carries the database's message. The
/// usual causes are a database not migrated (the script names tables the
/// migrations make: run `sesslog-server migrate` first), a group role
/// `sesslog_service` that was never made, and a role that does not own the
/// tables.
#[derive(Debug, thiserror::Error)]
#[error("the grants of the runtime role could not be applied; nothing was changed")]
pub struct GrantError(#[source] sqlx::Error);

/// Runs [`RUNTIME_GRANTS`] on the database of `pool`, in one transaction.
///
/// It applies no migration and checks none. The role of `pool` must own the
/// tables, as the migrations' role does. Any statement that fails rolls the
/// whole script back, so a database is never left half granted. Running it again
/// changes nothing.
///
/// # Errors
///
/// [`GrantError`] when the database could not be reached or refused a
/// statement; the database has not changed.
pub async fn grant_runtime_role(pool: &PgPool) -> Result<(), GrantError> {
    let mut transaction = pool.begin().await.map_err(GrantError)?;
    sqlx::raw_sql(RUNTIME_GRANTS)
        .execute(&mut *transaction)
        .await
        .map_err(GrantError)?;
    transaction.commit().await.map_err(GrantError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_plain_sql_that_a_client_command_would_not_be() {
        // The command runs the text through the wire protocol, which knows no
        // command of psql: a line of a meta command would be a syntax error.
        for line in RUNTIME_GRANTS.lines() {
            assert!(!line.starts_with('\\'), "a psql command: {line}");
        }
        assert!(RUNTIME_GRANTS.contains("GRANT USAGE ON SCHEMA public TO sesslog_service;"));
    }
}
