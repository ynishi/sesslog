//! The statements of the audit events, as fixed text.
//!
//! No value is formatted into the text: every value is a bound parameter, and
//! each statement here is a constant, typed in the text (`$n::type`) so that it
//! can be planned without values. This file uses nothing of the crate, so a
//! test can plan exactly the text that runs.
//!
//! Which index each list reads through is stated in the doc of
//! [`PgStore`](crate::PgStore) and checked by the tests against PostgreSQL.

/// The columns of an event, in the order [`EventRow`](super::EventRow) reads
/// them.
macro_rules! event_columns {
    () => {
        "event_id, occurred_at, kind, outcome, vault_id, actor, actor_key_id, target_key_id, \
         scope, granted_scopes, window_start"
    };
}

/// The insert of an event: `$1` the time, `$2` the kind, `$3` the outcome, `$4`
/// the vault or null, `$5` the actor, `$6` the acting key or null, `$7` the
/// target key or null, `$8` the scope or null, `$9` the granted scopes or null,
/// `$10` the start of the coalescing window or null. The identifier is the
/// table's: the service never chooses one.
macro_rules! insert {
    () => {
        "INSERT INTO audit_events ( \
             occurred_at, kind, outcome, vault_id, actor, actor_key_id, target_key_id, scope, \
             granted_scopes, window_start \
         ) VALUES ( \
             $1::timestamptz, $2::text, $3::text, $4::uuid, $5::text, $6::uuid, $7::uuid, \
             $8::text, $9::text[], $10::timestamptz \
         )"
    };
}

/// The insert of the event of a key change, inside the transaction of the
/// change. It has no conflict clause: such an event is never coalesced, so a
/// conflict would be a fault the transaction should report.
pub(super) const INSERT: &str = insert!();

/// The insert of the event of a refused request. A second failure of one
/// bucket in one minute conflicts with the unique index of the table and adds
/// nothing. It names no conflict target: the inference of a partial index would
/// have to repeat its predicate, and with none any unique violation does
/// nothing, where the only unique constraints are the identity (which never
/// conflicts) and that index. It updates nothing, so the role that runs it
/// needs no right to update.
pub(super) const INSERT_FAILURE: &str = concat!(insert!(), " ON CONFLICT DO NOTHING");

/// The events of one vault, newest first: `$1` the vault, `$2` how many rows.
/// It reads through `idx_audit_events_vault`, whose second column is the
/// identifier descending, so nothing sorts.
pub(super) const LIST_VAULT_FIRST: &str = concat!(
    "SELECT ",
    event_columns!(),
    " FROM audit_events WHERE vault_id = $1::uuid ORDER BY event_id DESC LIMIT $2::bigint"
);

/// The events of one vault below an identifier: `$1` the vault, `$2` the
/// identifier, `$3` how many rows.
pub(super) const LIST_VAULT_BEFORE: &str = concat!(
    "SELECT ",
    event_columns!(),
    " FROM audit_events WHERE vault_id = $1::uuid AND event_id < $2::bigint \
     ORDER BY event_id DESC LIMIT $3::bigint"
);

/// The events of every vault, and those of no vault, newest first: `$1` how
/// many rows. It reads the primary key backward, so nothing sorts.
pub(super) const LIST_ALL_FIRST: &str = concat!(
    "SELECT ",
    event_columns!(),
    " FROM audit_events ORDER BY event_id DESC LIMIT $1::bigint"
);

/// The events of every vault below an identifier: `$1` the identifier, `$2` how
/// many rows.
pub(super) const LIST_ALL_BEFORE: &str = concat!(
    "SELECT ",
    event_columns!(),
    " FROM audit_events WHERE event_id < $1::bigint ORDER BY event_id DESC LIMIT $2::bigint"
);

/// The prune: `$1` the cut-off. It deletes the events older than it by
/// `idx_audit_events_occurred_at`. The triggers of the table let only a member
/// of the table's owner through.
pub(super) const PRUNE: &str = "DELETE FROM audit_events WHERE occurred_at < $1::timestamptz";

#[cfg(test)]
mod tests {
    use super::*;

    /// The migration that makes the table and its indexes.
    const MIGRATION: &str = include_str!("../../../migrations/0003_create_audit_events.sql");

    /// The text of the table's definition, from its name to its closing line.
    fn table() -> &'static str {
        MIGRATION
            .split("CREATE TABLE audit_events")
            .nth(1)
            .and_then(|rest| rest.split("\n);").next())
            .expect("the migration makes the table")
    }

    #[test]
    fn the_columns_are_those_of_the_table() {
        for column in event_columns!().split(',').map(str::trim) {
            assert!(table().contains(column), "the table has no column {column}");
        }
        let insert = insert!();
        let columns = insert
            .split("audit_events ( ")
            .nth(1)
            .and_then(|rest| rest.split(" ) VALUES").next())
            .expect("the insert names its columns");
        for column in columns.split(',').map(str::trim) {
            assert!(table().contains(column), "the table has no column {column}");
        }
        assert!(
            !columns.contains("event_id"),
            "the service never chooses an identifier"
        );
    }

    #[test]
    fn the_insert_has_one_parameter_for_each_column_it_names() {
        let insert = INSERT;
        let columns = insert
            .split("audit_events ( ")
            .nth(1)
            .and_then(|rest| rest.split(" ) VALUES").next())
            .expect("the insert names its columns")
            .split(',')
            .count();
        for number in 1..=columns {
            assert!(insert.contains(&format!("${number}::")), "no ${number}");
        }
        assert!(!insert.contains(&format!("${}::", columns + 1)));
    }

    #[test]
    fn the_failure_insert_does_nothing_on_a_conflict_names_no_target_and_updates_nothing() {
        assert!(INSERT_FAILURE.starts_with(INSERT));
        assert!(INSERT_FAILURE.ends_with(" ON CONFLICT DO NOTHING"));
        assert!(!INSERT_FAILURE.contains("ON CONFLICT ("));
        assert!(!INSERT_FAILURE.contains("ON CONSTRAINT"));
        assert!(!INSERT_FAILURE.to_uppercase().contains("UPDATE"));
        assert!(
            !INSERT.contains("ON CONFLICT"),
            "a key change's event never conflicts"
        );
    }

    #[test]
    fn no_statement_but_the_prune_removes_or_changes_a_row() {
        for statement in [
            INSERT,
            INSERT_FAILURE,
            LIST_VAULT_FIRST,
            LIST_VAULT_BEFORE,
            LIST_ALL_FIRST,
            LIST_ALL_BEFORE,
        ] {
            let upper = statement.to_uppercase();
            assert!(
                !upper.contains("UPDATE") && !upper.contains("DELETE"),
                "{statement}"
            );
        }
        assert!(PRUNE.starts_with("DELETE FROM audit_events WHERE occurred_at < "));
    }

    #[test]
    fn a_text_is_the_statement_of_its_name() {
        assert!(LIST_VAULT_FIRST.contains("WHERE vault_id = $1::uuid"));
        assert!(LIST_VAULT_BEFORE.contains("event_id < $2::bigint"));
        assert!(!LIST_ALL_FIRST.contains("WHERE"));
        assert!(LIST_ALL_BEFORE.contains("WHERE event_id < $1::bigint"));
        for list in [
            LIST_VAULT_FIRST,
            LIST_VAULT_BEFORE,
            LIST_ALL_FIRST,
            LIST_ALL_BEFORE,
        ] {
            assert!(list.contains("ORDER BY event_id DESC LIMIT"), "{list}");
        }
    }
}
