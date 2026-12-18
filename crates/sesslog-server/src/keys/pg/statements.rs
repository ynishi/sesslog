//! The statements of the key store, as fixed text.
//!
//! No value is formatted into the text: every value is a bound parameter, and
//! each statement here is a constant, typed in the text (`$n::type`) so that it
//! can be planned without values. The insert is beside the adapter, in
//! `keys::pg`, because it expands the fragment `ensure_vault!()` of the
//! store's statements; this file holds the others and uses nothing of the
//! crate, so a test can plan exactly the text that runs.
//!
//! Which index each reads through is stated in the doc of
//! [`PgStore`](crate::PgStore) and checked by the tests against PostgreSQL.

/// The columns of a key, in the order [`KeyRow`](super::KeyRow) reads them.
macro_rules! key_columns {
    () => {
        "key_id, vault_id, key_prefix, secret_hash, label, scopes, created_at, expires_at, \
         revoked_at, last_used_at, issued_by"
    };
}

/// The key of a token, by the hash of the token: `$1`. The unique index on
/// `secret_hash` is the index of this one lookup a request makes.
pub(super) const FIND: &str = concat!(
    "SELECT ",
    key_columns!(),
    " FROM api_keys WHERE secret_hash = $1::bytea"
);

/// The use record: `$1` the key, `$2` the time of the request. The last use is
/// the later of the stored time and this one, so two writes that finish out of
/// order never move it back. It reads and writes by the primary key and
/// touches no other column, so it plays no part in authentication.
pub(super) const RECORD_USE: &str = "UPDATE api_keys \
     SET last_used_at = GREATEST(COALESCE(last_used_at, $2::timestamptz), $2::timestamptz) \
     WHERE key_id = $1::uuid";

/// The keys of one vault, in the order they were made: `$1` the vault. It
/// reads through `idx_api_keys_vault`, whose last column is the tie-break, so
/// nothing sorts.
pub(super) const LIST_VAULT: &str = concat!(
    "SELECT ",
    key_columns!(),
    " FROM api_keys WHERE vault_id = $1::uuid ORDER BY created_at, key_id"
);

/// The keys of every vault, in the order they were made.
pub(super) const LIST_ALL: &str = concat!(
    "SELECT ",
    key_columns!(),
    " FROM api_keys ORDER BY created_at, key_id"
);

/// Locks the row of a vault: `$1` the vault. It is the lock the first key of a
/// vault is stored under: two stores of a first key for one vault take turns,
/// and the second reads the keys the first stored. `FOR NO KEY UPDATE` conflicts
/// with itself and not with the `FOR KEY SHARE` an entry or a key takes of the
/// row, so a batch or a key issued at the same time is not held up. It compares
/// no time and no scope: what a vault's keys mean is `auth`'s.
pub(super) const LOCK_VAULT: &str =
    "SELECT vault_id FROM vaults WHERE vault_id = $1::uuid FOR NO KEY UPDATE";

/// Revokes a key: `$1` the vault the reach is bound to, or null for the
/// deployment, `$2` the key, `$3` the time of the revocation.
///
/// The row is locked first, so two revokes of one key take turns and the second
/// sees the first's time. `revoked_at` keeps the first time
/// (`COALESCE(revoked_at, $3)`). The answer is the time before the statement
/// (null when this statement revoked the key), the time after, and the vault of
/// the row, which the audit event needs under the deployment reach, whose
/// request names none; no row is a key that is not within the reach.
pub(super) const REVOKE: &str = "WITH target AS ( \
         SELECT key_id, vault_id, revoked_at AS previous FROM api_keys \
         WHERE key_id = $2::uuid AND ($1::uuid IS NULL OR vault_id = $1::uuid) FOR UPDATE \
     ), done AS ( \
         UPDATE api_keys SET revoked_at = COALESCE(api_keys.revoked_at, $3::timestamptz) \
         FROM target WHERE api_keys.key_id = target.key_id \
         RETURNING api_keys.revoked_at \
     ) \
     SELECT target.previous, done.revoked_at, target.vault_id FROM target, done";

#[cfg(test)]
mod tests {
    use super::*;

    /// The migration that makes the table and its indexes.
    const MIGRATION: &str = include_str!("../../../migrations/0002_create_api_keys.sql");

    #[test]
    fn the_columns_are_those_of_the_table() {
        let table = MIGRATION
            .split("CREATE TABLE api_keys")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("the migration makes the table");
        for column in key_columns!().split(',').map(str::trim) {
            assert!(table.contains(column), "the table has no column {column}");
        }
    }

    #[test]
    fn the_use_record_touches_the_last_use_alone() {
        assert!(RECORD_USE.contains("SET last_used_at = GREATEST("));
        assert!(!RECORD_USE.contains("revoked_at"));
        assert!(!RECORD_USE.contains("expires_at"));
        assert!(RECORD_USE.contains("WHERE key_id = $1::uuid"));
    }

    #[test]
    fn a_text_is_the_statement_of_its_name() {
        assert!(FIND.contains("WHERE secret_hash = $1::bytea"));
        assert!(LIST_VAULT.contains("WHERE vault_id = $1::uuid"));
        assert!(!LIST_ALL.contains("WHERE"));
        assert!(REVOKE.contains("COALESCE(api_keys.revoked_at, $3::timestamptz)"));
        assert!(REVOKE.contains("target.vault_id FROM target, done"));
        assert!(LOCK_VAULT.contains("WHERE vault_id = $1::uuid FOR NO KEY UPDATE"));
    }

    #[test]
    fn the_lock_of_a_vault_compares_no_time_and_no_scope() {
        for word in ["now()", "expires_at", "revoked_at", "scopes", "api_keys"] {
            assert!(!LOCK_VAULT.contains(word), "{word}");
        }
    }
}
