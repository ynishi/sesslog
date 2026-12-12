//! The key store, the session list and the HTTP service against PostgreSQL.
//!
//! The tests need a PostgreSQL server that `SESSLOG_TEST_DATABASE_URL` names, so
//! each is ignored by a plain `cargo test`. `just rust-test-postgres` runs them
//! beside the contract suite of the store, and `just test-postgres-docker`
//! starts a server for them. Every test uses vaults no other run has used, so
//! tests share one database. One test stores rows that are no valid key; a
//! [`CorruptRows`] guard deletes them and makes that test and the list of every
//! vault take turns.
//!
//! The statements are taken from their own files by `#[path]`, so the plans are
//! of what runs. The unit tests of those files are compiled in here too, so they
//! also run in this binary.

use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use sesslog_core::app::Store;
use sesslog_core::domain::{SessionKey, Timestamp, VaultId};
use sesslog_server::PgStore;
use sesslog_server::auth::{
    Admin, KeyId, KeyLabel, Read, Scope, Scopes, Token, TokenEnv, authenticate,
};
use sesslog_server::http::{ServiceOptions, router};
use sesslog_server::keys::{
    IssueRequest, IssuedKey, KeyStore, KeyStoreError, RevokeOutcome, VaultReach, issue_key,
};
use sesslog_server::sessions::{SessionHeadCursor, SessionList};
use sqlx::{AssertSqlSafe, Row};

/// The statements of the store and of the key store, as they send them. The
/// test that plans them takes the text from their own files, so it plans what
/// runs.
#[allow(dead_code)]
#[path = "../src/postgres/sql.rs"]
mod sql;

#[allow(dead_code)]
#[path = "../src/keys/pg/statements.rs"]
mod key_sql;

mod fake;
mod support;

use fake::{Spec, get, post_batch, post_json, request, send, stream_of};
use support::{at, block_on, entry_with, fresh_vault, shared, size, uuid_of};

/// Tests against the database, each ignored without one.
macro_rules! database_tests {
    ($($(#[$meta:meta])* fn $name:ident() $body:block)*) => {
        $(
            #[test]
            #[ignore = "needs a PostgreSQL database: run with `just rust-test-postgres`"]
            $(#[$meta])*
            fn $name() $body
        )*
    };
}

/// The time now, by the clock of the machine the test runs on.
fn now() -> Timestamp {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after the epoch");
    at(i64::try_from(elapsed.as_micros()).expect("a time in range"))
}

/// The label of the `api_keys` rows that the corrupt-key test stores on purpose:
/// rows no domain value is, which the key store is right to refuse to read.
const CORRUPT_LABEL: &str = "zz-corrupt-row";

/// Serialises the test that stores such rows with every test that reads the keys
/// of every vault. The database is shared by the tests, and the list of the
/// deployment reads each vault's rows, so without it that list fails whenever it
/// runs while the corrupt row exists. A test that lists one vault needs no lock:
/// the corrupt rows are in a vault of their own. The lock holds within one
/// process, the way `cargo test` runs the tests of a binary as threads; a
/// runner with a process per test, or two runs at once on one database, would
/// need a lock in the database instead.
static CORRUPT_ROW: Mutex<()> = Mutex::new(());

/// The lock of [`CORRUPT_ROW`], held with the guarantee that no corrupt row is
/// left in the database when it is taken and none when it is released, even
/// when the test panics. Taking it also removes the rows an aborted earlier run
/// left in a database that is reused.
struct CorruptRows {
    _lock: MutexGuard<'static, ()>,
}

impl CorruptRows {
    fn hold() -> Self {
        let lock = CORRUPT_ROW
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        remove_corrupt_rows();
        Self { _lock: lock }
    }
}

impl Drop for CorruptRows {
    fn drop(&mut self) {
        // The lock is still held here: fields drop after this.
        remove_corrupt_rows();
    }
}

/// Deletes the rows that carry [`CORRUPT_LABEL`].
fn remove_corrupt_rows() {
    let removed = block_on(
        sqlx::query("DELETE FROM api_keys WHERE label = $1")
            .bind(CORRUPT_LABEL)
            .execute(&shared().pool),
    );
    // arch-lint: allow(no-error-swallowing) reason="this runs in a Drop that may run while a test panics, where a second panic would abort; a failed delete is reported and the next run removes the rows"
    if let Err(error) = removed {
        eprintln!("the corrupt rows of the test could not be removed: {error}");
    }
}

/// A time this many microseconds after `base`.
fn after(base: Timestamp, micros: i64) -> Timestamp {
    at(base.unix_micros() + micros)
}

fn store() -> &'static PgStore {
    &shared().store
}

/// Issues a key in `vault` as the command does: through the deployment's reach.
fn issue(vault: VaultId, scopes: &[Scope]) -> IssuedKey {
    let store = store();
    let reach = store.deployment_reach().for_vault(vault);
    let request = IssueRequest {
        label: KeyLabel::new("test key").expect("a label"),
        scopes: Scopes::new(scopes.iter().copied()).expect("a scope"),
        expires_at: None,
        env: TokenEnv::default(),
    };
    block_on(issue_key(store, &reach, now(), request)).expect("a key is issued")
}

/// The reach of an admin key of `vault`, made the way the HTTP layer makes it.
fn admin_reach(vault: VaultId) -> (VaultReach, IssuedKey) {
    let admin = issue(vault, &[Scope::Admin]);
    let hash = admin.token().hash();
    let found = block_on(store().find_key(&hash)).expect("a lookup");
    let principal = authenticate::<Admin>(found.as_ref(), &hash, now()).expect("an admin key");
    (VaultReach::of(&principal), admin)
}

database_tests! {
    fn a_key_is_issued_found_by_its_hash_listed_and_revoked_once() {
        let store = store();
        let vault = fresh_vault();
        let issued = issue(vault, &[Scope::Ingest, Scope::Read]);

        let found = block_on(store.find_key(&issued.token().hash())).unwrap();
        assert_eq!(found.as_ref(), Some(issued.key()), "the row is what was issued");
        let nobody = Token::generate(&TokenEnv::default(), [0x77; 32]);
        assert_eq!(block_on(store.find_key(&nobody.hash())).unwrap(), None);

        let reach = store.deployment_reach().for_vault(vault);
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed, [issued.key().clone()]);

        let key_id = issued.key().key_id;
        let first = after(now(), 10);
        assert_eq!(
            block_on(store.revoke_key(&reach, key_id, first)).unwrap(),
            RevokeOutcome::Revoked(first)
        );
        let again = after(first, 5_000_000);
        assert_eq!(
            block_on(store.revoke_key(&reach, key_id, again)).unwrap(),
            RevokeOutcome::AlreadyRevoked(first),
            "the first time is kept"
        );
        let found = block_on(store.find_key(&issued.token().hash())).unwrap().unwrap();
        assert_eq!(found.revoked_at, Some(first));
    }

    fn a_vault_reach_lists_and_revokes_its_vault_and_the_deployment_reach_every_vault() {
        let store = store();
        let (vault_a, vault_b) = (fresh_vault(), fresh_vault());
        let key_a = issue(vault_a, &[Scope::Read]);
        let key_b = issue(vault_b, &[Scope::Read]);
        let reach_a = store.deployment_reach().for_vault(vault_a);
        let reach_b = store.deployment_reach().for_vault(vault_b);

        assert_eq!(block_on(store.list_keys(&reach_a)).unwrap(), [key_a.key().clone()]);
        assert_eq!(block_on(store.list_keys(&reach_b)).unwrap(), [key_b.key().clone()]);
        // The list of every vault reads the row the corrupt-key test stores on
        // purpose, if it is there: take turns with that test.
        let everything = {
            let _no_corrupt_rows = CorruptRows::hold();
            block_on(store.list_keys(&store.deployment_reach())).unwrap()
        };
        assert!(everything.contains(key_a.key()) && everything.contains(key_b.key()));

        // Through the reach of the other vault a key is not found, and stays valid.
        let when = after(now(), 10);
        let outcome = block_on(store.revoke_key(&reach_a, key_b.key().key_id, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
        let still = block_on(store.find_key(&key_b.token().hash())).unwrap().unwrap();
        assert_eq!(still.revoked_at, None);
        // The deployment's reach revokes it, as the command does.
        let outcome = block_on(store.revoke_key(&store.deployment_reach(), key_b.key().key_id, when))
            .unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked(when));
        let missing = KeyId::from_uuid(uuid::Uuid::from_bytes([0xEE; 16]));
        let outcome = block_on(store.revoke_key(&store.deployment_reach(), missing, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
    }

    fn issued_by_is_stored_and_listed() {
        let store = store();
        let vault = fresh_vault();
        let (reach, admin) = admin_reach(vault);
        assert_eq!(admin.key().issued_by, None, "the command issued the admin key");

        let minted = block_on(issue_key(
            store,
            &reach,
            now(),
            IssueRequest {
                label: KeyLabel::new("minted").unwrap(),
                scopes: Scopes::new([Scope::Read]).unwrap(),
                expires_at: None,
                env: TokenEnv::default(),
            },
        ))
        .unwrap();
        assert_eq!(minted.key().issued_by, Some(admin.key().key_id));
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed.len(), 2);
        let found = listed.iter().find(|key| key.key_id == minted.key().key_id).unwrap();
        assert_eq!(found.issued_by, Some(admin.key().key_id));
        let admin_row = listed.iter().find(|key| key.key_id == admin.key().key_id).unwrap();
        assert_eq!(admin_row.issued_by, None);
    }

    fn the_use_of_a_key_is_recorded_and_never_moves_back() {
        let store = store();
        let vault = fresh_vault();
        let issued = issue(vault, &[Scope::Read]);
        let hash = issued.token().hash();
        let reach = store.deployment_reach().for_vault(vault);
        assert_eq!(block_on(store.list_keys(&reach)).unwrap()[0].last_used_at, None);

        let found = block_on(store.find_key(&hash)).unwrap();
        let principal = authenticate::<Read>(found.as_ref(), &hash, now()).unwrap();
        let base = now();
        let (early, late) = (after(base, 1_000), after(base, 9_000));
        block_on(store.record_use(&principal.used_at(early))).unwrap();
        assert_eq!(block_on(store.list_keys(&reach)).unwrap()[0].last_used_at, Some(early));
        block_on(store.record_use(&principal.used_at(late))).unwrap();
        block_on(store.record_use(&principal.used_at(early))).unwrap();
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed[0].last_used_at, Some(late), "an earlier time after a later one leaves the later");
        // A use records nothing else.
        assert_eq!(listed[0].revoked_at, None);
        assert_eq!(listed[0].expires_at, None);
        assert_eq!(listed[0].scopes, issued.key().scopes);
    }

    fn a_key_issued_for_a_vault_with_no_entries_makes_the_vaults_row() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        let rows = || -> i64 {
            block_on(
                sqlx::query_scalar("SELECT count(*) FROM vaults WHERE vault_id = $1")
                    .bind(uuid_of(vault))
                    .fetch_one(pool),
            )
            .unwrap()
        };
        assert_eq!(rows(), 0);
        issue(vault, &[Scope::Ingest]);
        assert_eq!(rows(), 1);
        // The first entry of the vault finds the row there.
        block_on(store().put_batch(vault, vec![entry_with(|_| {})])).unwrap();
        assert_eq!(rows(), 1);
    }

    fn a_stored_key_that_is_no_domain_value_is_corrupt() {
        let store = store();
        let vault = fresh_vault();
        let pool = &shared().pool;
        // The rows below are no domain value, and stay in the database only while
        // this guard is held.
        let _corrupt_rows = CorruptRows::hold();
        block_on(
            sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(uuid_of(vault))
                .execute(pool),
        )
        .unwrap();
        let insert = |hash: Vec<u8>, scopes: Vec<String>| {
            block_on(
                sqlx::query(
                    "INSERT INTO api_keys (key_id, vault_id, key_prefix, secret_hash, label, \
                     scopes, created_at) VALUES (gen_random_uuid(), $1, 'slk_live_', $2, $4, \
                     $3, '2024-01-01 00:00:00+00')",
                )
                .bind(uuid_of(vault))
                .bind(hash)
                .bind(scopes)
                .bind(CORRUPT_LABEL)
                .execute(pool),
            )
        };
        // A scope no version of the service knows, and no scope at all.
        let unknown_scope = Token::generate(&TokenEnv::default(), [0x32; 32]);
        insert(unknown_scope.hash().as_bytes().to_vec(), vec!["root".to_owned()]).unwrap();
        let found = block_on(store.find_key(&unknown_scope.hash()));
        assert!(matches!(found, Err(KeyStoreError::Corrupt(_))), "got {found:?}");
        let no_scope = Token::generate(&TokenEnv::default(), [0x33; 32]);
        insert(no_scope.hash().as_bytes().to_vec(), Vec::new()).unwrap();
        let found = block_on(store.find_key(&no_scope.hash()));
        assert!(matches!(found, Err(KeyStoreError::Corrupt(_))), "got {found:?}");

        // The list of the vault is refused too: it holds a row no domain value is.
        let reach = store.deployment_reach().for_vault(vault);
        let listed = block_on(store.list_keys(&reach));
        assert!(matches!(listed, Err(KeyStoreError::Corrupt(_))), "got {listed:?}");
    }

    fn the_table_refuses_a_hash_of_the_wrong_length_and_a_time_outside_the_range() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        block_on(
            sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(uuid_of(vault))
                .execute(pool),
        )
        .unwrap();
        let insert = |hash: Vec<u8>, created_at: &str| {
            block_on(
                sqlx::query(
                    "INSERT INTO api_keys (key_id, vault_id, key_prefix, secret_hash, label, \
                     scopes, created_at) VALUES (gen_random_uuid(), $1, 'p', $2, 'raw', \
                     ARRAY['read'], $3::timestamptz)",
                )
                .bind(uuid_of(vault))
                .bind(hash)
                .bind(created_at.to_owned())
                .execute(pool),
            )
        };
        // The right length and the ends of the range are taken, so a refusal
        // below is the check's.
        // The hash is made from the vault, which no run has used, so a database
        // that is reused holds no row of it already.
        let own_hash = [vault.as_array().as_slice(), vault.as_array().as_slice()].concat();
        insert(own_hash.clone(), "0001-01-01 00:00:00+00").unwrap();
        for (hash, created_at) in [
            (vec![2; 31], "2024-01-01 00:00:00+00"),
            (vec![2; 33], "2024-01-01 00:00:00+00"),
            (vec![3; 32], "infinity"),
            (vec![4; 32], "10000-01-01 00:00:00+00"),
        ] {
            let refused = insert(hash.clone(), created_at).unwrap_err();
            let is_check = refused
                .as_database_error()
                .is_some_and(|error| error.is_check_violation());
            assert!(is_check, "{} bytes at {created_at}: {refused}", hash.len());
        }
        // The hash of a token is unique.
        let duplicate = insert(own_hash, "2024-01-01 00:00:00+00").unwrap_err();
        assert!(duplicate.as_database_error().is_some_and(|error| error.is_unique_violation()));
    }

    fn the_session_list_is_newest_first_pages_and_keeps_vaults_apart() {
        let store = store();
        let (vault, other) = (fresh_vault(), fresh_vault());
        let write = |vault: VaultId, session: u8, bytes: i64| {
            let envelope = entry_with(|parts| {
                parts.session_key = SessionKey::from_array([session; SessionKey::LEN]);
                parts.raw_size = size(bytes);
            });
            block_on(store.put_batch(vault, vec![envelope])).unwrap();
        };
        // Three sessions, written one after the other; the first is written to
        // again, last.
        write(vault, 1, 10);
        write(vault, 2, 20);
        write(vault, 3, 30);
        write(other, 9, 90);
        write(vault, 1, 11);

        let limit = |n: u32| NonZeroU32::new(n).unwrap();
        let page = block_on(store.list_sessions(vault, None, limit(2))).unwrap();
        let keys: Vec<u8> = page.heads().iter().map(|head| head.session_key.as_array()[0]).collect();
        assert_eq!(keys, [1, 3], "newest first by the last write");
        assert_eq!(page.heads()[0].entry_count, 2);
        assert_eq!(page.heads()[0].raw_bytes_total, 21);
        assert!(page.heads()[0].last_ingest_seq > page.heads()[1].last_ingest_seq);
        let cursor: SessionHeadCursor = page.next().expect("a session follows");

        let rest = block_on(store.list_sessions(vault, Some(cursor), limit(2))).unwrap();
        let keys: Vec<u8> = rest.heads().iter().map(|head| head.session_key.as_array()[0]).collect();
        assert_eq!(keys, [2]);
        assert_eq!(rest.next(), None);

        let everything = block_on(store.list_sessions(vault, None, limit(100))).unwrap();
        assert_eq!(everything.heads().len(), 3);
        assert_eq!(everything.next(), None);
        let theirs = block_on(store.list_sessions(other, None, limit(100))).unwrap();
        assert_eq!(theirs.heads().len(), 1);
        assert_eq!(theirs.heads()[0].session_key.as_array()[0], 9);
        let nobody = block_on(store.list_sessions(fresh_vault(), None, limit(10))).unwrap();
        assert!(nobody.heads().is_empty());
    }

    fn the_key_lookup_and_the_lists_read_through_their_indexes() {
        // As the module doc of the store says. Sequential scans, sorts and bitmap
        // scans are switched off for this transaction only, so nothing leaks into
        // the shared pool and the plan shows the index a statement can use and
        // whether it must sort. The plan is of the text the stores send, with its
        // parameters left open.
        let statements = [
            ("the key lookup", key_sql::FIND, "api_keys_secret_hash_key", false),
            ("the use record", key_sql::RECORD_USE, "api_keys_pkey", false),
            ("the revoke", key_sql::REVOKE, "api_keys_pkey", false),
            ("the key list of a vault", key_sql::LIST_VAULT, "idx_api_keys_vault", true),
            ("the session list", sql::SESSION_HEADS_FIRST, "idx_session_heads_vault_last_ingest_seq", true),
            (
                "the session list after a cursor",
                sql::SESSION_HEADS_BEFORE,
                "idx_session_heads_vault_last_ingest_seq",
                true,
            ),
        ];
        block_on(async {
            let mut tx = shared().pool.begin().await.unwrap();
            for setting in ["enable_seqscan", "enable_sort", "enable_bitmapscan"] {
                sqlx::query(AssertSqlSafe(format!("SET LOCAL {setting} = off")))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            for (name, statement, index, ordered) in statements {
                let plan = plan_of(&mut tx, statement).await;
                assert!(plan.contains(index), "{name} does not read through {index}:\n{plan}");
                if ordered {
                    assert!(!plan.contains("Sort"), "{name} sorts:\n{plan}");
                }
            }
            tx.rollback().await.unwrap();
        });
    }

    fn the_router_over_postgres_answers_each_route_by_scope_and_refuses_a_key_the_command_revoked() {
        let store = store().clone();
        let vault = fresh_vault();
        let ingest = issue(vault, &[Scope::Ingest]);
        let read = issue(vault, &[Scope::Read]);
        let admin = issue(vault, &[Scope::Admin]);
        let app = router(store.clone(), ServiceOptions::new(now));
        let entry = Spec::new(1);
        let entry_path = format!(
            "/v1/entries/{}",
            sesslog_core::infra::stream::binary_to_text(entry.id().as_array())
        );
        let session_path = format!(
            "/v1/sessions/claude-code/{}/entries",
            sesslog_core::infra::stream::binary_to_text(&[1; 16])
        );
        let (ingest_token, read_token, admin_token) =
            (ingest.token().expose(), read.token().expose(), admin.token().expose());

        block_on(async {
            // The batch needs `ingest`.
            let stream = stream_of(vault, &[entry.envelope()]);
            let stored = post_batch(&app, Some(&ingest_token), stream.clone()).await;
            assert_eq!(stored.status, StatusCode::OK, "{}", stored.text());
            assert_eq!(stored.json()["puts"][0]["result"], "stored");
            let wrong = post_batch(&app, Some(&read_token), stream).await;
            assert_eq!(wrong.status, StatusCode::FORBIDDEN);

            // The reads need `read`.
            for uri in [entry_path.as_str(), "/v1/entries", "/v1/sessions", session_path.as_str()] {
                let right = get(&app, uri, Some(&read_token)).await;
                assert_eq!(right.status, StatusCode::OK, "{uri}");
                let wrong = get(&app, uri, Some(&ingest_token)).await;
                assert_eq!(wrong.status, StatusCode::FORBIDDEN, "{uri}");
            }
            let sessions = get(&app, "/v1/sessions", Some(&read_token)).await.json();
            assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
            assert_eq!(sessions["sessions"][0]["entry_count"], 1);

            // The keys need `admin`, and are the vault's own.
            let listed = get(&app, "/v1/keys", Some(&admin_token)).await;
            assert_eq!(listed.status, StatusCode::OK);
            assert_eq!(listed.json()["keys"].as_array().unwrap().len(), 3);
            assert_eq!(get(&app, "/v1/keys", Some(&read_token)).await.status, StatusCode::FORBIDDEN);
            let minted = post_json(
                &app,
                "/v1/keys",
                Some(&admin_token),
                r#"{"label": "over http", "scopes": ["read"]}"#,
            )
            .await;
            assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
            assert_eq!(minted.json()["issued_by"], admin.key().key_id.to_string());
            let uri = format!("/v1/keys/{}/revoke", minted.json()["key_id"].as_str().unwrap());
            let over_http = send(
                &app,
                request(axum::http::Method::POST, &uri, Some(&admin_token))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(over_http.status, StatusCode::OK);

            // The command's path: the deployment's reach revokes the read key,
            // and the next request with it is refused.
            assert_eq!(get(&app, "/v1/sessions", Some(&read_token)).await.status, StatusCode::OK);
            let outcome = store
                .revoke_key(&store.deployment_reach(), read.key().key_id, now())
                .await
                .unwrap();
            assert!(matches!(outcome, RevokeOutcome::Revoked(_)));
            let refused = get(&app, "/v1/sessions", Some(&read_token)).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            assert_eq!(refused.code(), "unauthorized");
        });

        // The use of the keys that authenticated is recorded off the request's
        // path: wait for it.
        let listed = || block_on(store.list_keys(&store.deployment_reach().for_vault(vault))).unwrap();
        support::wait_until(
            "the use of the ingest key is recorded",
            std::time::Duration::from_secs(10),
            || {
                listed()
                    .iter()
                    .any(|key| key.key_id == ingest.key().key_id && key.last_used_at.is_some())
            },
        );
    }
}

/// The plan of a statement, with its parameters left open.
async fn plan_of(tx: &mut sqlx::PgTransaction<'_>, statement: &str) -> String {
    let rows = sqlx::raw_sql(AssertSqlSafe(format!("EXPLAIN (GENERIC_PLAN) {statement}")))
        .fetch_all(&mut **tx)
        .await
        .expect("the plan of a statement of the service");
    rows.iter()
        .map(|row| row.try_get::<String, _>(0).expect("a line of a plan"))
        .collect::<Vec<_>>()
        .join("\n")
}
