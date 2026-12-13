//! The TLS to the database, with the binary run as a process.
//!
//! The first tests need no database: the binary is refused before it connects, or
//! writes its warning before it fails to connect, and they run in every
//! `cargo test`. The ignored tests need a PostgreSQL server:
//!
//! - `plain_server_*` need the plain server `SESSLOG_TEST_DATABASE_URL` names,
//!   which `just rust-test-postgres` runs them against, beside the other
//!   PostgreSQL tests.
//! - `tls_server_*` need a server with TLS, and the CA that issued its
//!   certificate. `just test-postgres-tls-docker` starts one in Docker after
//!   `scripts/postgres-tls-certs.sh` has made a throwaway CA and certificates in a
//!   temporary directory, and sets `SESSLOG_TEST_TLS_DATABASE_URL` (the host
//!   `localhost`, the only name the certificate holds) and
//!   `SESSLOG_TEST_TLS_CA_FILE` (the CA certificate). The recipe runs them twice:
//!   all but the expired-certificate case first, then, after it has reloaded the
//!   server with an expired certificate of the same CA, that case alone.
//!
//! The binary runs with an empty environment but what a test sets, so that the
//! `PG*` variables and `SESSLOG_SERVER_*` of the machine do not decide a test,
//! and with a short acquire timeout, so that a connection that is refused ends
//! the test in seconds.

use std::process::Command;

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog-server");

/// The environment variable of the database URL of the binary.
const URL_VARIABLE: &str = "SESSLOG_SERVER_DATABASE_URL";

/// The plain server the other PostgreSQL tests use.
const PLAIN_URL_VARIABLE: &str = "SESSLOG_TEST_DATABASE_URL";

/// The server with TLS, by the host name its certificate holds.
const TLS_URL_VARIABLE: &str = "SESSLOG_TEST_TLS_DATABASE_URL";

/// The CA certificate that issued the certificate of the server with TLS.
const TLS_CA_VARIABLE: &str = "SESSLOG_TEST_TLS_CA_FILE";

/// What a run of the binary left.
struct Finished {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Finished {
    /// Asserts a failed run (exit 1) with nothing on standard output, whose
    /// standard error holds each of `expected`.
    fn assert_refused(&self, expected: &[&str]) {
        assert_eq!(self.code, Some(1), "stderr: {}", self.stderr);
        assert!(self.stdout.is_empty(), "stdout: {}", self.stdout);
        for text in expected {
            assert!(self.stderr.contains(text), "{text}: {}", self.stderr);
        }
    }

    /// Asserts a successful run.
    fn assert_done(&self) {
        assert_eq!(self.code, Some(0), "stderr: {}", self.stderr);
    }
}

/// The binary with `args`, for the database `url`, and no other environment.
fn server(url: &str, args: &[&str]) -> Command {
    let mut command = Command::new(BINARY);
    command
        .env_clear()
        .env(URL_VARIABLE, url)
        .env("SESSLOG_SERVER_DB_ACQUIRE_TIMEOUT_SECS", "2")
        .args(args);
    command
}

fn finish(mut command: Command) -> Finished {
    let output = command.output().expect("the binary runs");
    Finished {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The value of a variable the recipe sets.
fn required(name: &str, recipe: &str) -> String {
    let Ok(value) = std::env::var(name) else {
        panic!("{name} is not set: these tests need a PostgreSQL server; run them with `{recipe}`");
    };
    value
}

fn plain_url() -> String {
    required(PLAIN_URL_VARIABLE, "just rust-test-postgres")
}

fn tls_url() -> String {
    required(TLS_URL_VARIABLE, "just test-postgres-tls-docker")
}

fn tls_ca() -> String {
    required(TLS_CA_VARIABLE, "just test-postgres-tls-docker")
}

#[test]
fn a_url_with_no_host_and_a_socket_directory_in_pghost_is_refused_under_verify_full() {
    let mut command = server("postgres:///db", &["migrate"]);
    command.env("PGHOST", "/run/pg");
    finish(command).assert_refused(&["Unix socket", "SESSLOG_SERVER_DATABASE_TLS=disable"]);
}

#[test]
fn a_url_with_sslmode_require_is_refused_before_any_connection() {
    let url = "postgres://sesslog:hunter2@127.0.0.1:1/db?sslmode=require";
    let finished = finish(server(url, &["migrate"]));
    finished.assert_refused(&["sslmode"]);
    assert!(!finished.stderr.contains("hunter2"), "{}", finished.stderr);
}

#[test]
fn disable_writes_its_warning_on_standard_error_for_migrate_and_for_an_admin_command() {
    // Nothing listens on port 1: the commands fail to connect, after the
    // warning and with nothing on standard output.
    let url = "postgres://postgres@127.0.0.1:1/postgres";
    let migrate = finish(server(url, &["migrate", "--database-tls", "disable"]));
    migrate.assert_refused(&["warning", "not encrypted"]);
    let mut admin = server(url, &["admin", "key", "list"]);
    admin.env("SESSLOG_SERVER_DATABASE_TLS", "disable");
    finish(admin).assert_refused(&["warning", "not encrypted"]);
}

#[test]
#[ignore = "needs the PostgreSQL server with TLS: run with `just test-postgres-tls-docker`"]
fn tls_server_verify_full_with_the_ca_file_connects() {
    let url = tls_url();
    let mut migrate = server(&url, &["migrate"]);
    migrate.env("SESSLOG_SERVER_DATABASE_CA_FILE", tls_ca());
    let migrated = finish(migrate);
    migrated.assert_done();
    assert!(migrated.stdout.contains("the migrations are applied"));
    assert!(!migrated.stderr.contains("warning"), "{}", migrated.stderr);

    let listed = finish(server(
        &url,
        &["admin", "key", "list", "--database-ca-file", &tls_ca()],
    ));
    listed.assert_done();
    assert!(!listed.stderr.contains("warning"), "{}", listed.stderr);
}

#[test]
#[ignore = "needs the PostgreSQL server with TLS: run with `just test-postgres-tls-docker`"]
fn tls_server_without_the_ca_file_is_refused_as_an_unknown_issuer() {
    let finished = finish(server(&tls_url(), &["migrate"]));
    finished.assert_refused(&[
        "not issued by a trusted CA",
        "SESSLOG_SERVER_DATABASE_CA_FILE",
    ]);
}

#[test]
#[ignore = "needs the PostgreSQL server with TLS: run with `just test-postgres-tls-docker`"]
fn tls_server_a_host_the_certificate_does_not_name_is_refused() {
    let url = tls_url();
    let by_address = url.replacen("@localhost:", "@127.0.0.1:", 1);
    assert_ne!(
        by_address, url,
        "{TLS_URL_VARIABLE} must name the host localhost"
    );
    let mut command = server(&by_address, &["migrate"]);
    command.env("SESSLOG_SERVER_DATABASE_CA_FILE", tls_ca());
    let finished = finish(command);
    finished.assert_refused(&["does not name the host", "connect by a name it holds"]);
    assert!(
        !finished.stderr.contains("127.0.0.1"),
        "{}",
        finished.stderr
    );
}

/// Run by the recipe on its own, after it has reloaded the server with an
/// expired certificate of the test CA.
#[test]
#[ignore = "needs the PostgreSQL server with TLS and an expired certificate: run with `just test-postgres-tls-docker`"]
fn tls_server_an_expired_certificate_is_refused() {
    let mut command = server(&tls_url(), &["migrate"]);
    command.env("SESSLOG_SERVER_DATABASE_CA_FILE", tls_ca());
    finish(command).assert_refused(&["the server's certificate has expired"]);
}

#[test]
#[ignore = "needs a PostgreSQL database: run with `just rust-test-postgres`"]
fn plain_server_disable_connects() {
    let finished = finish(server(
        &plain_url(),
        &["migrate", "--database-tls", "disable"],
    ));
    finished.assert_done();
    assert!(finished.stdout.contains("the migrations are applied"));
    assert!(
        finished.stderr.contains("not encrypted"),
        "{}",
        finished.stderr
    );
}

#[test]
#[ignore = "needs a PostgreSQL database: run with `just rust-test-postgres`"]
fn plain_server_verify_full_is_refused_as_a_server_without_tls() {
    let finished = finish(server(&plain_url(), &["migrate"]));
    finished.assert_refused(&["does not offer TLS", "SESSLOG_SERVER_DATABASE_TLS=disable"]);
}
