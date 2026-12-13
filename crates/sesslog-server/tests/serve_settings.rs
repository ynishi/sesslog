//! The settings of the limits of a request, read from the environment by the
//! binary itself.
//!
//! A variable cannot be set in the environment of a unit test without racing the
//! other tests, so each case runs the binary as a child process with the
//! environment cleared and one variable set. `serve` checks the limits before it
//! connects to the database, so a refused setting ends the run with exit 1 and
//! the setting named on standard error, and no database is needed. A setting that
//! is a usage error ends it with exit 2. These tests need no PostgreSQL server.

use std::process::Command;

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog-server");

/// What a run of the binary left.
struct Finished {
    code: Option<i32>,
    stderr: String,
}

/// `serve` with these variables and no other environment.
fn serve(variables: &[(&str, &str)]) -> Finished {
    let output = Command::new(BINARY)
        .env_clear()
        .envs(variables.iter().copied())
        .arg("serve")
        .output()
        .expect("the binary runs");
    Finished {
        code: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn a_limit_out_of_range_from_its_variable_is_refused_naming_the_setting() {
    for (variable, value, named) in [
        (
            "SESSLOG_SERVER_HEADER_READ_TIMEOUT_SECS",
            "3601",
            "header read timeout",
        ),
        (
            "SESSLOG_SERVER_BODY_READ_TIMEOUT_SECS",
            "3601",
            "body read timeout",
        ),
        (
            "SESSLOG_SERVER_REQUEST_TIMEOUT_SECS",
            "3601",
            "request timeout",
        ),
        ("SESSLOG_SERVER_BODY_MEMORY_MIB", "1", "memory of bodies"),
    ] {
        let finished = serve(&[(variable, value)]);
        assert_eq!(finished.code, Some(1), "{variable}: {}", finished.stderr);
        assert!(
            finished.stderr.contains(named),
            "{variable}: {}",
            finished.stderr
        );
    }
}

#[test]
fn a_burst_from_its_variable_with_the_rate_off_is_refused() {
    let finished = serve(&[
        ("SESSLOG_SERVER_KEY_RATE", "off"),
        ("SESSLOG_SERVER_KEY_BURST", "5"),
    ]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert!(
        finished.stderr.contains("--key-burst"),
        "{}",
        finished.stderr
    );
}

#[test]
fn zero_and_text_from_a_variable_are_usage_errors() {
    for variable in [
        "SESSLOG_SERVER_HEADER_READ_TIMEOUT_SECS",
        "SESSLOG_SERVER_BODY_READ_TIMEOUT_SECS",
        "SESSLOG_SERVER_REQUEST_TIMEOUT_SECS",
        "SESSLOG_SERVER_BODY_MEMORY_MIB",
        "SESSLOG_SERVER_KEY_RATE",
        "SESSLOG_SERVER_KEY_BURST",
    ] {
        for value in ["0", "many"] {
            let finished = serve(&[(variable, value)]);
            assert_eq!(
                finished.code,
                Some(2),
                "{variable}={value}: {}",
                finished.stderr
            );
        }
    }
}

#[test]
fn the_rate_may_be_off_from_its_variable_and_the_run_goes_on_to_the_database() {
    // With the limits accepted, `serve` goes on and asks for the database URL,
    // which this environment does not have: that, not a limit, is what refuses.
    let finished = serve(&[("SESSLOG_SERVER_KEY_RATE", "off")]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert!(
        finished.stderr.contains("SESSLOG_SERVER_DATABASE_URL"),
        "{}",
        finished.stderr
    );
    assert!(!finished.stderr.contains("limits"), "{}", finished.stderr);
}
