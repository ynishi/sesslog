//! `sesslog-server key draw`, and the commands the binary no longer has, run as
//! the binary with the environment cleared.
//!
//! `key draw` opens no database and no socket and reads no setting but its
//! flag, so every case here runs with an empty environment: no database URL is
//! set, and none is needed. The tests need no PostgreSQL server.

use std::process::Command;

use sesslog_server::auth::{Token, TokenDigest};

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog-server");

/// What a run of the binary left.
struct Finished {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// The binary with these arguments and no environment at all.
fn run(arguments: &[&str]) -> Finished {
    let output = Command::new(BINARY)
        .env_clear()
        .args(arguments)
        .output()
        .expect("the binary runs");
    Finished {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The token and the digest `key draw` printed, read back.
fn drawn(finished: &Finished) -> (Token, TokenDigest, String) {
    let lines: Vec<&str> = finished.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "two lines: {:?}", finished.stdout);
    let text = lines[0]
        .strip_prefix("token ")
        .expect("the first line is the token");
    let digest = lines[1]
        .strip_prefix("digest ")
        .expect("the second line is the digest");
    (
        Token::parse(text).expect("the token parses"),
        digest.parse().expect("the digest parses"),
        text.to_owned(),
    )
}

#[test]
fn key_draw_prints_a_token_and_its_own_digest_with_no_database_and_no_setting() {
    let finished = run(&["key", "draw"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let (token, digest, text) = drawn(&finished);
    assert_eq!(token.digest(), digest, "the digest is that token's");
    assert!(text.starts_with("slk_live_"), "{text}");
    assert!(
        !finished.stdout.lines().nth(1).unwrap().contains(&text),
        "the digest line does not hold the token"
    );
    assert!(finished.stderr.is_empty(), "{}", finished.stderr);
}

#[test]
fn two_draws_give_two_tokens_and_the_flag_sets_the_environment_label() {
    let first = run(&["key", "draw", "--env", "test"]);
    let second = run(&["key", "draw", "--env", "test"]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    let (_, _, one) = drawn(&first);
    let (_, _, other) = drawn(&second);
    assert!(one.starts_with("slk_test_"), "{one}");
    assert_ne!(one, other);
}

#[test]
fn a_bad_label_is_a_usage_error_and_prints_no_token() {
    let finished = run(&["key", "draw", "--env", "Live"]);
    assert_eq!(finished.code, Some(2), "{}", finished.stderr);
    assert!(finished.stdout.is_empty());
}

#[test]
fn the_binary_has_no_command_that_issues_a_key() {
    for arguments in [
        &["admin", "key", "issue"][..],
        &[
            "admin",
            "key",
            "issue",
            "--vault",
            "11111111-2222-3333-4444-555555555555",
            "--label",
            "ci",
            "--scope",
            "read",
        ][..],
    ] {
        let finished = run(arguments);
        assert_eq!(finished.code, Some(2), "{arguments:?}: {}", finished.stderr);
        assert!(finished.stdout.is_empty(), "{arguments:?}");
    }
}

#[test]
fn the_first_key_takes_a_digest_and_never_a_token() {
    let drawn_by_the_binary = run(&["key", "draw"]);
    let (_, digest, token) = drawn(&drawn_by_the_binary);
    // The command parses its arguments before it reads the database URL, so a
    // run with none set ends at the URL, not at a usage error, when the
    // digest is one: exit 1. A token in place of a digest is a usage error.
    let with_digest = run(&[
        "admin",
        "key",
        "first",
        "--vault",
        "11111111-2222-3333-4444-555555555555",
        "--label",
        "ci",
        "--digest",
        &digest.to_string(),
    ]);
    assert_eq!(with_digest.code, Some(1), "{}", with_digest.stderr);
    assert!(
        with_digest.stderr.contains("SESSLOG_SERVER_DATABASE_URL"),
        "{}",
        with_digest.stderr
    );
    let with_token = run(&[
        "admin",
        "key",
        "first",
        "--vault",
        "11111111-2222-3333-4444-555555555555",
        "--label",
        "ci",
        "--digest",
        &token,
    ]);
    assert_eq!(with_token.code, Some(2), "{}", with_token.stderr);
    assert!(with_token.stdout.is_empty());
}
