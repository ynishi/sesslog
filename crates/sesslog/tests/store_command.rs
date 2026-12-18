//! The store commands, run as the binary against a service started in the test
//! process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. Standard
//! input is piped and closed at once, so it is never a terminal. The service is
//! `support::Service`, on a port the system gives. A case issues a token of a
//! vault in the service, puts its entries through the client library with a key
//! that may ingest, and runs the commands with the vault, the URL and the token's
//! file in their variables; the raw bytes are short synthetic texts, never a real
//! session log. A case reads no other case's directory, and none checks log
//! output. Every run has a time limit, so a command that waits fails the case.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sesslog::app::{RangeFilter, Store, StoredEntry, TagsStanding};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::domain::{
    Entry, EntryParts, Host, Profile, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source,
    StreamId, Timestamp, VaultId,
};
use sesslog::infra::derive;
use sesslog::infra::stream::{binary_to_text, time_to_text};
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::{Service, vault};

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// What a run of the binary left.
struct Finished {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// The directory of a test: named for it and emptied.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    match fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("emptying {}: {error}", dir.display()),
    }
    fs::create_dir_all(&dir).expect("the test directory is made");
    dir
}

/// A file with this text and this mode in the directory.
fn write_file(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("the file is written");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the mode is set");
    path
}

/// Reads a pipe to its end on a thread of its own, so a large output cannot
/// fill the pipe and hold the child.
fn drain(pipe: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut pipe = pipe;
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("the pipe is read");
        bytes
    })
}

/// Runs the binary in `dir` with exactly these variables and a time limit.
fn run(dir: &Path, args: &[&str], variables: &[(&str, &str)]) -> Finished {
    let mut child = Command::new(BINARY)
        .current_dir(dir)
        .env_clear()
        .envs(variables.iter().copied())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    drop(child.stdin.take());
    let stdout = drain(child.stdout.take().expect("standard output is piped"));
    let stderr = drain(child.stderr.take().expect("standard error is piped"));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the child is polled") {
            break status;
        }
        if started.elapsed() > TIME_LIMIT {
            child.kill().expect("the child is killed");
            child.wait().expect("the child is reaped");
            panic!("{args:?} ran past its time limit");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout.join().expect("standard output is collected");
    let stderr = stderr.join().expect("standard error is collected");
    Finished {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("the path is text")
}

/// The lines of an output, each parsed as JSON.
fn json_lines(output: &str) -> Vec<Value> {
    output
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect()
}

/// Everything a case needs: a service, a token of a vault there, and a client
/// that may ingest.
struct Setup {
    dir: PathBuf,
    vault: VaultId,
    service: Service,
    token: String,
    token_file: PathBuf,
    runtime: Runtime,
    ingest: HttpStore,
}

fn setup(name: &str) -> Setup {
    let dir = test_dir(name);
    let vault = vault(7);
    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read, Scope::Ingest]);
    let token_file = write_file(&dir, "token", &format!("{}\n", issued.token), 0o600);
    let ingest = adapter(&service, vault, &[Scope::Ingest]);
    Setup {
        runtime: runtime(),
        ingest,
        dir,
        vault,
        service,
        token: issued.token,
        token_file,
    }
}

impl Setup {
    /// The variables of a command of this setup: the service, the vault and the
    /// token's file.
    fn variables(&self) -> Vec<(&'static str, String)> {
        vec![
            ("SESSLOG_STORE_URL", self.service.url().to_owned()),
            ("SESSLOG_VAULT", self.vault.to_string()),
            ("SESSLOG_API_KEY_FILE", text(&self.token_file).to_owned()),
        ]
    }

    /// Runs the binary with this setup's variables.
    fn run(&self, args: &[&str]) -> Finished {
        let variables = self.variables();
        let borrowed: Vec<(&str, &str)> = variables
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        run(&self.dir, args, &borrowed)
    }

    /// Puts entries of the vault through the adapter over HTTP, with a key that
    /// may ingest.
    fn put(&self, entries: Vec<Entry>) {
        self.runtime
            .block_on(self.ingest.put_batch(self.vault, entries))
            .expect("the entries are put through the adapter");
    }
}

/// An entry of Claude Code on `host-a` in this place with this raw.
fn plain(session: &str, stream: &str, slot: &str, seq: i64, raw: &[u8]) -> Entry {
    Entry::new(EntryParts {
        schema_version: SchemaVersion::V1,
        source: Source::ClaudeCode,
        source_version: None,
        host: Host::new("host-a").expect("a host"),
        profile: None,
        session: SessionId::new(session).expect("a session"),
        parent_session: None,
        stream: StreamId::new(stream).expect("a stream"),
        slot: SlotId::new(slot).expect("a slot"),
        seq: Sequence::new(seq),
        workspace_hint: None,
        source_updated_at: None,
        event_time: None,
        observed_at: Timestamp::from_unix_micros(1_700_000_000_000_001).expect("a time"),
        raw: Raw::new(raw.to_vec()).expect("a raw"),
    })
}

/// The same entry read on another host, under a profile.
fn read_on(entry: Entry, host: &str, profile: &str) -> Entry {
    let mut parts = entry.into_parts();
    parts.host = Host::new(host).expect("a host");
    parts.profile = Some(Profile::new(profile).expect("a profile"));
    Entry::new(parts)
}

fn id_text(entry: &Entry) -> String {
    binary_to_text(entry.entry_id().as_array())
}

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// A store over a service, with a token the test issued there.
fn adapter(service: &Service, vault: VaultId, scopes: &[Scope]) -> HttpStore {
    let issued = service.issue(vault, scopes);
    let url = ServiceUrl::parse(service.url()).expect("the service's URL");
    let token = ApiToken::new(Zeroizing::new(issued.token)).expect("a token");
    HttpStore::new(url, token, Timeouts::DEFAULT).expect("a store")
}

/// Every entry of the vault in arrival order, through the adapter.
fn range(rt: &Runtime, store: &HttpStore, vault: VaultId) -> Vec<StoredEntry> {
    let mut entries = Vec::new();
    let mut after = None;
    loop {
        let page = rt
            .block_on(store.scan_range(
                vault,
                RangeFilter::default(),
                after,
                std::num::NonZeroU32::new(500).expect("a limit"),
            ))
            .expect("a range page");
        entries.extend(page.entries().iter().cloned());
        after = page.next();
        if after.is_none() {
            return entries;
        }
    }
}

/// The standard error of a run holds no part of the token.
fn assert_no_token(finished: &Finished, token: &str) {
    let secret = &token[token.len() - 16..];
    assert!(!finished.stderr.contains(token), "{}", finished.stderr);
    assert!(!finished.stderr.contains(secret), "{}", finished.stderr);
    assert!(!finished.stdout.contains(secret), "{}", finished.stdout);
}

#[test]
fn put_then_get() {
    let setup = setup("put_then_get");
    let utf8 = plain("s1", "main", "line:1", 1, br#"{"n":1}"#);
    let binary_bytes = [0xFF_u8, 0xFE, 0x00, b'{'];
    let binary = plain("s1", "main", "line:2", 2, &binary_bytes);
    setup.put(vec![utf8.clone(), binary.clone()]);
    let rt = runtime();
    let store = adapter(&setup.service, setup.vault, &[Scope::Read]);
    let stored = rt
        .block_on(store.get_by_id(setup.vault, utf8.entry_id()))
        .expect("a get")
        .expect("the entry is stored");

    let got = setup.run(&["get", &id_text(&utf8)]);
    assert_eq!(got.code, Some(0), "{}", got.stderr);
    let lines = json_lines(&got.stdout);
    assert_eq!(lines.len(), 1, "{}", got.stdout);
    let view = &lines[0];
    assert_eq!(view["entry_id"], id_text(&utf8));
    assert_eq!(view["raw"], r#"{"n":1}"#);
    assert_eq!(view["raw_encoding"], "utf8");
    assert_eq!(view["session"], "s1");
    assert_eq!(view["stream"], "main");
    assert_eq!(view["slot"], "line:1");
    assert_eq!(view["host"], "host-a");
    assert_eq!(view["source"], "claude-code");
    assert_eq!(view["seq"], 1);
    assert_eq!(view["ingest_seq"], stored.ingest_seq().get());
    assert_eq!(view["ingested_at"], time_to_text(stored.ingested_at()));
    assert!(view["profile"].is_null() && view["parent_session"].is_null());

    let got = setup.run(&["get", &id_text(&binary)]);
    assert_eq!(got.code, Some(0), "{}", got.stderr);
    let view = &json_lines(&got.stdout)[0];
    assert_eq!(view["raw_encoding"], "base64url");
    assert_eq!(view["raw"], binary_to_text(&binary_bytes));

    let missing = plain("s9", "main", "line:9", 9, b"never stored");
    let none = setup.run(&["get", &id_text(&missing)]);
    assert_eq!(none.code, Some(1), "{}", none.stderr);
    assert!(none.stdout.is_empty(), "{}", none.stdout);
    assert_no_token(&none, &setup.token);
}

#[test]
fn scan_a_session_of_two_streams() {
    let setup = setup("scan_a_session_of_two_streams");
    // Put in an order that is not the session's.
    let entries = [
        plain("s1", "main", "line:3", 3, b"m3"),
        plain("s1", "side", "line:1", 1, b"s1"),
        plain("s1", "main", "line:1", 1, b"m1"),
        plain("s1", "side", "line:2", 2, b"s2"),
        plain("s1", "main", "line:2", 2, b"m2"),
    ];
    let other = plain("s2", "main", "line:1", 1, b"other session");
    setup.put(entries.to_vec());
    setup.put(vec![other]);

    let mut expected = entries.to_vec();
    expected.sort_by(|a, b| (a.stream(), a.seq()).cmp(&(b.stream(), b.seq())));
    let scanned = setup.run(&["scan", "--source", "claude-code", "s1"]);
    assert_eq!(scanned.code, Some(0), "{}", scanned.stderr);
    let ids: Vec<String> = json_lines(&scanned.stdout)
        .iter()
        .map(|view| view["entry_id"].as_str().expect("an identifier").to_owned())
        .collect();
    assert_eq!(
        ids,
        expected.iter().map(id_text).collect::<Vec<_>>(),
        "stream, sequence, then arrival"
    );

    let one = setup.run(&["scan", "--source", "claude-code", "--stream", "main", "s1"]);
    assert_eq!(one.code, Some(0), "{}", one.stderr);
    let views = json_lines(&one.stdout);
    assert_eq!(views.len(), 3);
    assert!(views.iter().all(|view| view["stream"] == "main"));

    let none = setup.run(&["scan", "--source", "claude-code", "nobody"]);
    assert_eq!(none.code, Some(0), "{}", none.stderr);
    assert!(none.stdout.is_empty());
}

#[test]
fn a_session_with_the_characters_of_a_path_is_scanned() {
    let setup = setup("a_session_with_the_characters_of_a_path_is_scanned");
    let entry = plain("a/b?c d#日本", "sub agent/1", "line:1", 1, b"x");
    setup.put(vec![entry.clone()]);
    let scanned = setup.run(&["scan", "--source", "claude-code", "a/b?c d#日本"]);
    assert_eq!(scanned.code, Some(0), "{}", scanned.stderr);
    let views = json_lines(&scanned.stdout);
    assert_eq!(views.len(), 1, "{}", scanned.stdout);
    assert_eq!(views[0]["session"], "a/b?c d#日本");
    assert_eq!(views[0]["stream"], "sub agent/1");
}

#[test]
fn search_finds_entries_newest_first() {
    let setup = setup("search_finds_entries_newest_first");
    setup.put(vec![
        plain(
            "s1",
            "main",
            "line:1",
            1,
            br#"{"text":"Run cargo test now"}"#,
        ),
        plain("s1", "main", "line:2", 2, br#"{"text":"nothing here"}"#),
        plain("s2", "main", "line:1", 1, br#"{"text":"CARGO TEST again"}"#),
        plain(
            "s2",
            "main",
            "line:2",
            2,
            "{\"text\":\"日本語の検索語\"}".as_bytes(),
        ),
    ]);

    let found = setup.run(&["search", "cargo test"]);
    assert_eq!(found.code, Some(0), "{}", found.stderr);
    let hits = json_lines(&found.stdout);
    assert_eq!(hits.len(), 2, "{}", found.stdout);
    // Newest first: the third entry arrived after the first.
    assert_eq!(hits[0]["ingest_seq"], 3);
    assert_eq!(hits[0]["session"], "s2");
    assert_eq!(hits[1]["ingest_seq"], 1);
    assert_eq!(hits[1]["session"], "s1");
    for hit in &hits {
        assert_eq!(hit["source"], "claude-code");
        assert_eq!(hit["host"], "host-a");
        assert!(hit["profile"].is_null());
        assert_eq!(hit["time"], "2023-11-14T22:13:20.000001Z");
        assert_eq!(hit["entry_id"].as_str().expect("an identifier").len(), 43);
    }
    assert_eq!(hits[1]["excerpt"], r#"{"text":"Run cargo test now"}"#);

    // A Japanese term, which the command passes as it is.
    let japanese = setup.run(&["search", "検索語"]);
    assert_eq!(japanese.code, Some(0), "{}", japanese.stderr);
    let hits = json_lines(&japanese.stdout);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["ingest_seq"], 4);

    // A miss prints nothing and is not an error.
    let missed = setup.run(&["search", "absent term"]);
    assert_eq!(missed.code, Some(0), "{}", missed.stderr);
    assert!(missed.stdout.is_empty(), "{}", missed.stdout);
}

#[test]
fn search_filters_limits_and_prints_the_whole_entry() {
    let setup = setup("search_filters_limits_and_prints_the_whole_entry");
    setup.put(vec![
        plain("s1", "main", "line:1", 1, b"needle one"),
        read_on(
            plain("s2", "main", "line:1", 1, b"needle two"),
            "host-b",
            "work",
        ),
        plain("s3", "main", "line:1", 1, b"needle three"),
        plain("s3", "main", "line:2", 2, b"no match"),
    ]);

    let by_host = setup.run(&["search", "needle", "--host", "host-b"]);
    assert_eq!(by_host.code, Some(0), "{}", by_host.stderr);
    let hits = json_lines(&by_host.stdout);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["session"], "s2");
    assert_eq!(hits[0]["profile"], "work");

    let by_profile = setup.run(&["search", "needle", "--profile", "work"]);
    assert_eq!(json_lines(&by_profile.stdout).len(), 1);
    let by_session = setup.run(&[
        "search",
        "needle",
        "--session",
        "s3",
        "--source",
        "claude-code",
    ]);
    assert_eq!(json_lines(&by_session.stdout).len(), 1);
    let by_source = setup.run(&["search", "needle", "--source", "opencode"]);
    assert_eq!(by_source.code, Some(0), "{}", by_source.stderr);
    assert!(by_source.stdout.is_empty());

    // The window: the entries were observed at 22:13:20.000001.
    let at = "2023-11-14T22:13:20.000001Z";
    let since = setup.run(&["search", "needle", "--since", at]);
    assert_eq!(json_lines(&since.stdout).len(), 3, "since holds its time");
    let until = setup.run(&["search", "needle", "--until", at]);
    assert_eq!(until.code, Some(0), "{}", until.stderr);
    assert!(until.stdout.is_empty(), "until does not hold its time");

    // A limit keeps the newest hits.
    let limited = setup.run(&["search", "needle", "--limit", "2"]);
    assert_eq!(limited.code, Some(0), "{}", limited.stderr);
    let seqs: Vec<i64> = json_lines(&limited.stdout)
        .iter()
        .map(|hit| hit["ingest_seq"].as_i64().expect("a number"))
        .collect();
    assert_eq!(seqs, [3, 2]);

    // `--full` prints each entry as `scan` does.
    let full = setup.run(&["search", "needle", "--session", "s2", "--full"]);
    assert_eq!(full.code, Some(0), "{}", full.stderr);
    let view = &json_lines(&full.stdout)[0];
    assert_eq!(view["raw"], "needle two");
    assert_eq!(view["raw_encoding"], "utf8");
    assert_eq!(view["host"], "host-b");
    assert_eq!(view["slot"], "line:1");
}

#[test]
fn search_refuses_what_it_cannot_ask() {
    let setup = setup("search_refuses_what_it_cannot_ask");
    // A window that holds no time is refused before anything is sent.
    let reversed = setup.run(&[
        "search",
        "x",
        "--since",
        "2023-11-14T22:13:21.000000Z",
        "--until",
        "2023-11-14T22:13:20.000000Z",
    ]);
    assert_eq!(reversed.code, Some(1), "{}", reversed.stderr);
    assert!(reversed.stdout.is_empty());
    assert_eq!(setup.service.key_lookups(), 0, "nothing was sent");

    // A usage error exits 2 at the parser.
    for args in [
        vec!["search"],
        vec!["search", "   "],
        vec!["search", "x", "--since", "yesterday"],
        vec!["search", "x", "--source", "not-a-harness"],
        vec!["search", "x", "--limit", "0"],
        vec!["search", "--order", "time"],
        vec!["search", "x", "--tag", "speaker"],
        vec!["search", "x", "--order", "newest"],
    ] {
        let usage = setup.run(&args);
        assert_eq!(usage.code, Some(2), "{args:?}: {}", usage.stderr);
    }
}

#[test]
fn search_keeps_to_tags_lists_by_time_and_the_sessions_show_their_tags() {
    let setup = setup("search_keeps_to_tags_lists_by_time_and_the_sessions_show_their_tags");
    // Lines written by hand in the form of Claude Code's records, each with an
    // event time out of the order of arrival.
    let timed = |slot: &str, seq: i64, event: i64, raw: &[u8]| {
        let mut parts = plain("s1", "main", slot, seq, raw).into_parts();
        parts.event_time = Some(Timestamp::from_unix_micros(event).expect("a time"));
        Entry::new(parts)
    };
    setup.put(vec![
        timed(
            "line:1",
            1,
            300,
            br#"{"type":"user","cwd":"/work/repo","entrypoint":"cli","message":{"role":"user","content":"fix the parser"}}"#,
        ),
        timed(
            "line:2",
            2,
            100,
            br#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"file_path":"/work/repo/src/parser.rs"}}]}}"#,
        ),
        timed(
            "line:3",
            3,
            200,
            br#"{"type":"user","message":{"role":"user","content":"and the parser tests"}}"#,
        ),
    ]);

    let users = setup.run(&["search", "parser", "--tag", "speaker=user"]);
    assert_eq!(users.code, Some(0), "{}", users.stderr);
    let seqs = |stdout: &str| -> Vec<i64> {
        json_lines(stdout)
            .iter()
            .map(|hit| hit["ingest_seq"].as_i64().expect("a number"))
            .collect()
    };
    assert_eq!(seqs(&users.stdout), [3, 1]);

    let by_time = setup.run(&["search", "parser", "--order", "time"]);
    assert_eq!(by_time.code, Some(0), "{}", by_time.stderr);
    assert_eq!(seqs(&by_time.stdout), [1, 3, 2], "300, 200, 100");

    let by_file = setup.run(&["search", "--tag", "path=/work/repo/src/parser.rs"]);
    assert_eq!(by_file.code, Some(0), "{}", by_file.stderr);
    assert_eq!(seqs(&by_file.stdout), [2]);

    let in_session = setup.run(&[
        "search",
        "--session-tag",
        "directory=/work/repo",
        "--order",
        "time",
        "--limit",
        "2",
    ]);
    assert_eq!(in_session.code, Some(0), "{}", in_session.stderr);
    assert_eq!(seqs(&in_session.stdout), [1, 3]);

    let sessions = setup.run(&["sessions"]);
    assert_eq!(sessions.code, Some(0), "{}", sessions.stderr);
    let heads = json_lines(&sessions.stdout);
    // The first thing the user said is the earliest by the time of the event.
    assert_eq!(
        heads[0]["tags"]["title"],
        serde_json::json!(["and the parser tests"])
    );
    assert_eq!(
        heads[0]["tags"]["directory"],
        serde_json::json!(["/work/repo"])
    );
    assert_eq!(heads[0]["tags"]["driver"], serde_json::json!(["person"]));
    assert_eq!(heads[0]["tags"]["subagents"], serde_json::json!(["0"]));
}

/// Variables of a command that reaches a service with the key in a file.
fn service_variables<'a>(
    service: &'a Service,
    token_file: &'a Path,
) -> Vec<(&'static str, &'a str)> {
    vec![
        ("SESSLOG_STORE_URL", service.url()),
        ("SESSLOG_API_KEY_FILE", text(token_file)),
    ]
}

#[test]
fn export_then_import() {
    let setup = setup("export_then_import");
    let made: Vec<Entry> = (1..=5)
        .map(|n| {
            let session = format!("s{}", n % 2);
            let slot = format!("line:{n}");
            plain(&session, "main", &slot, n, slot.as_bytes())
        })
        .collect();
    setup.put(made);

    let file = setup.dir.join("export.jsonl");
    let exported = setup.run(&["export", "--output", text(&file)]);
    assert_eq!(exported.code, Some(0), "{}", exported.stderr);
    let summary = &json_lines(&exported.stdout)[0];
    assert_eq!(summary["vault"], setup.vault.to_string());
    assert_eq!(summary["records"], 5);
    assert_eq!(summary["last_ingest_seq"], 5);
    let mode = fs::metadata(&file)
        .expect("the export exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "{mode:o}");

    // Import into a second, empty service, with a key that may only ingest and
    // no vault in the configuration: the file names the vault.
    let second = Service::start();
    let ingest_only = second.issue(setup.vault, &[Scope::Ingest]);
    let ingest_file = write_file(
        &setup.dir,
        "ingest-token",
        &format!("{}\n", ingest_only.token),
        0o600,
    );
    let variables = service_variables(&second, &ingest_file);
    let imported = run(&setup.dir, &["import", text(&file)], &variables);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let summary = &json_lines(&imported.stdout)[0];
    assert_eq!(summary["vault"], setup.vault.to_string());
    assert_eq!(summary["records"], 5);
    assert_eq!(summary["stored"], 5);
    assert_eq!(summary["already_stored"], 0);

    let rt = runtime();
    let first_store = adapter(&setup.service, setup.vault, &[Scope::Read]);
    let second_store = adapter(&second, setup.vault, &[Scope::Read]);
    let from = range(&rt, &first_store, setup.vault);
    let to = range(&rt, &second_store, setup.vault);
    assert_eq!(from.len(), 5);
    let entries = |stored: &[StoredEntry]| -> Vec<Entry> {
        stored.iter().map(|one| one.entry().clone()).collect()
    };
    assert_eq!(entries(&to), entries(&from));

    // The same file again stores nothing.
    let again = run(&setup.dir, &["import", text(&file)], &variables);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    let summary = &json_lines(&again.stdout)[0];
    assert_eq!(summary["records"], 5);
    assert_eq!(summary["stored"], 0);
    assert_eq!(summary["already_stored"], 5);
    assert_eq!(range(&rt, &second_store, setup.vault).len(), 5);
    assert_no_token(&imported, &ingest_only.token);
}

#[test]
fn a_key_of_another_vault_is_an_error_and_not_an_empty_result() {
    let setup = setup("a_key_of_another_vault_is_an_error_and_not_an_empty_result");
    let entry = plain("s1", "main", "line:1", 1, b"one");
    setup.put(vec![entry.clone()]);
    // A token of another vault than the one configured.
    let elsewhere = vault(9);
    let issued = setup.service.issue(elsewhere, &[Scope::Read]);
    let token_file = write_file(
        &setup.dir,
        "other-token",
        &format!("{}\n", issued.token),
        0o600,
    );
    let vault_text = setup.vault.to_string();
    let variables = [
        ("SESSLOG_STORE_URL", setup.service.url()),
        ("SESSLOG_VAULT", vault_text.as_str()),
        ("SESSLOG_API_KEY_FILE", text(&token_file)),
    ];
    for args in [
        vec!["get".to_owned(), id_text(&entry)],
        vec!["search".to_owned(), "one".to_owned()],
        vec![
            "scan".to_owned(),
            "--source".to_owned(),
            "claude-code".to_owned(),
            "s1".to_owned(),
        ],
    ] {
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        let got = run(&setup.dir, &borrowed, &variables);
        assert_eq!(got.code, Some(1), "{args:?}: {}", got.stderr);
        assert!(got.stdout.is_empty(), "{}", got.stdout);
        assert!(got.stderr.contains(&vault_text), "{}", got.stderr);
        assert!(
            got.stderr.contains(&elsewhere.to_string()),
            "{}",
            got.stderr
        );
        assert!(
            !got.stderr.contains("no entry"),
            "not a not-found: {}",
            got.stderr
        );
        assert_no_token(&got, &issued.token);
    }
}

#[test]
fn the_vault_comes_from_the_flag_or_the_variable() {
    let setup = setup("the_vault_comes_from_the_flag_or_the_variable");
    setup.put(vec![plain("s1", "main", "line:1", 1, b"needle")]);
    let url = setup.service.url();
    let token_file = text(&setup.token_file);
    let vault_text = setup.vault.to_string();

    // The flag alone.
    let flag = run(
        &setup.dir,
        &["--vault", &vault_text, "search", "needle"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY_FILE", token_file),
        ],
    );
    assert_eq!(flag.code, Some(0), "{}", flag.stderr);
    assert_eq!(json_lines(&flag.stdout).len(), 1);

    // The flag wins over a variable of another vault.
    let elsewhere = vault(9).to_string();
    let both = run(
        &setup.dir,
        &["search", "needle", "--vault", &vault_text],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_VAULT", &elsewhere),
            ("SESSLOG_API_KEY_FILE", token_file),
        ],
    );
    assert_eq!(both.code, Some(0), "{}", both.stderr);

    // Neither asks for both.
    let neither = run(
        &setup.dir,
        &["search", "needle"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY_FILE", token_file),
        ],
    );
    assert_eq!(neither.code, Some(1), "{}", neither.stderr);
    assert!(
        neither.stderr.contains("--vault") && neither.stderr.contains("SESSLOG_VAULT"),
        "{}",
        neither.stderr
    );

    // A vault that is not a UUID is refused, naming where it came from.
    let malformed = run(
        &setup.dir,
        &["search", "needle"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_VAULT", "not-a-vault"),
            ("SESSLOG_API_KEY_FILE", token_file),
        ],
    );
    assert_eq!(malformed.code, Some(1), "{}", malformed.stderr);
    assert!(
        malformed.stderr.contains("SESSLOG_VAULT"),
        "{}",
        malformed.stderr
    );

    // `sessions` and `import` need no vault.
    let sessions = run(
        &setup.dir,
        &["sessions"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY_FILE", token_file),
        ],
    );
    assert_eq!(sessions.code, Some(0), "{}", sessions.stderr);
}

#[test]
fn an_unknown_command_or_flag_is_a_usage_error() {
    let setup = setup("an_unknown_command_or_flag_is_a_usage_error");
    for args in [vec!["no-such-command"], vec!["sessions", "--no-such-flag"]] {
        let finished = setup.run(&args);
        assert_eq!(finished.code, Some(2), "{args:?}: {}", finished.stderr);
    }
}

#[test]
fn sessions() {
    let setup = setup("sessions");
    setup.put(vec![
        plain("s1", "main", "line:1", 1, b"a"),
        plain("s1", "main", "line:2", 2, b"b"),
    ]);
    setup.put(vec![read_on(
        plain("s2", "main", "line:1", 1, b"c"),
        "host-b",
        "work",
    )]);

    let listed = setup.run(&["sessions"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let heads = json_lines(&listed.stdout);
    assert_eq!(heads.len(), 2, "{}", listed.stdout);
    assert_eq!(heads[0]["session"], "s2");
    assert_eq!(heads[0]["host"], "host-b");
    assert_eq!(heads[0]["profile"], "work");
    assert_eq!(heads[0]["entry_count"], 1);
    assert_eq!(heads[1]["session"], "s1");
    assert_eq!(heads[1]["host"], "host-a");
    assert!(heads[1]["profile"].is_null());
    assert_eq!(heads[1]["entry_count"], 2);
    assert_eq!(heads[0]["source"], "claude-code");
    assert!(heads[0]["last_ingest_seq"].as_i64() > heads[1]["last_ingest_seq"].as_i64());

    let one = setup.run(&["sessions", "--limit", "1"]);
    assert_eq!(one.code, Some(0), "{}", one.stderr);
    assert_eq!(json_lines(&one.stdout).len(), 1);
}

#[test]
fn export_refuses_an_existing_file() {
    let setup = setup("export_refuses_an_existing_file");
    setup.put(vec![plain("s1", "main", "line:1", 1, b"a")]);
    let existing = write_file(&setup.dir, "export.jsonl", "keep me\n", 0o644);
    let refused = setup.run(&["export", "--output", text(&existing)]);
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(refused.stderr.contains("exists"), "{}", refused.stderr);
    assert_eq!(fs::read(&existing).expect("the file"), b"keep me\n");
}

#[test]
fn export_failure_leaves_no_file() {
    let setup = setup("export_failure_leaves_no_file");
    // More entries than one page of 999.
    let made: Vec<Entry> = (1..=1_100)
        .map(|n| plain("s1", "main", &format!("line:{n}"), n, b"x"))
        .collect();
    setup.put(made);
    // The first read is the first page, which is written to the file; the
    // second fails.
    setup.service.fail_range_from(2);
    let file = setup.dir.join("export.jsonl");
    let failed = setup.run(&["export", "--output", text(&file)]);
    assert_eq!(failed.code, Some(1), "{}", failed.stderr);
    assert!(!file.exists(), "no file is left at the path");
    assert_no_token(&failed, &setup.token);
}

#[test]
fn import_of_another_vault() {
    let setup = setup("import_of_another_vault");
    setup.put(vec![plain("s1", "main", "line:1", 1, b"a")]);
    let file = setup.dir.join("export.jsonl");
    let exported = setup.run(&["export", "--output", text(&file)]);
    assert_eq!(exported.code, Some(0), "{}", exported.stderr);

    // A service whose key is of another vault.
    let second = Service::start();
    let elsewhere = vault(9);
    let issued = second.issue(elsewhere, &[Scope::Ingest]);
    let token_file = write_file(
        &setup.dir,
        "other-token",
        &format!("{}\n", issued.token),
        0o600,
    );
    let variables = service_variables(&second, &token_file);
    let refused = run(&setup.dir, &["import", text(&file)], &variables);
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(
        refused.stderr.contains(&setup.vault.to_string()),
        "{}",
        refused.stderr
    );
    assert_no_token(&refused, &issued.token);
    let rt = runtime();
    let reader = adapter(&second, elsewhere, &[Scope::Read]);
    assert!(
        range(&rt, &reader, elsewhere).is_empty(),
        "nothing was stored"
    );
}

#[test]
fn import_of_a_cut_file() {
    let setup = setup("import_of_a_cut_file");
    let made: Vec<Entry> = (1..=3)
        .map(|n| plain("s1", "main", &format!("line:{n}"), n, b"x"))
        .collect();
    setup.put(made);
    let file = setup.dir.join("export.jsonl");
    let exported = setup.run(&["export", "--output", text(&file)]);
    assert_eq!(exported.code, Some(0), "{}", exported.stderr);

    // The footer removed.
    let whole = fs::read_to_string(&file).expect("the export is read");
    let mut lines: Vec<&str> = whole.lines().collect();
    lines.pop();
    let cut = write_file(
        &setup.dir,
        "cut.jsonl",
        &format!("{}\n", lines.join("\n")),
        0o600,
    );

    let second = Service::start();
    let issued = second.issue(setup.vault, &[Scope::Ingest]);
    let token_file = write_file(
        &setup.dir,
        "ingest-token",
        &format!("{}\n", issued.token),
        0o600,
    );
    let variables = service_variables(&second, &token_file);
    let failed = run(&setup.dir, &["import", text(&cut)], &variables);
    assert_eq!(failed.code, Some(1), "{}", failed.stderr);
    assert!(failed.stderr.contains("cut short"), "{}", failed.stderr);
    assert!(failed.stderr.contains("again"), "{}", failed.stderr);

    let finished = run(&setup.dir, &["import", text(&file)], &variables);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = &json_lines(&finished.stdout)[0];
    assert_eq!(summary["records"], 3);
    assert_eq!(summary["stored"], 3);
}

#[test]
fn api_key_sources() {
    let setup = setup("api_key_sources");
    let url = setup.service.url();

    // A key file that others can read is refused, naming where it came from.
    let loose = write_file(
        &setup.dir,
        "loose-token",
        &format!("{}\n", setup.token),
        0o644,
    );
    let refused = run(
        &setup.dir,
        &["sessions"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY_FILE", text(&loose)),
        ],
    );
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(
        refused.stderr.contains("SESSLOG_API_KEY_FILE") && refused.stderr.contains("loose-token"),
        "{}",
        refused.stderr
    );
    assert_no_token(&refused, &setup.token);

    // The key from the variable works.
    let from_variable = run(
        &setup.dir,
        &["sessions"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY", &setup.token),
        ],
    );
    assert_eq!(from_variable.code, Some(0), "{}", from_variable.stderr);
    assert_no_token(&from_variable, &setup.token);

    // With neither, the command names both variables.
    let neither = run(&setup.dir, &["sessions"], &[("SESSLOG_STORE_URL", url)]);
    assert_eq!(neither.code, Some(1), "{}", neither.stderr);
    assert!(
        neither.stderr.contains("SESSLOG_API_KEY_FILE")
            && neither.stderr.contains("SESSLOG_API_KEY"),
        "{}",
        neither.stderr
    );

    // Without a service URL it asks for the variable.
    let no_url = run(
        &setup.dir,
        &["sessions"],
        &[("SESSLOG_API_KEY", &setup.token)],
    );
    assert_eq!(no_url.code, Some(1), "{}", no_url.stderr);
    assert!(
        no_url.stderr.contains("SESSLOG_STORE_URL"),
        "{}",
        no_url.stderr
    );
    assert_no_token(&no_url, &setup.token);

    // A key the service refuses says where it was read from, and not the key.
    let issued = setup.service.issue(setup.vault, &[Scope::Read]);
    setup.service.revoke(issued.key_id);
    let revoked = run(
        &setup.dir,
        &["sessions"],
        &[
            ("SESSLOG_STORE_URL", url),
            ("SESSLOG_API_KEY", &issued.token),
        ],
    );
    assert_eq!(revoked.code, Some(1), "{}", revoked.stderr);
    assert!(
        revoked.stderr.contains("SESSLOG_API_KEY"),
        "{}",
        revoked.stderr
    );
    assert!(revoked.stderr.contains("401"), "{}", revoked.stderr);
    assert_no_token(&revoked, &issued.token);
}

// ---- Where the derived tags stand ----

/// The standings a service says, with the text each has on the wire.
const STANDINGS: [(TagsStanding, &str); 3] = [
    (TagsStanding::NotThrough, "not-through"),
    (TagsStanding::Changing, "changing"),
    (TagsStanding::Current, "current"),
];

#[test]
fn a_search_by_a_tag_says_on_standard_error_when_the_tags_are_not_said_to_be_current() {
    let setup = setup("a_search_by_a_tag_says_when_the_tags_are_not_said_to_be_current");
    setup.put(vec![plain(
        "s1",
        "main",
        "line:1",
        1,
        br#"{"type":"user","entrypoint":"cli","message":{"role":"user","content":"a needle in hay"}}"#,
    )]);
    let by_a_tag: [&[&str]; 2] = [
        &["search", "needle", "--tag", "speaker=user"],
        &["search", "needle", "--session-tag", "driver=person"],
    ];
    let hits = |finished: &Finished| json_lines(&finished.stdout);

    let mut kept = Vec::new();
    for (standing, text) in STANDINGS {
        setup.service.set_standing(standing);
        for args in by_a_tag {
            let found = setup.run(args);
            assert_eq!(found.code, Some(0), "{args:?}: {}", found.stderr);
            if standing == TagsStanding::Current {
                assert_eq!(found.stderr, "", "{args:?}: the tags are current");
            } else {
                assert_eq!(found.stderr.lines().count(), 1, "{}", found.stderr);
                assert!(
                    found.stderr.contains(&format!("it said {text}")),
                    "{}",
                    found.stderr
                );
                assert!(found.stderr.contains("miss entries"), "{}", found.stderr);
            }
            kept.push((args, hits(&found)));
        }
        // A search with no tag filter says nothing of the tags.
        let plain_search = setup.run(&["search", "needle"]);
        assert_eq!(plain_search.code, Some(0), "{}", plain_search.stderr);
        assert_eq!(plain_search.stderr, "", "{text}");
        assert_eq!(hits(&plain_search).len(), 1);
    }
    // The hits are the same whatever was told.
    for args in by_a_tag {
        let of_this: Vec<&Vec<Value>> = kept
            .iter()
            .filter(|(other, _)| *other == args)
            .map(|(_, hits)| hits)
            .collect();
        assert_eq!(of_this.len(), STANDINGS.len());
        assert!(of_this.iter().all(|hits| *hits == of_this[0]), "{args:?}");
    }
    assert!(
        kept.iter().all(|(_, hits)| hits.len() == 1),
        "the entry of the user is found by each"
    );
}

#[test]
fn tags_prints_the_standing_and_the_rules_and_exits_zero_whatever_it_is() {
    let setup = setup("tags_prints_the_standing_and_the_rules");
    for (standing, text) in STANDINGS {
        setup.service.set_standing(standing);
        let printed = setup.run(&["tags"]);
        assert_eq!(printed.code, Some(0), "{}", printed.stderr);
        assert_eq!(printed.stderr, "");
        assert_eq!(printed.stdout.lines().count(), 1, "{}", printed.stdout);
        let line = &json_lines(&printed.stdout)[0];
        assert_eq!(line["standing"], text);
        let rules = line["rules"]
            .as_object()
            .expect("the rules of each harness");
        assert_eq!(rules.len(), Source::ALL.len());
        for source in Source::ALL {
            assert_eq!(
                rules[source.as_str()],
                derive::rules(source).version(),
                "{source:?}"
            );
        }
        assert_eq!(
            line.as_object().expect("an object").len(),
            2,
            "nothing else"
        );
    }
}

#[test]
fn tags_with_wait_ends_at_once_when_the_tags_are_current() {
    let setup = setup("tags_wait_current");
    setup.service.set_standing(TagsStanding::Current);
    let started = Instant::now();
    let printed = setup.run(&["tags", "--wait"]);
    assert_eq!(printed.code, Some(0), "{}", printed.stderr);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(json_lines(&printed.stdout)[0]["standing"], "current");
}

#[test]
fn tags_with_wait_asks_again_until_the_tags_are_current() {
    let setup = setup("tags_wait_until_current");
    setup.service.set_standing(TagsStanding::Changing);
    let set = setup.service.standing_setter();
    let flip = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1_500));
        set(TagsStanding::Current);
    });
    let printed = setup.run(&["tags", "--wait", "--timeout", "60"]);
    flip.join().expect("the thread ended");
    assert_eq!(printed.code, Some(0), "{}", printed.stderr);
    let lines = json_lines(&printed.stdout);
    assert_eq!(lines.len(), 1, "only the last answer: {}", printed.stdout);
    assert_eq!(lines[0]["standing"], "current");
}

#[test]
fn tags_with_wait_whose_time_runs_out_prints_the_last_answer_and_exits_one() {
    let setup = setup("tags_wait_times_out");
    setup.service.set_standing(TagsStanding::Changing);
    let printed = setup.run(&["tags", "--wait", "--timeout", "1"]);
    assert_eq!(printed.code, Some(1), "{}", printed.stderr);
    let lines = json_lines(&printed.stdout);
    assert_eq!(lines.len(), 1, "{}", printed.stdout);
    assert_eq!(lines[0]["standing"], "changing");
    assert!(
        printed.stderr.contains("were not current within 1 seconds"),
        "{}",
        printed.stderr
    );
}

#[test]
fn tags_with_a_time_out_of_its_range_is_a_usage_error() {
    let setup = setup("tags_timeout_out_of_range");
    for timeout in ["0", "86401"] {
        let refused = setup.run(&["tags", "--wait", "--timeout", timeout]);
        assert_eq!(refused.code, Some(2), "{timeout}: {}", refused.stderr);
        assert_eq!(refused.stdout, "");
    }
}

#[test]
fn tags_fails_at_once_when_the_request_fails_and_prints_no_answer() {
    let setup = setup("tags_request_fails");
    // A key that may not read.
    let ingest_only = setup.service.issue(setup.vault, &[Scope::Ingest]);
    let file = write_file(
        &setup.dir,
        "ingest-token",
        &format!("{}\n", ingest_only.token),
        0o600,
    );
    let variables = service_variables(&setup.service, &file);
    for args in [&["tags"][..], &["tags", "--wait", "--timeout", "30"][..]] {
        let started = Instant::now();
        let failed = run(&setup.dir, args, &variables);
        assert_eq!(failed.code, Some(1), "{args:?}: {}", failed.stderr);
        assert_eq!(failed.stdout, "", "{args:?}");
        assert!(failed.stderr.contains("403"), "{}", failed.stderr);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{args:?}: not asked again"
        );
        assert_no_token(&failed, &ingest_only.token);
    }
}

/// A file with the token of a new key of the setup's vault with these scopes.
fn key_file(setup: &Setup, name: &str, scopes: &[Scope]) -> (PathBuf, support::Issued) {
    let issued = setup.service.issue(setup.vault, scopes);
    let file = write_file(&setup.dir, name, &format!("{}\n", issued.token), 0o600);
    (file, issued)
}

#[test]
fn keys_are_issued_listed_and_revoked_through_the_service() {
    let setup = setup("keys_issue_list_revoke");
    let (admin_file, admin) = key_file(&setup, "admin-token", &[Scope::Admin]);
    let variables = service_variables(&setup.service, &admin_file);

    let issued = run(
        &setup.dir,
        &[
            "keys",
            "issue",
            "--label",
            "collector",
            "--scope",
            "read",
            "--scope",
            "ingest",
        ],
        &variables,
    );
    assert_eq!(issued.code, Some(0), "{}", issued.stderr);
    // The token alone on standard output; the record on standard error.
    assert_eq!(issued.stdout.lines().count(), 1, "{}", issued.stdout);
    let token = issued.stdout.trim_end().to_owned();
    assert!(token.starts_with("slk_live_"), "{token}");
    let record = json_lines(&issued.stderr);
    assert_eq!(record.len(), 1, "{}", issued.stderr);
    assert_eq!(record[0]["label"], "collector");
    assert_eq!(record[0]["scopes"], serde_json::json!(["ingest", "read"]));
    assert_eq!(record[0]["vault_id"], setup.vault.to_string());
    assert_eq!(record[0]["issued_by"], admin.key_id.to_string());
    assert!(!issued.stderr.contains(&token), "{}", issued.stderr);
    let key_id = record[0]["key_id"].as_str().expect("a key id").to_owned();

    // The new key works.
    let new_file = write_file(&setup.dir, "new-token", &format!("{token}\n"), 0o600);
    let new_variables = service_variables(&setup.service, &new_file);
    let works = run(&setup.dir, &["sessions"], &new_variables);
    assert_eq!(works.code, Some(0), "{}", works.stderr);

    // The list: a line each, ten fields, and no token and no hash.
    let listed = run(&setup.dir, &["keys", "list"], &variables);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    assert_eq!(listed.stderr, "");
    let keys = json_lines(&listed.stdout);
    assert!(keys.iter().any(|key| key["key_id"] == key_id.as_str()));
    for key in &keys {
        assert_eq!(key.as_object().expect("an object").len(), 10, "{key}");
        assert_eq!(key["vault_id"], setup.vault.to_string());
    }
    assert!(
        !listed.stdout.contains(&token[token.len() - 16..]),
        "{}",
        listed.stdout
    );

    // The revoke prints the time, and revoking again prints the first time.
    let revoked = run(&setup.dir, &["keys", "revoke", &key_id], &variables);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    assert_eq!(revoked.stdout.lines().count(), 1, "{}", revoked.stdout);
    assert!(
        revoked.stdout.trim_end().ends_with('Z'),
        "{}",
        revoked.stdout
    );
    let again = run(&setup.dir, &["keys", "revoke", &key_id], &variables);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    assert_eq!(again.stdout, revoked.stdout, "the first time is kept");
    let refused = run(&setup.dir, &["sessions"], &new_variables);
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(refused.stderr.contains("401"), "{}", refused.stderr);
    for finished in [&listed, &revoked, &again] {
        assert_no_token(finished, &token);
    }
}

#[test]
fn a_key_without_the_scope_admin_is_refused_by_the_service_and_the_command_says_so() {
    let setup = setup("keys_need_admin");
    let silly = "01010101-0101-7101-8101-010101010101";
    for args in [
        vec!["keys", "issue", "--label", "x", "--scope", "read"],
        vec!["keys", "list"],
        vec!["keys", "revoke", silly],
        vec!["audit", "list"],
    ] {
        // The setup's own key may read and ingest, and not administer.
        let failed = setup.run(&args);
        assert_eq!(failed.code, Some(1), "{args:?}: {}", failed.stderr);
        assert_eq!(failed.stdout, "", "{args:?}");
        assert!(failed.stderr.contains("403"), "{args:?}: {}", failed.stderr);
        assert!(
            failed.stderr.contains("scope admin"),
            "{args:?}: {}",
            failed.stderr
        );
        assert_no_token(&failed, &setup.token);
    }
}

#[test]
fn a_scope_the_service_does_not_know_and_a_key_that_is_not_there_are_the_services_refusals() {
    let setup = setup("keys_refusals");
    let (admin_file, admin) = key_file(&setup, "admin-token", &[Scope::Admin]);
    let variables = service_variables(&setup.service, &admin_file);
    let bad_scope = run(
        &setup.dir,
        &["keys", "issue", "--label", "x", "--scope", "root"],
        &variables,
    );
    assert_eq!(bad_scope.code, Some(1), "{}", bad_scope.stderr);
    assert_eq!(bad_scope.stdout, "");
    assert!(bad_scope.stderr.contains("400"), "{}", bad_scope.stderr);
    let no_scope = run(&setup.dir, &["keys", "issue", "--label", "x"], &variables);
    assert_eq!(no_scope.code, Some(1), "{}", no_scope.stderr);
    assert!(no_scope.stderr.contains("400"), "{}", no_scope.stderr);
    let not_found = run(
        &setup.dir,
        &["keys", "revoke", "01010101-0101-7101-8101-010101010101"],
        &variables,
    );
    assert_eq!(not_found.code, Some(1), "{}", not_found.stderr);
    assert!(not_found.stderr.contains("404"), "{}", not_found.stderr);
    assert_no_token(&bad_scope, &admin.token);
    // Nothing was stored by the refusals: no key is called what they asked for.
    let listed = run(&setup.dir, &["keys", "list"], &variables);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    assert!(
        json_lines(&listed.stdout)
            .iter()
            .all(|key| key["label"] != "x"),
        "{}",
        listed.stdout
    );
}

#[test]
fn the_audit_events_are_listed_newest_first_and_say_how_to_go_on() {
    let setup = setup("audit_list");
    let (admin_file, _) = key_file(&setup, "admin-token", &[Scope::Admin]);
    let variables = service_variables(&setup.service, &admin_file);
    // Two refused requests of two revoked keys: two events.
    for n in 0..2 {
        let (file, issued) = key_file(&setup, &format!("revoked-{n}"), &[Scope::Read]);
        setup.service.revoke(issued.key_id);
        let refused = run(
            &setup.dir,
            &["sessions"],
            &service_variables(&setup.service, &file),
        );
        assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    }
    // The service records an event off the request's path: ask until both are
    // there.
    let started = Instant::now();
    let all = loop {
        let listed = run(&setup.dir, &["audit", "list"], &variables);
        assert_eq!(listed.code, Some(0), "{}", listed.stderr);
        if json_lines(&listed.stdout).len() >= 2 || started.elapsed() > Duration::from_secs(20) {
            break listed;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let events = json_lines(&all.stdout);
    assert_eq!(events.len(), 2, "{}", all.stdout);
    assert_eq!(all.stderr, "", "nothing follows");
    for event in &events {
        assert_eq!(event.as_object().expect("an object").len(), 11, "{event}");
    }
    assert!(events[0]["event_id"].as_i64() > events[1]["event_id"].as_i64());

    let first = run(&setup.dir, &["audit", "list", "--limit", "1"], &variables);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(json_lines(&first.stdout).len(), 1);
    let hint = "more events follow: go on with --before ";
    let next = first
        .stderr
        .trim_end()
        .strip_prefix(hint)
        .unwrap_or_else(|| panic!("how to go on: {}", first.stderr))
        .to_owned();
    let second = run(
        &setup.dir,
        &["audit", "list", "--limit", "1", "--before", &next],
        &variables,
    );
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    let after = json_lines(&second.stdout);
    assert_eq!(after.len(), 1);
    assert!(after[0]["event_id"].as_i64() < json_lines(&first.stdout)[0]["event_id"].as_i64());
    assert_eq!(second.stderr, "");
}

#[test]
fn the_key_and_audit_commands_with_bad_arguments_are_usage_errors() {
    let setup = setup("keys_usage");
    for args in [
        vec!["keys"],
        vec!["keys", "issue"],
        vec!["keys", "revoke"],
        vec!["audit", "prune"],
        vec!["audit", "list", "--limit", "many"],
    ] {
        let refused = setup.run(&args);
        assert_eq!(refused.code, Some(2), "{args:?}: {}", refused.stderr);
        assert_eq!(refused.stdout, "", "{args:?}");
    }
}
