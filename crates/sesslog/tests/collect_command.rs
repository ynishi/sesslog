//! The collect command, run as the binary against a service started in the test
//! process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. The log
//! directory is always named with `--dir`, so no case reads a variable or a home
//! directory of the machine. Standard input is piped and closed at once, so it
//! is never a terminal and the binary never prompts; the passphrase comes from a
//! file in the directory. The service is `support::Service`, on a port the system
//! gives, and the command's API key is a token of the scope `ingest` alone; the
//! test reads back with a second token of the scope `read` and opens what it
//! finds with the keyring `sesslog key init` made.
//!
//! The transcripts are files the test writes, line by line, from text written in
//! the test: no real session log is read or copied. A case reads no other case's
//! directory, and none checks log output. Every run has a time limit, so a
//! command that waits fails the case.

#![cfg(unix)]

mod support;

use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sesslog::app::{RangeFilter, Store};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::crypto::{Keyring, Passphrase};
use sesslog::domain::{Timestamp, VaultId};
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::Service;

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

const PASSPHRASE: &str = "correct horse battery staple";

/// 2026-01-02T03:04:05Z in microseconds since the epoch.
const T0: i64 = 1_767_323_045_000_000;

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
fn write_secret(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("the file is written");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("the mode is set");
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

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// An entry as the test sees it once opened with the keyring.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    session: String,
    stream: String,
    slot: String,
    seq: i64,
    raw: String,
    event_time: Option<i64>,
}

/// The entry that line `seq` of the stream `stream` of the session `session` is
/// expected to be.
fn entry(session: &str, stream: &str, seq: i64, raw: &str, event_time: Option<i64>) -> Entry {
    Entry {
        session: session.to_owned(),
        stream: stream.to_owned(),
        slot: format!("line:{seq}"),
        seq,
        raw: raw.to_owned(),
        event_time,
    }
}

/// Lines as the text of a file that ends with a line break.
fn lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Everything a case needs: a keyring made by the binary, a service, the
/// command's key (the scope `ingest` alone) in a file, and a store that reads.
struct Setup {
    dir: PathBuf,
    logs: PathBuf,
    key_file: PathBuf,
    pass: PathBuf,
    token_file: PathBuf,
    keyring: Keyring,
    vault: VaultId,
    service: Service,
    reader: HttpStore,
    runtime: Runtime,
}

fn setup(name: &str) -> Setup {
    let dir = test_dir(name);
    let pass = write_secret(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    let initialised = run(
        &dir,
        &["key", "init", "--passphrase-file", text(&pass)],
        &[("SESSLOG_KEY_FILE", text(&key_file))],
    );
    assert_eq!(initialised.code, Some(0), "{}", initialised.stderr);

    let passphrase = Passphrase::new(PASSPHRASE.to_owned()).expect("a passphrase");
    let bytes = fs::read(&key_file).expect("the key file is read");
    let keyring = Keyring::from_protected(&bytes, &passphrase).expect("the keyring opens");
    let vault = keyring.vault_id();

    let service = Service::start();
    let ingest = service.issue(vault, &[Scope::Ingest]);
    let token_file = write_secret(&dir, "token", &format!("{}\n", ingest.token));
    let read = service.issue(vault, &[Scope::Read]);
    let url = ServiceUrl::parse(service.url()).expect("the service's URL");
    let token = ApiToken::new(Zeroizing::new(read.token)).expect("a token");
    let reader = HttpStore::new(url, token, Timeouts::DEFAULT).expect("a store");

    let logs = dir.join("projects");
    fs::create_dir_all(&logs).expect("the log directory is made");
    Setup {
        dir,
        logs,
        key_file,
        pass,
        token_file,
        keyring,
        vault,
        service,
        reader,
        runtime: runtime(),
    }
}

impl Setup {
    /// Runs `sesslog collect claude-code --dir <logs>`.
    fn collect_in(&self, logs: &Path) -> Finished {
        run(
            &self.dir,
            &[
                "collect",
                "claude-code",
                "--dir",
                text(logs),
                "--passphrase-file",
                text(&self.pass),
            ],
            &[
                ("SESSLOG_KEY_FILE", text(&self.key_file)),
                ("SESSLOG_STORE_URL", self.service.url()),
                ("SESSLOG_API_KEY_FILE", text(&self.token_file)),
            ],
        )
    }

    /// Runs the command over the log directory of the case.
    fn collect(&self) -> Finished {
        self.collect_in(&self.logs)
    }

    /// Writes a file below the log directory, with its parent directories.
    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.logs.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("the parents are made");
        fs::write(&path, content).expect("the transcript is written");
        path
    }

    /// Every entry of the vault, opened, ordered by session, stream and
    /// sequence.
    fn stored(&self) -> Vec<Entry> {
        let limit = NonZeroU32::new(500).expect("a limit");
        let mut found = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .runtime
                .block_on(
                    self.reader
                        .scan_range(self.vault, RangeFilter::default(), after, limit),
                )
                .expect("a range page");
            for stored in page.entries() {
                let opened = sesslog::crypto::open(&self.keyring, stored.envelope())
                    .expect("the entry opens");
                let session = opened.header.session.as_str().to_owned();
                let stream = opened.header.stream.as_str().to_owned();
                let slot = opened.header.slot.as_str().to_owned();
                found.push(Entry {
                    session,
                    stream,
                    slot,
                    seq: opened.seq.get(),
                    raw: String::from_utf8(opened.raw).expect("the raw bytes are UTF-8"),
                    event_time: opened.event_time.map(Timestamp::unix_micros),
                });
            }
            after = page.next();
            if after.is_none() {
                break;
            }
        }
        found.sort_by(|a, b| (&a.session, &a.stream, a.seq).cmp(&(&b.session, &b.stream, b.seq)));
        found
    }
}

/// The one JSON document a run prints on standard output.
fn summary_of(finished: &Finished) -> Value {
    let mut documents = finished.stdout.lines();
    let document = documents.next().expect("a summary is printed");
    assert!(documents.next().is_none(), "{}", finished.stdout);
    serde_json::from_str(document).expect("the summary is JSON")
}

/// The counts of a summary, in the order of its keys:
/// read, entries, stored, already stored, skipped, unread times.
fn counts(summary: &Value) -> [u64; 6] {
    assert_eq!(summary["source"], "claude-code");
    [
        "read",
        "entries",
        "stored",
        "already_stored",
        "skipped",
        "unread_times",
    ]
    .map(|key| summary[key].as_u64().expect("a count"))
}

#[test]
fn a_main_file_and_a_subagent_file_are_stored_line_by_line() {
    let setup = setup("a_main_file_and_a_subagent_file_are_stored_line_by_line");
    let main = [
        r#"{"type":"user","timestamp":"2026-01-02T03:04:05.678Z","n":1}"#,
        r#"{"type":"summary","n":2}"#,
        r#"{"type":"user","timestamp":"2026-01-02T03:04:06Z","n":3}"#,
    ];
    let subagent = [r#"{"type":"assistant","timestamp":"2026-01-02T03:05:00.5Z","n":4}"#];
    setup.write("proj-a/sess1.jsonl", lines(&main).as_bytes());
    setup.write(
        "proj-a/sess1/subagents/agent-abc.jsonl",
        lines(&subagent).as_bytes(),
    );

    let finished = setup.collect();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    // read, entries, stored, already stored, skipped, unread times
    assert_eq!(counts(&summary_of(&finished)), [2, 4, 4, 0, 0, 0]);

    // A line with a timestamp has it as its event time, and one without has
    // none.
    assert_eq!(
        setup.stored(),
        vec![
            entry("sess1", "main", 0, main[0], Some(T0 + 678_000)),
            entry("sess1", "main", 1, main[1], None),
            entry("sess1", "main", 2, main[2], Some(T0 + 1_000_000)),
            entry(
                "sess1",
                "subagent:abc",
                0,
                subagent[0],
                Some(T0 + 55_500_000)
            ),
        ]
    );
}

#[test]
fn two_identical_lines_are_two_entries() {
    let setup = setup("two_identical_lines_are_two_entries");
    let line = r#"{"type":"user","n":1}"#;
    setup.write("proj-a/sess2.jsonl", lines(&[line, line]).as_bytes());

    let finished = setup.collect();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 2, 2, 0, 0, 0]);
    assert_eq!(
        setup.stored(),
        vec![
            entry("sess2", "main", 0, line, None),
            entry("sess2", "main", 1, line, None),
        ]
    );
}

#[test]
fn a_timestamp_that_is_not_read_is_counted_and_its_line_is_still_sent() {
    let setup = setup("a_timestamp_that_is_not_read_is_counted");
    let odd = r#"{"type":"user","timestamp":"the day before yesterday"}"#;
    let number = r#"{"type":"user","timestamp":1767323045}"#;
    setup.write("proj-a/sess3.jsonl", lines(&[odd, number]).as_bytes());

    let finished = setup.collect();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 2, 2, 0, 0, 2]);
    assert_eq!(
        setup.stored(),
        vec![
            entry("sess3", "main", 0, odd, None),
            entry("sess3", "main", 1, number, None),
        ]
    );
}

#[test]
fn a_last_line_without_a_line_break_is_sent_once_it_is_whole() {
    let setup = setup("a_last_line_without_a_line_break_is_sent_once_it_is_whole");
    let (one, two, three) = (r#"{"n":1}"#, r#"{"n":2}"#, r#"{"n":3}"#);
    let path = setup.write(
        "proj-a/sess4.jsonl",
        format!("{one}\n{two}\n{three}").as_bytes(),
    );

    let first = setup.collect();
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(counts(&summary_of(&first)), [1, 2, 2, 0, 0, 0]);
    let held = vec![
        entry("sess4", "main", 0, one, None),
        entry("sess4", "main", 1, two, None),
    ];
    assert_eq!(setup.stored(), held);

    // A second run over the same file stores nothing, and the store holds what
    // it held.
    let second = setup.collect();
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    assert_eq!(counts(&summary_of(&second)), [1, 2, 0, 2, 0, 0]);
    assert_eq!(setup.stored(), held);

    // The writer ends the line: the next run stores it alone.
    fs::write(&path, format!("{one}\n{two}\n{three}\n")).expect("the line is ended");
    let third = setup.collect();
    assert_eq!(third.code, Some(0), "{}", third.stderr);
    assert_eq!(counts(&summary_of(&third)), [1, 3, 1, 2, 0, 0]);
    assert_eq!(
        setup.stored(),
        vec![
            entry("sess4", "main", 0, one, None),
            entry("sess4", "main", 1, two, None),
            entry("sess4", "main", 2, three, None),
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_whose_name_is_not_utf8_is_skipped_beside_a_good_one() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let setup = setup("a_file_whose_name_is_not_utf8_is_skipped_beside_a_good_one");
    let good = r#"{"type":"user","n":1}"#;
    setup.write("proj-a/good.jsonl", lines(&[good]).as_bytes());
    let bad = setup
        .logs
        .join("proj-a")
        .join(OsString::from_vec(b"bad-\xff.jsonl".to_vec()));
    fs::write(&bad, lines(&[r#"{"type":"user","n":2}"#])).expect("the bad file is written");

    let finished = setup.collect();
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    // The summary is printed all the same: one file read, one skipped.
    assert_eq!(counts(&summary_of(&finished)), [1, 1, 1, 0, 1, 0]);
    assert_eq!(setup.stored(), vec![entry("good", "main", 0, good, None)]);
}

#[test]
fn a_symbolic_link_is_not_followed() {
    let setup = setup("a_symbolic_link_is_not_followed");
    // A transcript and a project directory outside the log directory.
    let outside = setup.dir.join("outside");
    fs::create_dir_all(outside.join("proj-b")).expect("the directory is made");
    let elsewhere = outside.join("elsewhere.jsonl");
    fs::write(&elsewhere, lines(&[r#"{"n":1}"#])).expect("the transcript is written");
    fs::write(outside.join("proj-b/sess5.jsonl"), lines(&[r#"{"n":2}"#]))
        .expect("the transcript is written");
    fs::create_dir_all(setup.logs.join("proj-a")).expect("the directory is made");
    symlink(&elsewhere, setup.logs.join("proj-a/link.jsonl")).expect("the link is made");
    symlink(&outside, setup.logs.join("linked-projects")).expect("the link is made");

    let finished = setup.collect();
    // A link is reported and does not change the exit.
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 0, 0]);
    assert_eq!(setup.stored(), Vec::new());
}

#[test]
fn a_missing_log_directory_fails_and_stores_nothing() {
    let setup = setup("a_missing_log_directory_fails_and_stores_nothing");

    let finished = setup.collect_in(&setup.dir.join("nowhere"));
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert!(finished.stdout.is_empty(), "{}", finished.stdout);
    assert_eq!(setup.stored(), Vec::new());
}
