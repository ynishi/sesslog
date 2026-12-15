//! The Antigravity CLI collect command, run as the binary against a service
//! started in the test process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. The
//! harness's directory is always named with `--dir`, so no case reads a variable
//! or a home directory of the machine. Standard input is piped and closed at
//! once, so it is never a terminal. The service is `support::Service`, on a
//! port the system gives, and the command's API key is a token of the scope
//! `ingest` alone, with the vault in `SESSLOG_VAULT`; the test reads back with a
//! second token of the scope `read`.
//!
//! The transcripts are files the test writes from text written in the test, and
//! the summaries databases are made by the test with `rusqlite`, in the mode and
//! with the files beside them that each case is about: no real session log or
//! database is read or copied. A case reads no other case's directory, and none
//! checks log output. Every run has a time limit, so a command that waits fails
//! the case.

#![cfg(unix)]

mod support;

use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::Value;
use sesslog::app::{RangeFilter, Store};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::domain::{Timestamp, VaultId};
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::{Service, vault};

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// 2026-01-02T03:04:05Z in microseconds since the epoch.
const T0: i64 = 1_767_323_045_000_000;

/// Made-up conversation identifiers: a parent and the conversation it started.
const ROOT: &str = "aaaa0000-0000-4000-8000-000000000001";
const CHILD: &str = "bbbb0000-0000-4000-8000-000000000002";

/// Where the full transcript of a conversation is, below its directory.
const FULL: &str = ".system_generated/logs/transcript_full.jsonl";

/// The summaries database, in the harness's directory.
const DATABASE: &str = "conversation_summaries.db";

/// Made-up lines of a transcript, as the harness is described to write them.
const USER_LINE: &str = r#"{"step_index":0,"created_at":"2026-01-02T03:04:05Z","type":"USER_INPUT","status":"DONE","content":"say hello"}"#;
const RUNNING_LINE: &str = r#"{"step_index":1,"created_at":"2026-01-02T03:04:06Z","type":"RUN_COMMAND","status":"RUNNING","content":"list the files"}"#;
const DONE_LINE: &str = r#"{"step_index":1,"created_at":"2026-01-02T03:04:06Z","type":"RUN_COMMAND","status":"DONE","content":"list the files"}"#;
const ROOT_LINE: &str = r#"{"step_index":0,"created_at":"2026-01-02T03:04:04Z","type":"USER_INPUT","status":"DONE","content":"start here"}"#;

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

/// An entry as the test sees it once read back.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    session: String,
    stream: String,
    slot: String,
    seq: i64,
    raw: String,
    event_time: Option<i64>,
    parent: Option<String>,
}

/// The entry that the line of step `seq` of the conversation `session` is
/// expected to be.
fn entry(
    session: &str,
    seq: i64,
    raw: &str,
    event_time: Option<i64>,
    parent: Option<&str>,
) -> Entry {
    Entry {
        session: session.to_owned(),
        stream: "transcript_full".to_owned(),
        slot: format!("step:{seq}"),
        seq,
        raw: raw.to_owned(),
        event_time,
        parent: parent.map(str::to_owned),
    }
}

/// Lines as the text of a file that ends with a line break.
fn lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Everything a case needs: a vault, a service, the command's key (the scope
/// `ingest` alone) in a file, and a store that reads.
struct Setup {
    dir: PathBuf,
    harness: PathBuf,
    token_file: PathBuf,
    read_file: PathBuf,
    vault: VaultId,
    service: Service,
    reader: HttpStore,
    runtime: Runtime,
}

fn setup(name: &str) -> Setup {
    let dir = test_dir(name);
    let vault = vault(7);

    let service = Service::start();
    let ingest = service.issue(vault, &[Scope::Ingest]);
    let token_file = write_secret(&dir, "token", &format!("{}\n", ingest.token));
    let read = service.issue(vault, &[Scope::Read]);
    let read_file = write_secret(&dir, "read-token", &format!("{}\n", read.token));
    let url = ServiceUrl::parse(service.url()).expect("the service's URL");
    let token = ApiToken::new(Zeroizing::new(read.token)).expect("a token");
    let reader = HttpStore::new(url, token, Timeouts::DEFAULT).expect("a store");

    let harness = dir.join("antigravity-cli");
    fs::create_dir_all(&harness).expect("the harness directory is made");
    Setup {
        dir,
        harness,
        token_file,
        read_file,
        vault,
        service,
        reader,
        runtime: runtime(),
    }
}

impl Setup {
    /// Runs `sesslog collect antigravity-cli --dir <harness>`.
    fn collect_in(&self, harness: &Path) -> Finished {
        let vault = self.vault.to_string();
        run(
            &self.dir,
            &["collect", "antigravity-cli", "--dir", text(harness)],
            &[
                ("SESSLOG_STORE_URL", self.service.url()),
                ("SESSLOG_VAULT", &vault),
                ("SESSLOG_API_KEY_FILE", text(&self.token_file)),
            ],
        )
    }

    /// Every entry read back has the host name of this machine, which is not
    /// empty, and `sessions` shows it for every session.
    fn assert_the_hosts_are_the_machines(&self) {
        let host = whoami::hostname().expect("the host name");
        assert!(!host.is_empty());
        assert_eq!(
            support::hosts(&self.runtime, &self.reader, self.vault),
            std::collections::BTreeSet::from([host.clone()])
        );
        let listed = run(
            &self.dir,
            &["sessions"],
            &[
                ("SESSLOG_STORE_URL", self.service.url()),
                ("SESSLOG_API_KEY_FILE", text(&self.read_file)),
            ],
        );
        assert_eq!(listed.code, Some(0), "{}", listed.stderr);
        assert!(!listed.stdout.is_empty());
        for line in listed.stdout.lines() {
            let session: Value = serde_json::from_str(line).expect("a line of JSON");
            assert_eq!(session["host"], host.as_str());
        }
    }

    /// Runs the command over the harness directory of the case.
    fn collect(&self) -> Finished {
        self.collect_in(&self.harness)
    }

    /// Writes a file below the harness directory, with its parent directories.
    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.harness.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("the parents are made");
        fs::write(&path, content).expect("the file is written");
        path
    }

    /// Writes the full transcript of a conversation.
    fn write_full(&self, conversation: &str, content: &str) -> PathBuf {
        self.write(&format!("brain/{conversation}/{FULL}"), content.as_bytes())
    }

    /// Every entry of the vault, with its ingest sequence, ordered by session,
    /// stream, step and ingest sequence.
    fn stored_in_order(&self) -> Vec<(Entry, i64)> {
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
                let read = stored.entry();
                let entry = Entry {
                    session: read.session().as_str().to_owned(),
                    stream: read.stream().as_str().to_owned(),
                    slot: read.slot().as_str().to_owned(),
                    seq: read.seq().get(),
                    raw: read
                        .raw()
                        .as_text()
                        .expect("the raw bytes are UTF-8")
                        .to_owned(),
                    event_time: read.event_time().map(Timestamp::unix_micros),
                    parent: read
                        .parent_session()
                        .map(|parent| parent.as_str().to_owned()),
                };
                found.push((entry, stored.ingest_seq().get()));
            }
            after = page.next();
            if after.is_none() {
                break;
            }
        }
        found.sort_by(|(a, a_seq), (b, b_seq)| {
            (&a.session, &a.stream, a.seq, a_seq).cmp(&(&b.session, &b.stream, b.seq, b_seq))
        });
        found
    }

    /// Every entry of the vault, in that order.
    fn stored(&self) -> Vec<Entry> {
        self.stored_in_order()
            .into_iter()
            .map(|(entry, _)| entry)
            .collect()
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
    assert_eq!(summary["source"], "antigravity-cli");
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

/// The names in a directory, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("the directory is listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name that is text")
        })
        .collect();
    names.sort();
    names
}

/// A summaries database in the given journal mode, with its table, and the
/// connection that made it.
fn create_summaries(path: &Path, journal_mode: &str) -> Connection {
    let connection = Connection::open(path).expect("the database is made");
    connection
        .pragma_update(None, "journal_mode", journal_mode)
        .expect("the journal mode is set");
    connection
        .execute_batch(
            "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, \
             parent_conversation_id TEXT, title TEXT)",
        )
        .expect("the table is made");
    connection
}

/// A row of the summaries table; an empty parent is no parent.
fn add_row(connection: &Connection, conversation: &str, parent: &str) {
    connection
        .execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, 'a made-up title')",
            rusqlite::params![conversation, parent],
        )
        .expect("the row is added");
}

/// Closes a connection, which is what removes the `-wal` and `-shm` of a WAL
/// database that no other connection holds.
fn close(connection: Connection) {
    connection
        .close()
        .map_err(|(_, error)| error)
        .expect("the connection is closed");
}

/// Writes the two conversations whose parent the database names.
fn write_family(setup: &Setup) {
    setup.write_full(ROOT, &lines(&[ROOT_LINE]));
    setup.write_full(CHILD, &lines(&[USER_LINE, RUNNING_LINE]));
}

/// What the entries of `write_family` are, once the child has its parent.
fn family_with_parent() -> Vec<Entry> {
    vec![
        entry(ROOT, 0, ROOT_LINE, Some(T0 - 1_000_000), None),
        entry(CHILD, 0, USER_LINE, Some(T0), Some(ROOT)),
        entry(CHILD, 1, RUNNING_LINE, Some(T0 + 1_000_000), Some(ROOT)),
    ]
}

/// Runs the command over `write_family`'s conversations and the database `make`
/// writes in the harness directory (it may keep a connection to it open until
/// the run is over), and checks that the entries carry the parent, that the
/// database's bytes are the same after the run, and that the files beside it are
/// the ones `beside` names and no others.
fn collect_with_database(
    name: &str,
    make: impl FnOnce(&Path) -> Option<Connection>,
    beside: &[&str],
) {
    let setup = setup(name);
    write_family(&setup);
    let database = setup.harness.join(DATABASE);
    let held = make(&database);

    let mut expected = vec!["brain".to_owned(), DATABASE.to_owned()];
    expected.extend(beside.iter().map(|name| format!("{DATABASE}{name}")));
    expected.sort();
    let before = listing(&setup.harness);
    assert_eq!(before, expected, "the case starts with these files");
    let bytes = fs::read(&database).expect("the database is read");

    let finished = setup.collect();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [2, 3, 3, 0, 0, 0]);
    assert_eq!(setup.stored(), family_with_parent());
    setup.assert_the_hosts_are_the_machines();

    assert_eq!(listing(&setup.harness), before, "no file appeared or went");
    assert_eq!(
        fs::read(&database).expect("the database is read"),
        bytes,
        "the database's bytes are unchanged"
    );
    if let Some(connection) = held {
        close(connection);
    }
}

#[test]
fn only_the_full_transcript_is_stored_when_a_truncated_one_is_beside_it() {
    let setup = setup("only_the_full_transcript_is_stored");
    let truncated = r#"{"step_index":0,"created_at":"2026-01-02T03:04:05Z","status":"DONE","content":"say...","truncated_fields":["content"]}"#;
    setup.write_full(CHILD, &lines(&[USER_LINE, DONE_LINE]));
    setup.write(
        &format!("brain/{CHILD}/.system_generated/logs/transcript.jsonl"),
        lines(&[truncated]).as_bytes(),
    );
    // A conversation with only the truncated transcript has nothing read.
    setup.write(
        &format!("brain/{ROOT}/.system_generated/logs/transcript.jsonl"),
        lines(&[truncated]).as_bytes(),
    );

    let finished = setup.collect();
    // The conversation with no full transcript is reported, and does not change
    // the exit. There is no database either.
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 2, 2, 0, 0, 0]);
    assert_eq!(
        setup.stored(),
        vec![
            entry(CHILD, 0, USER_LINE, Some(T0), None),
            entry(CHILD, 1, DONE_LINE, Some(T0 + 1_000_000), None),
        ]
    );
}

#[test]
fn a_step_running_and_then_done_is_two_entries_of_one_slot() {
    let setup = setup("a_step_running_and_then_done");
    let path = setup.write_full(CHILD, &lines(&[USER_LINE, RUNNING_LINE]));

    let first = setup.collect();
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(counts(&summary_of(&first)), [1, 2, 2, 0, 0, 0]);

    // The harness writes the step again when it is done, after the lines
    // written since.
    let after = r#"{"step_index":2,"created_at":"2026-01-02T03:04:07Z","type":"MODEL","status":"DONE","content":"all listed"}"#;
    fs::write(&path, lines(&[USER_LINE, RUNNING_LINE, after, DONE_LINE]))
        .expect("the transcript is written again");
    let second = setup.collect();
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    assert_eq!(counts(&summary_of(&second)), [1, 4, 2, 2, 0, 0]);

    let stored = setup.stored_in_order();
    let slots: Vec<(&str, &str)> = stored
        .iter()
        .map(|(entry, _)| (entry.slot.as_str(), entry.raw.as_str()))
        .collect();
    assert_eq!(
        slots,
        vec![
            ("step:0", USER_LINE),
            ("step:1", RUNNING_LINE),
            ("step:1", DONE_LINE),
            ("step:2", after),
        ]
    );
    // The done line was stored by the second run, so it has the higher ingest
    // sequence and is the slot's latest revision.
    assert!(stored[2].1 > stored[1].1, "{stored:?}");
}

#[test]
fn the_parent_comes_from_a_rollback_journal_database_and_the_files_are_left_alone() {
    collect_with_database(
        "the_parent_from_a_rollback_journal_database",
        |path| {
            let connection = create_summaries(path, "DELETE");
            add_row(&connection, CHILD, ROOT);
            add_row(&connection, ROOT, "");
            close(connection);
            None
        },
        &[],
    );
}

#[test]
fn the_parent_comes_from_a_wal_database_that_was_closed_and_nothing_is_created() {
    collect_with_database(
        "the_parent_from_a_closed_wal_database",
        |path| {
            let connection = create_summaries(path, "WAL");
            add_row(&connection, CHILD, ROOT);
            add_row(&connection, ROOT, "");
            // The last connection to close checkpoints the WAL and removes the
            // `-wal` and `-shm`, so the database is a WAL database with none.
            close(connection);
            None
        },
        &[],
    );
}

#[test]
fn the_parent_comes_from_a_wal_database_held_open_and_no_file_is_created() {
    collect_with_database(
        "the_parent_from_a_wal_database_held_open",
        |path| {
            let connection = create_summaries(path, "WAL");
            add_row(&connection, ROOT, "");
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .expect("the file holds what was committed");
            // This row is only in the `-wal`, so a read that does not read the
            // WAL does not find the child's parent.
            add_row(&connection, CHILD, ROOT);
            // A read after the commit sets the read mark that a reader which
            // cannot write the `-shm` is able to use.
            let rows: i64 = connection
                .query_row("SELECT count(*) FROM conversation_summaries", [], |row| {
                    row.get(0)
                })
                .expect("the rows are counted");
            assert_eq!(rows, 2);
            Some(connection)
        },
        &["-shm", "-wal"],
    );
}

#[test]
fn a_missing_summaries_database_is_reported_and_the_transcript_is_stored() {
    let setup = setup("a_missing_summaries_database");
    setup.write_full(CHILD, &lines(&[USER_LINE]));

    let finished = setup.collect();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 1, 1, 0, 0, 0]);
    assert_eq!(
        setup.stored(),
        vec![entry(CHILD, 0, USER_LINE, Some(T0), None)]
    );
    assert_eq!(listing(&setup.harness), vec!["brain".to_owned()]);
}

#[test]
fn a_directory_with_no_brain_fails_and_stores_nothing() {
    let setup = setup("a_directory_with_no_brain");

    let finished = setup.collect();
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert!(finished.stdout.is_empty(), "{}", finished.stdout);
    assert_eq!(setup.stored(), Vec::new());
}
