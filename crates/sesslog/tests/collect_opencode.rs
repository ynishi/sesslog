//! The collect opencode command, run as the binary against a service started in
//! the test process, over SQLite databases the test builds.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. The
//! databases are always named with `--db`, so no case reads a variable or a home
//! directory of the machine. Standard input is piped and closed at once, so it is
//! never a terminal. The service is `support::Service`, on a port the system
//! gives, and the command's API key is a token of the scope `ingest` alone, with
//! the vault in `SESSLOG_VAULT`; the test reads back with a second token of the
//! scope `read`.
//!
//! Each database is a file the test builds with `rusqlite` in WAL mode, with
//! tables written by the test after the published definitions (the columns that
//! the collector reads and a few more) and rows of text written here: no real
//! database or session log is read or copied. A database the test closes has no
//! `-wal` and no `-shm` (the last connection removes them), which is the
//! immutable open; one whose writer the test keeps open has them, which is the
//! open with a read-only `-shm`. The cases that say what the open leaves compare
//! the bytes of every file of the database's directory before and after the run.
//! A case reads no other case's directory, and none checks log output. Every run
//! has a time limit, so a command that waits fails the case.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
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

/// What a run of the binary left.
struct Finished {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Gives every file and directory below `path` the modes a test directory has,
/// so that it can be removed whatever a case did to them.
fn unlock_tree(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                unlock_tree(&entry.path());
            }
        }
    } else if meta.is_file() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
}

/// Gives the modes back when it is dropped, so a failed case leaves a directory
/// that can be removed.
#[cfg(target_os = "linux")]
struct Unlock(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for Unlock {
    fn drop(&mut self) {
        unlock_tree(&self.0);
    }
}

/// The directory of a test: named for it and emptied, whatever a run before it
/// did to its modes.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    unlock_tree(&dir);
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
    updated: Option<i64>,
    profile: Option<String>,
}

/// The entry a row is expected to be: its place as (session, stream, slot), its
/// sequence, its raw bytes, and its creation and update times in milliseconds.
fn expected(
    profile: &str,
    place: (&str, &str, &str),
    seq: i64,
    raw: String,
    millis: (i64, i64),
) -> Entry {
    Entry {
        session: place.0.to_owned(),
        stream: place.1.to_owned(),
        slot: place.2.to_owned(),
        seq,
        raw,
        event_time: Some(millis.0 * 1_000),
        updated: Some(millis.1 * 1_000),
        profile: Some(profile.to_owned()),
    }
}

/// Entries in the order the test compares them: by session, stream, sequence,
/// slot, raw bytes.
fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| {
        (&a.session, &a.stream, a.seq, &a.slot, &a.raw)
            .cmp(&(&b.session, &b.stream, b.seq, &b.slot, &b.raw))
    });
    entries
}

/// The raw bytes a row is expected to have: the columns, already sorted by name,
/// with their values as JSON text.
fn raw_row(table: &str, columns: &[(&str, &str)]) -> String {
    let columns: Vec<String> = columns
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!(r#"{{"table":"{table}","row":{{{}}}}}"#, columns.join(","))
}

/// Everything a case needs: a vault, a service, the command's key (the scope
/// `ingest` alone) in a file, and a store that reads.
struct Setup {
    dir: PathBuf,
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

    Setup {
        dir,
        token_file,
        read_file,
        vault,
        service,
        reader,
        runtime: runtime(),
    }
}

impl Setup {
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

    /// Runs `sesslog collect opencode` with one `--db` for each value.
    fn collect(&self, dbs: &[String]) -> Finished {
        let mut args = vec!["collect", "opencode"];
        for db in dbs {
            args.push("--db");
            args.push(db);
        }
        let vault = self.vault.to_string();
        run(
            &self.dir,
            &args,
            &[
                ("SESSLOG_STORE_URL", self.service.url()),
                ("SESSLOG_VAULT", &vault),
                ("SESSLOG_API_KEY_FILE", text(&self.token_file)),
            ],
        )
    }

    /// A directory for databases, made.
    fn db_dir(&self, name: &str) -> PathBuf {
        let dir = self.dir.join("dbs").join(name);
        fs::create_dir_all(&dir).expect("the database directory is made");
        dir
    }

    /// Every entry of the vault, in the order of `sorted`.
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
                let read = stored.entry();
                found.push(Entry {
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
                    updated: read.source_updated_at().map(Timestamp::unix_micros),
                    profile: read.profile().map(|profile| profile.as_str().to_owned()),
                });
            }
            after = page.next();
            if after.is_none() {
                break;
            }
        }
        sorted(found)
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
    assert_eq!(summary["source"], "opencode");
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

// The databases.

/// The tables of the newer generation, after its published definitions.
const V2_SCHEMA: &str = "
    CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, metadata TEXT,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
        type TEXT NOT NULL, seq INTEGER NOT NULL, data TEXT NOT NULL,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE session_part (message_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
        session_id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
        PRIMARY KEY (message_id, ordinal));
    CREATE TABLE instruction_entry (session_id TEXT NOT NULL, key TEXT NOT NULL,
        value TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
        PRIMARY KEY (session_id, key));";

/// Rows of the newer generation: a session, two messages, two parts of the first
/// and an instruction.
const V2_ROWS: &str = r#"
    INSERT INTO session_v2 VALUES ('ses_1', '/work/a', '{"title": "one"}',
        1767323045000, 1767323045500);
    INSERT INTO session_message VALUES ('msg_1', 'ses_1', 'user', 1, '{"text":"hello"}',
        1767323046000, 1767323046500);
    INSERT INTO session_message VALUES ('msg_2', 'ses_1', 'assistant', 2, '{"text":"hi"}',
        1767323047000, 1767323047500);
    INSERT INTO session_part VALUES ('msg_1', 0, 'ses_1', 'text', '{"t":"a"}',
        1767323046100, 1767323046600);
    INSERT INTO session_part VALUES ('msg_1', 1, 'ses_1', 'text', '{"t":"b"}',
        1767323046200, 1767323046700);
    INSERT INTO instruction_entry VALUES ('ses_1', 'rules', '["be brief"]',
        1767323048000, 1767323048500);"#;

/// The tables of the older generation, after its first published migration.
const V1_SCHEMA: &str = "
    CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, data TEXT NOT NULL,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL,
        data TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);";

/// Rows of the older generation: a session, a message and a part.
const V1_ROWS: &str = r#"
    INSERT INTO session VALUES ('ses_old', '/work/old', 1767323000000, 1767323000500);
    INSERT INTO message VALUES ('m_old', 'ses_old', '{"role":"user"}',
        1767323001000, 1767323001500);
    INSERT INTO part VALUES ('p_old', 'm_old', 'ses_old', '{"n":1}',
        1767323001100, 1767323001600);"#;

/// The entries of `V2_ROWS` under a profile.
fn v2_entries(profile: &str) -> Vec<Entry> {
    let place = |stream: &'static str, slot: &'static str| ("ses_1", stream, slot);
    sorted(vec![
        expected(
            profile,
            place("v2:session", r#"v2:session:["ses_1"]"#),
            0,
            raw_row(
                "session_v2",
                &[
                    ("directory", r#""/work/a""#),
                    ("id", r#""ses_1""#),
                    ("metadata", r#"{"title": "one"}"#),
                    ("time_created", "1767323045000"),
                    ("time_updated", "1767323045500"),
                ],
            ),
            (1_767_323_045_000, 1_767_323_045_500),
        ),
        expected(
            profile,
            place("v2:message", r#"v2:message:["msg_1"]"#),
            4_294_967_296,
            raw_row(
                "session_message",
                &[
                    ("data", r#"{"text":"hello"}"#),
                    ("id", r#""msg_1""#),
                    ("seq", "1"),
                    ("session_id", r#""ses_1""#),
                    ("time_created", "1767323046000"),
                    ("time_updated", "1767323046500"),
                    ("type", r#""user""#),
                ],
            ),
            (1_767_323_046_000, 1_767_323_046_500),
        ),
        expected(
            profile,
            place("v2:message", r#"v2:message:["msg_2"]"#),
            8_589_934_592,
            raw_row(
                "session_message",
                &[
                    ("data", r#"{"text":"hi"}"#),
                    ("id", r#""msg_2""#),
                    ("seq", "2"),
                    ("session_id", r#""ses_1""#),
                    ("time_created", "1767323047000"),
                    ("time_updated", "1767323047500"),
                    ("type", r#""assistant""#),
                ],
            ),
            (1_767_323_047_000, 1_767_323_047_500),
        ),
        expected(
            profile,
            place("v2:part", r#"v2:part:["msg_1",0]"#),
            4_294_967_297,
            raw_row(
                "session_part",
                &[
                    ("data", r#"{"t":"a"}"#),
                    ("message_id", r#""msg_1""#),
                    ("ordinal", "0"),
                    ("session_id", r#""ses_1""#),
                    ("time_created", "1767323046100"),
                    ("time_updated", "1767323046600"),
                    ("type", r#""text""#),
                ],
            ),
            (1_767_323_046_100, 1_767_323_046_600),
        ),
        expected(
            profile,
            place("v2:part", r#"v2:part:["msg_1",1]"#),
            4_294_967_298,
            raw_row(
                "session_part",
                &[
                    ("data", r#"{"t":"b"}"#),
                    ("message_id", r#""msg_1""#),
                    ("ordinal", "1"),
                    ("session_id", r#""ses_1""#),
                    ("time_created", "1767323046200"),
                    ("time_updated", "1767323046700"),
                    ("type", r#""text""#),
                ],
            ),
            (1_767_323_046_200, 1_767_323_046_700),
        ),
        expected(
            profile,
            place("v2:instruction", r#"v2:instruction:["ses_1","rules"]"#),
            0,
            raw_row(
                "instruction_entry",
                &[
                    ("key", r#""rules""#),
                    ("session_id", r#""ses_1""#),
                    ("time_created", "1767323048000"),
                    ("time_updated", "1767323048500"),
                    ("value", r#"["be brief"]"#),
                ],
            ),
            (1_767_323_048_000, 1_767_323_048_500),
        ),
    ])
}

/// The entries of `V1_ROWS` under a profile.
fn v1_entries(profile: &str) -> Vec<Entry> {
    let place = |stream: &'static str, slot: &'static str| ("ses_old", stream, slot);
    sorted(vec![
        expected(
            profile,
            place("v1:session", r#"v1:session:["ses_old"]"#),
            0,
            raw_row(
                "session",
                &[
                    ("directory", r#""/work/old""#),
                    ("id", r#""ses_old""#),
                    ("time_created", "1767323000000"),
                    ("time_updated", "1767323000500"),
                ],
            ),
            (1_767_323_000_000, 1_767_323_000_500),
        ),
        expected(
            profile,
            place("v1:message", r#"v1:message:["m_old"]"#),
            3_534_646_002_000,
            raw_row(
                "message",
                &[
                    ("data", r#"{"role":"user"}"#),
                    ("id", r#""m_old""#),
                    ("session_id", r#""ses_old""#),
                    ("time_created", "1767323001000"),
                    ("time_updated", "1767323001500"),
                ],
            ),
            (1_767_323_001_000, 1_767_323_001_500),
        ),
        expected(
            profile,
            place("v1:part", r#"v1:part:["p_old"]"#),
            3_534_646_002_001,
            raw_row(
                "part",
                &[
                    ("data", r#"{"n":1}"#),
                    ("id", r#""p_old""#),
                    ("message_id", r#""m_old""#),
                    ("session_id", r#""ses_old""#),
                    ("time_created", "1767323001100"),
                    ("time_updated", "1767323001600"),
                ],
            ),
            (1_767_323_001_100, 1_767_323_001_600),
        ),
    ])
}

/// Puts a connection in WAL mode.
fn wal_mode(conn: &Connection) {
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .expect("the journal mode is set");
    assert_eq!(mode, "wal");
}

/// Closes a connection, which for the last one of a WAL database checkpoints it
/// and removes its `-wal` and `-shm`.
fn close(conn: Connection) {
    conn.close()
        .map_err(|(_, error)| error)
        .expect("the connection closes");
}

/// A WAL database with these statements run, and closed.
fn create_closed(path: &Path, statements: &[&str]) {
    let conn = Connection::open(path).expect("the database is made");
    wal_mode(&conn);
    for statement in statements {
        conn.execute_batch(statement).expect("the statements run");
    }
    close(conn);
}

/// A database of the newer generation with its rows, closed.
fn create_v2(dir: &Path) -> PathBuf {
    let path = dir.join("opencode.db");
    create_closed(&path, &[V2_SCHEMA, V2_ROWS]);
    path
}

/// `<path>` and a suffix, as one name.
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// A database whose writer is still open, with its tables created in one
/// transaction and its rows inserted in a later one, so that the writer has set
/// a read mark and the rows are only in the `-wal`.
struct Live {
    writer: Connection,
    db: PathBuf,
}

fn live_writer(dir: &Path) -> Live {
    fs::create_dir_all(dir).expect("the directory is made");
    let db = dir.join("opencode.db");
    let writer = Connection::open(&db).expect("the database is made");
    wal_mode(&writer);
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .expect("automatic checkpoints are off");
    writer
        .execute_batch(&format!("BEGIN; {V2_SCHEMA} COMMIT;"))
        .expect("the tables are created");
    writer
        .execute_batch(&format!("BEGIN; {V2_ROWS} COMMIT;"))
        .expect("the rows are inserted");
    let wal = fs::metadata(sidecar(&db, "-wal")).expect("the `-wal` is there");
    assert!(wal.len() > 0, "the rows are only in the `-wal`");
    Live { writer, db }
}

/// Copies the three files of a database under another name in a directory.
fn copy_trio(from: &Path, to_dir: &Path, name: &str) -> PathBuf {
    fs::create_dir_all(to_dir).expect("the directory is made");
    let to = to_dir.join(name);
    for suffix in ["", "-wal", "-shm"] {
        fs::copy(sidecar(from, suffix), sidecar(&to, suffix)).expect("the file is copied");
    }
    to
}

/// The name and bytes of every file of a directory.
fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("the directory is listed") {
        let entry = entry.expect("an entry");
        let name = entry.file_name().into_string().expect("a name");
        found.insert(name, fs::read(entry.path()).expect("the file is read"));
    }
    found
}

fn names_of(files: &BTreeMap<String, Vec<u8>>) -> Vec<&str> {
    files.keys().map(String::as_str).collect()
}

/// The `--db` value of a profile and a path.
fn db_arg(profile: &str, path: &Path) -> String {
    format!("{profile}={}", text(path))
}

// The cases.

#[test]
fn a_database_of_the_newer_generation_is_stored_row_by_row() {
    let setup = setup("opencode_newer_generation");
    let db = create_v2(&setup.db_dir("new"));

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    // read, entries, stored, already stored, skipped, unread times
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 0, 0]);
    assert_eq!(setup.stored(), v2_entries("work"));
    setup.assert_the_hosts_are_the_machines();
}

#[test]
fn a_database_of_the_older_generation_is_stored_row_by_row() {
    let setup = setup("opencode_older_generation");
    let dir = setup.db_dir("old");
    let db = dir.join("opencode.db");
    create_closed(&db, &[V1_SCHEMA, V1_ROWS]);

    let finished = setup.collect(&[db_arg("old", &db)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 3, 3, 0, 0, 0]);
    assert_eq!(setup.stored(), v1_entries("old"));
}

#[test]
fn a_database_that_holds_both_generations_is_read_for_both_in_one_session() {
    let setup = setup("opencode_both_generations");
    let dir = setup.db_dir("both");
    let db = dir.join("opencode.db");
    // The session the harness moved keeps its identifier: one session, rows in
    // the streams of both generations.
    create_closed(
        &db,
        &[
            V1_SCHEMA,
            V1_ROWS,
            V2_SCHEMA,
            "INSERT INTO session_v2 VALUES ('ses_old', '/work/old', NULL, 1767323050000, 1767323050500);
             INSERT INTO session_message VALUES ('msg_new', 'ses_old', 'user', 1, '{}',
                 1767323051000, 1767323051500);",
        ],
    );

    let finished = setup.collect(&[db_arg("both", &db)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 5, 5, 0, 0, 0]);
    let stored = setup.stored();
    assert!(stored.iter().all(|entry| entry.session == "ses_old"));
    let streams: Vec<&str> = stored.iter().map(|entry| entry.stream.as_str()).collect();
    assert_eq!(
        streams,
        [
            "v1:message",
            "v1:part",
            "v1:session",
            "v2:message",
            "v2:session"
        ]
    );
    // The older generation's entries are what its own database gives.
    let older: Vec<Entry> = stored
        .into_iter()
        .filter(|entry| entry.stream.starts_with("v1:"))
        .collect();
    assert_eq!(older, v1_entries("both"));
}

#[test]
fn an_immutable_read_leaves_the_directory_as_it_was() {
    let setup = setup("opencode_immutable_read");
    let dir = setup.db_dir("closed");
    let db = create_v2(&dir);
    let before = files_of(&dir);
    // The last connection removed the `-wal` and the `-shm`.
    assert_eq!(names_of(&before), ["opencode.db"]);

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 0, 0]);
    assert_eq!(files_of(&dir), before);
}

#[test]
fn rows_only_in_the_wal_of_a_live_writer_are_read_and_no_file_changes() {
    let setup = setup("opencode_live_writer");
    let dir = setup.db_dir("live");
    let live = live_writer(&dir);
    let before = files_of(&dir);
    assert_eq!(
        names_of(&before),
        ["opencode.db", "opencode.db-shm", "opencode.db-wal"]
    );

    let finished = setup.collect(&[db_arg("live", &live.db)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 0, 0]);
    assert_eq!(setup.stored(), v2_entries("live"));
    assert_eq!(files_of(&dir), before);
    drop(live.writer);
}

#[test]
fn a_wal_that_began_empty_with_one_commit_is_read_and_nothing_changes() {
    let setup = setup("opencode_one_commit");
    let dir = setup.db_dir("fresh");
    let db = dir.join("opencode.db");
    let writer = Connection::open(&db).expect("the database is made");
    wal_mode(&writer);
    // One transaction and nothing after it: the log began empty, and the only
    // read mark is the one the writer set before it wrote its first frames.
    // This rests on the order of the writer's statements, not on timing.
    writer
        .execute_batch(&format!("BEGIN; {V2_SCHEMA} {V2_ROWS} COMMIT;"))
        .expect("the database is written");
    let before = files_of(&dir);
    assert_eq!(
        names_of(&before),
        ["opencode.db", "opencode.db-shm", "opencode.db-wal"]
    );

    let finished = setup.collect(&[db_arg("fresh", &db)]);
    assert_eq!(
        finished.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        finished.stdout,
        finished.stderr
    );
    assert_eq!(
        counts(&summary_of(&finished)),
        [1, 6, 6, 0, 0, 0],
        "stderr: {}",
        finished.stderr
    );
    assert_eq!(setup.stored(), v2_entries("fresh"));
    assert_eq!(files_of(&dir), before);
    drop(writer);
}

#[test]
fn copies_of_the_three_files_of_a_live_database_are_read_and_not_changed() {
    let setup = setup("opencode_copied_files");
    let live = live_writer(&setup.db_dir("origin"));
    // No process has the copies open, as after a harness that stopped without
    // cleaning up.
    let copy_dir = setup.db_dir("copy");
    let copy = copy_trio(&live.db, &copy_dir, "copy.db");
    let before = files_of(&copy_dir);
    assert_eq!(names_of(&before), ["copy.db", "copy.db-shm", "copy.db-wal"]);

    let finished = setup.collect(&[text(&copy).to_owned()]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 0, 0]);
    // The profile is the file's name without its extension.
    assert_eq!(setup.stored(), v2_entries("copy"));
    assert_eq!(files_of(&copy_dir), before);
    drop(live.writer);
}

/// A closed database with a `-wal` of these bytes and no `-shm`, read.
fn a_wal_with_no_shm_is_skipped(name: &str, wal: impl FnOnce(&Setup, &Path) -> Vec<u8>) {
    let setup = setup(name);
    let dir = setup.db_dir("db");
    let db = create_v2(&dir);
    let bytes = wal(&setup, &db);
    fs::write(sidecar(&db, "-wal"), bytes).expect("the `-wal` is written");
    let before = files_of(&dir);
    assert_eq!(names_of(&before), ["opencode.db", "opencode.db-wal"]);

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert!(
        finished.stderr.contains("start OpenCode once"),
        "{}",
        finished.stderr
    );
    assert_eq!(setup.stored(), Vec::new());
    // No `-shm` was created, and nothing else changed.
    assert_eq!(files_of(&dir), before);
}

#[test]
fn an_empty_wal_with_no_shm_is_skipped_and_no_shm_is_created() {
    a_wal_with_no_shm_is_skipped("opencode_empty_wal_no_shm", |_, _| Vec::new());
}

#[test]
fn a_wal_that_holds_frames_with_no_shm_is_skipped_and_no_shm_is_created() {
    a_wal_with_no_shm_is_skipped("opencode_wal_frames_no_shm", |setup, _| {
        // The `-wal` of a live database, as the files are after a harness lost
        // its `-shm`.
        let live = live_writer(&setup.db_dir("origin"));
        let bytes = fs::read(sidecar(&live.db, "-wal")).expect("the `-wal` is read");
        assert!(!bytes.is_empty());
        drop(live.writer);
        bytes
    });
}

#[test]
fn a_file_of_zero_bytes_with_a_wal_is_skipped_and_the_wal_is_left() {
    let setup = setup("opencode_zero_bytes");
    let dir = setup.db_dir("zero");
    let db = dir.join("opencode.db");
    fs::write(&db, b"").expect("the file is written");
    fs::write(sidecar(&db, "-wal"), b"a stale wal").expect("the `-wal` is written");
    let before = files_of(&dir);

    let finished = setup.collect(&[db_arg("zero", &db)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    // SQLite would have deleted the `-wal` of a file of 0 pages.
    assert_eq!(files_of(&dir), before);
    assert_eq!(
        fs::read(sidecar(&db, "-wal")).expect("the `-wal` is still there"),
        b"a stale wal"
    );
}

#[test]
fn a_directory_given_as_a_database_is_skipped() {
    let setup = setup("opencode_directory_as_database");
    let dir = setup.db_dir("adir");

    let finished = setup.collect(&[db_arg("dir", &dir)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert_eq!(setup.stored(), Vec::new());
}

#[test]
fn a_file_that_is_not_a_database_is_skipped() {
    let setup = setup("opencode_not_a_database");
    let dir = setup.db_dir("text");
    let path = dir.join("notes.db");
    fs::write(&path, "just words ".repeat(40)).expect("the file is written");
    let before = files_of(&dir);

    let finished = setup.collect(&[db_arg("notes", &path)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert_eq!(files_of(&dir), before);
}

#[test]
fn a_journal_beside_a_database_is_skipped_and_nothing_is_created() {
    let setup = setup("opencode_journal");
    let dir = setup.db_dir("journal");
    let db = create_v2(&dir);
    fs::write(sidecar(&db, "-journal"), b"a rollback in progress").expect("the file is written");
    let before = files_of(&dir);

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert_eq!(setup.stored(), Vec::new());
    assert_eq!(files_of(&dir), before);
}

#[test]
fn header_bytes_that_name_neither_journal_mode_are_skipped_and_nothing_is_created() {
    let setup = setup("opencode_unknown_journal_mode");
    let dir = setup.db_dir("mode");
    let db = create_v2(&dir);
    let mut bytes = fs::read(&db).expect("the database is read");
    assert_eq!((bytes[18], bytes[19]), (2, 2), "a WAL database");
    bytes[18] = 3;
    bytes[19] = 3;
    fs::write(&db, bytes).expect("the database is written");
    let before = files_of(&dir);

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert_eq!(setup.stored(), Vec::new());
    assert_eq!(files_of(&dir), before);
}

#[test]
fn a_wal_beside_a_rollback_journal_header_with_no_shm_is_skipped_and_nothing_is_created() {
    let setup = setup("opencode_rollback_header_with_wal");
    let dir = setup.db_dir("rollback");
    let db = create_v2(&dir);
    let mut bytes = fs::read(&db).expect("the database is read");
    bytes[18] = 1;
    bytes[19] = 1;
    fs::write(&db, bytes).expect("the database is written");
    fs::write(sidecar(&db, "-wal"), b"").expect("the `-wal` is written");
    let before = files_of(&dir);
    assert_eq!(names_of(&before), ["opencode.db", "opencode.db-wal"]);

    let finished = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [0, 0, 0, 0, 1, 0]);
    assert_eq!(setup.stored(), Vec::new());
    // No `-shm` was created, and nothing else changed.
    assert_eq!(files_of(&dir), before);
}

#[cfg(target_os = "linux")]
#[test]
fn files_and_a_directory_that_cannot_be_written_are_read_and_nothing_is_created() {
    let setup = setup("opencode_read_only_directory");
    let live = live_writer(&setup.db_dir("origin"));
    let ro = setup.db_dir("ro");
    // Whatever happens below, the modes are given back.
    let _unlock = Unlock(ro.clone());
    let copy = copy_trio(&live.db, &ro, "ro.db");
    for suffix in ["", "-wal", "-shm"] {
        fs::set_permissions(sidecar(&copy, suffix), fs::Permissions::from_mode(0o444))
            .expect("the mode is set");
    }
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).expect("the mode is set");
    let probe = ro.join("probe");
    if fs::File::create(&probe).is_ok() {
        // A user that permissions do not bind: the situation cannot be made.
        let _ = fs::remove_file(&probe);
        eprintln!("the user can write a read-only directory: nothing is asserted");
        return;
    }
    let before = files_of(&ro);

    let finished = setup.collect(&[text(&copy).to_owned()]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 0, 0]);
    assert_eq!(setup.stored(), v2_entries("ro"));
    assert_eq!(files_of(&ro), before);
    drop(live.writer);
}

#[test]
fn a_row_updated_between_two_runs_is_a_new_entry_in_the_same_slot() {
    let setup = setup("opencode_updated_row");
    let dir = setup.db_dir("updated");
    let db = create_v2(&dir);

    let first = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(counts(&summary_of(&first)), [1, 6, 6, 0, 0, 0]);
    let held = v2_entries("work");
    assert_eq!(setup.stored(), held);

    let conn = Connection::open(&db).expect("the database is opened");
    conn.execute_batch(
        r#"UPDATE session_message SET data = '{"text":"edited"}', time_updated = 1767323099000
           WHERE id = 'msg_1';"#,
    )
    .expect("the row is updated");
    close(conn);

    let second = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    // One new entry; the five rows that did not change are already stored.
    assert_eq!(counts(&summary_of(&second)), [1, 6, 1, 5, 0, 0]);
    let edited = expected(
        "work",
        ("ses_1", "v2:message", r#"v2:message:["msg_1"]"#),
        4_294_967_296,
        raw_row(
            "session_message",
            &[
                ("data", r#"{"text":"edited"}"#),
                ("id", r#""msg_1""#),
                ("seq", "1"),
                ("session_id", r#""ses_1""#),
                ("time_created", "1767323046000"),
                ("time_updated", "1767323099000"),
                ("type", r#""user""#),
            ],
        ),
        (1_767_323_046_000, 1_767_323_099_000),
    );
    // The store holds both versions of the row, in one slot.
    let mut both = v2_entries("work");
    both.push(edited);
    assert_eq!(setup.stored(), sorted(both));
}

#[test]
fn two_databases_are_read_under_their_profiles_and_a_row_in_both_is_stored_once() {
    let setup = setup("opencode_two_profiles");
    let alpha = setup.db_dir("alpha").join("opencode.db");
    let beta = setup.db_dir("beta").join("opencode.db");
    let message = "INSERT INTO session_message VALUES ('msg_1', 'ses_1', 'user', 1, '{}',
        1767323046000, 1767323046500);";
    create_closed(
        &alpha,
        &[
            V2_SCHEMA,
            "INSERT INTO session_v2 VALUES ('ses_1', '/a', NULL, 1767323045000, 1767323045500);",
            message,
        ],
    );
    create_closed(
        &beta,
        &[
            V2_SCHEMA,
            "INSERT INTO session_v2 VALUES ('ses_2', '/b', NULL, 1767323055000, 1767323055500);",
            message,
        ],
    );

    let finished = setup.collect(&[db_arg("alpha", &alpha), db_arg("beta", &beta)]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    // Two databases, four entries sent, the shared message stored once.
    assert_eq!(counts(&summary_of(&finished)), [2, 4, 3, 1, 0, 0]);
    let found: Vec<(String, String, Option<String>)> = setup
        .stored()
        .into_iter()
        .map(|entry| (entry.session, entry.slot, entry.profile))
        .collect();
    assert_eq!(
        found,
        [
            (
                "ses_1".to_owned(),
                r#"v2:message:["msg_1"]"#.to_owned(),
                Some("alpha".to_owned())
            ),
            (
                "ses_1".to_owned(),
                r#"v2:session:["ses_1"]"#.to_owned(),
                Some("alpha".to_owned())
            ),
            (
                "ses_2".to_owned(),
                r#"v2:session:["ses_2"]"#.to_owned(),
                Some("beta".to_owned())
            ),
        ]
    );
}

#[test]
fn a_second_run_over_an_unchanged_database_stores_nothing() {
    let setup = setup("opencode_second_run");
    let db = create_v2(&setup.db_dir("again"));

    let first = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    assert_eq!(counts(&summary_of(&first)), [1, 6, 6, 0, 0, 0]);

    let second = setup.collect(&[db_arg("work", &db)]);
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    assert_eq!(counts(&summary_of(&second)), [1, 6, 0, 6, 0, 0]);
    assert_eq!(setup.stored(), v2_entries("work"));
}

#[test]
fn a_missing_database_beside_a_good_one_is_skipped_and_nothing_is_created_for_it() {
    let setup = setup("opencode_missing_database");
    let dir = setup.db_dir("both");
    let good = create_v2(&dir);
    let missing = dir.join("nowhere.db");

    let finished = setup.collect(&[db_arg("gone", &missing), db_arg("good", &good)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    // The summary is printed all the same: one database read, one skipped.
    assert_eq!(counts(&summary_of(&finished)), [1, 6, 6, 0, 1, 0]);
    assert_eq!(setup.stored(), v2_entries("good"));
    assert_eq!(names_of(&files_of(&dir)), ["opencode.db"]);
}

#[test]
fn a_malformed_db_value_is_a_usage_error_and_nothing_is_read() {
    let setup = setup("opencode_malformed_db");
    let db = create_v2(&setup.db_dir("fine"));

    for bad in ["bad name=/x/opencode.db", "=/x/opencode.db", "p="] {
        let finished = setup.collect(&[db_arg("good", &db), bad.to_owned()]);
        assert_eq!(finished.code, Some(2), "{bad}: {}", finished.stderr);
        assert!(finished.stdout.is_empty(), "{}", finished.stdout);
    }
    assert_eq!(setup.stored(), Vec::new());
}

#[test]
fn two_databases_of_one_profile_fail_before_anything_is_read() {
    let setup = setup("opencode_duplicate_profile");
    let one = create_v2(&setup.db_dir("one"));
    let two = create_v2(&setup.db_dir("two"));

    let finished = setup.collect(&[db_arg("same", &one), db_arg("same", &two)]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert!(finished.stdout.is_empty(), "{}", finished.stdout);
    assert_eq!(setup.stored(), Vec::new());
}
