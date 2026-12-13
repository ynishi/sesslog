//! The selection of the collect commands (`--include`, `--exclude`) and their
//! dry run (`--dry-run`), run as the binary against a service started in the
//! test process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. The
//! directory a collector reads is always named with `--dir` or `--db`, so no
//! case reads a variable or a home directory of the machine. Standard input is
//! piped and closed at once, so it is never a terminal and the binary never
//! prompts; the passphrase comes from a file in the directory. The service is
//! `support::Service`, on a port the system gives, and the command's API key is
//! a token of the scope `ingest` alone; the test reads back with a second token
//! of the scope `read` and opens what it finds with the keyring `sesslog key
//! init` made.
//!
//! The Claude Code and Antigravity CLI transcripts are files the test writes
//! from text written in it, in project directories and conversations with made-up
//! names; the OpenCode databases are built by the test with `rusqlite`: no real
//! session log, project name or database is read or copied. A dry run is run
//! twice, fully configured (and then the service holds nothing) and with nothing
//! configured (and then it prints the same document). A case reads no other
//! case's directory, and none checks log output beyond the lines DEC-23 defines.
//! Every run has a time limit, so a command that waits fails the case.

#![cfg(unix)]

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{Value, json};
use sesslog::app::{RangeFilter, Store};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::crypto::{Keyring, Passphrase};
use sesslog::domain::VaultId;
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::Service;

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

const PASSPHRASE: &str = "correct horse battery staple";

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

/// An entry as the test sees it once opened with the keyring.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    session: String,
    stream: String,
    slot: String,
    seq: i64,
    raw: String,
    profile: Option<String>,
}

/// Lines as the text of a file that ends with a line break.
fn lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// The bytes the entries of these lines are: the lines without their breaks.
fn size(lines: &[&str]) -> usize {
    lines.iter().map(|line| line.len()).sum()
}

/// Everything a case needs: a keyring made by the binary, a service, the
/// command's key (the scope `ingest` alone) in a file, a store that reads, and
/// the directory a collector is pointed at.
struct Setup {
    dir: PathBuf,
    source: PathBuf,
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

    let source = dir.join("source");
    fs::create_dir_all(&source).expect("the source directory is made");
    Setup {
        dir,
        source,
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
    /// Runs `sesslog collect <collector> <specific> --passphrase-file <file>
    /// <extra>`. Configured, it has the store URL of the service, the API key
    /// file, the key file and the passphrase file a run takes; not configured,
    /// it has none of them: no store URL, no API key, a key file variable
    /// naming no file and a passphrase file that is not there.
    fn command(
        &self,
        collector: &str,
        specific: &[&str],
        extra: &[&str],
        configured: bool,
    ) -> Finished {
        let no_pass = self.dir.join("no-such-passphrase");
        let no_key = self.dir.join("no-such-keyring");
        let mut args = vec!["collect", collector];
        args.extend_from_slice(specific);
        args.push("--passphrase-file");
        let pass: &Path = if configured { &self.pass } else { &no_pass };
        args.push(text(pass));
        args.extend_from_slice(extra);
        let variables: Vec<(&str, &str)> = if configured {
            vec![
                ("SESSLOG_KEY_FILE", text(&self.key_file)),
                ("SESSLOG_STORE_URL", self.service.url()),
                ("SESSLOG_API_KEY_FILE", text(&self.token_file)),
            ]
        } else {
            vec![("SESSLOG_KEY_FILE", text(&no_key))]
        };
        run(&self.dir, &args, &variables)
    }

    /// A real run, fully configured.
    fn collect(&self, collector: &str, specific: &[&str], extra: &[&str]) -> Finished {
        self.command(collector, specific, extra, true)
    }

    /// A dry run: `--dry-run` is added to the flags.
    fn dry(
        &self,
        collector: &str,
        specific: &[&str],
        extra: &[&str],
        configured: bool,
    ) -> Finished {
        let mut all = extra.to_vec();
        all.push("--dry-run");
        self.command(collector, specific, &all, configured)
    }

    /// A dry run twice, fully configured and then with nothing configured: both
    /// exit 0 and print the same document, and the service holds after the
    /// first what it held before, so a dry run sends nothing even when it
    /// could. Returns the document.
    fn dry_both(&self, collector: &str, specific: &[&str], extra: &[&str]) -> Value {
        let before = self.stored();
        let configured = self.dry(collector, specific, extra, true);
        assert_eq!(configured.code, Some(0), "{}", configured.stderr);
        let document = summary_of(&configured);
        assert_eq!(document["dry_run"], true);
        assert_eq!(self.stored(), before, "a dry run sends nothing");

        let bare = self.dry(collector, specific, extra, false);
        assert_eq!(bare.code, Some(0), "{}", bare.stderr);
        assert_eq!(
            summary_of(&bare),
            document,
            "a dry run reads none of the store, the key or the passphrase"
        );
        document
    }

    /// Writes a file below the source directory, with its parent directories.
    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.source.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("the parents are made");
        fs::write(&path, content).expect("the file is written");
        path
    }

    /// Every entry of the vault, opened, ordered by session, stream, sequence,
    /// slot and raw bytes.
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
                found.push(Entry {
                    session: opened.header.session.as_str().to_owned(),
                    stream: opened.header.stream.as_str().to_owned(),
                    slot: opened.header.slot.as_str().to_owned(),
                    seq: opened.seq.get(),
                    raw: String::from_utf8(opened.raw).expect("the raw bytes are UTF-8"),
                    profile: opened.header.profile,
                });
            }
            after = page.next();
            if after.is_none() {
                break;
            }
        }
        found.sort_by(|a, b| {
            (&a.session, &a.stream, a.seq, &a.slot, &a.raw)
                .cmp(&(&b.session, &b.stream, b.seq, &b.slot, &b.raw))
        });
        found
    }

    /// The raw bytes of every entry of the vault, sorted.
    fn stored_raws(&self) -> Vec<String> {
        let mut raws: Vec<String> = self.stored().into_iter().map(|entry| entry.raw).collect();
        raws.sort();
        raws
    }

    /// The sessions of the entries of the vault.
    fn stored_sessions(&self) -> BTreeSet<String> {
        self.stored()
            .into_iter()
            .map(|entry| entry.session)
            .collect()
    }
}

/// These lines, owned and sorted: what `stored_raws` is expected to be.
fn want(lines: &[&str]) -> Vec<String> {
    let mut lines: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    lines.sort();
    lines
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
fn counts(summary: &Value, source: &str) -> [u64; 6] {
    assert_eq!(summary["source"], source);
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

/// The text of a list of a document.
fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a list")
        .iter()
        .map(|item| item.as_str().expect("a text").to_owned())
        .collect()
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

/// The last line a run wrote on standard error, without the `sesslog: ` the
/// binary puts before a failure.
fn last_line(finished: &Finished) -> &str {
    let line = finished
        .stderr
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("a line on standard error");
    line.strip_prefix("sesslog: ")
        .expect("the last line is a failure of the binary")
}

// Claude Code.

const PROJ_A: &str = "-home-a-proj";
const PROJ_B: &str = "-home-b-site";

/// Made-up lines of transcripts: two sessions and a subagent of the project A,
/// one session of the project B.
const A1: &str = r#"{"type":"user","n":"a1"}"#;
const A2: &str = r#"{"type":"assistant","n":"a2"}"#;
const A3: &str = r#"{"type":"user","n":"a3"}"#;
const A4: &str = r#"{"type":"assistant","n":"a4"}"#;
const B1: &str = r#"{"type":"user","n":"b1"}"#;

const CLAUDE: &str = "claude-code";

/// A case over two projects: the project A with the sessions `s1` (two lines and
/// a subagent's transcript) and `s2` (one line), the project B with the session
/// `s3` (one line).
fn claude_setup(name: &str) -> Setup {
    let setup = setup(name);
    setup.write(&format!("{PROJ_A}/s1.jsonl"), lines(&[A1, A2]).as_bytes());
    setup.write(
        &format!("{PROJ_A}/s1/subagents/agent-x.jsonl"),
        lines(&[A4]).as_bytes(),
    );
    setup.write(&format!("{PROJ_A}/s2.jsonl"), lines(&[A3]).as_bytes());
    setup.write(&format!("{PROJ_B}/s3.jsonl"), lines(&[B1]).as_bytes());
    setup
}

impl Setup {
    /// `sesslog collect claude-code --dir <source>` with these flags, run.
    fn claude(&self, extra: &[&str]) -> Finished {
        self.collect(CLAUDE, &["--dir", text(&self.source)], extra)
    }

    /// The same, as a dry run.
    fn claude_dry(&self, extra: &[&str], configured: bool) -> Finished {
        self.dry(CLAUDE, &["--dir", text(&self.source)], extra, configured)
    }

    /// The same, as a dry run twice.
    fn claude_dry_both(&self, extra: &[&str]) -> Value {
        self.dry_both(CLAUDE, &["--dir", text(&self.source)], extra)
    }
}

#[test]
fn claude_code_include_of_a_project_stores_its_sessions_and_its_subagent_and_a_full_run_stores_the_rest()
 {
    let setup = claude_setup("selection_claude_include_project");

    let first = setup.claude(&["--include=-home-a-proj"]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let summary = summary_of(&first);
    // read, entries, stored, already stored, skipped, unread times
    assert_eq!(counts(&summary, CLAUDE), [3, 4, 4, 0, 0, 0]);
    assert_eq!(strings(&summary["filter"]["include"]), owned(&[PROJ_A]));
    assert_eq!(strings(&summary["filter"]["exclude"]), Vec::<String>::new());
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        Vec::<String>::new()
    );
    assert_eq!(
        strings(&summary["unmatched"]["exclude"]),
        Vec::<String>::new()
    );
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4]));
    // The subagent's transcript is the session of its directory.
    let subagent: Vec<Entry> = setup
        .stored()
        .into_iter()
        .filter(|entry| entry.raw == A4)
        .collect();
    assert_eq!(subagent.len(), 1);
    assert_eq!(subagent[0].session, "s1");
    assert_eq!(subagent[0].stream, "subagent:x");
    let before = setup.stored();

    // A full run after it stores only the rest, and answers the first run's
    // entries `already_stored`: the filter changed no identity.
    let full = setup.claude(&[]);
    assert_eq!(full.code, Some(0), "{}", full.stderr);
    let summary = summary_of(&full);
    assert_eq!(counts(&summary, CLAUDE), [4, 5, 1, 4, 0, 0]);
    assert_eq!(strings(&summary["filter"]["include"]), Vec::<String>::new());
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4, B1]));
    // What the first run stored is what it was.
    let after: Vec<Entry> = setup
        .stored()
        .into_iter()
        .filter(|entry| entry.raw != B1)
        .collect();
    assert_eq!(after, before);
}

#[test]
fn claude_code_include_of_a_session_in_any_project_stores_only_that_session() {
    let setup = claude_setup("selection_claude_include_session_anywhere");

    let finished = setup.claude(&["--include=*/s2"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [1, 1, 1, 0, 0, 0]);
    assert_eq!(strings(&summary["filter"]["include"]), owned(&["*/s2"]));
    assert_eq!(setup.stored_raws(), want(&[A3]));
}

/// A project included and one of its sessions excluded, the flags given in this
/// order: the project's other session only.
fn claude_include_and_exclude(name: &str, flags: &[&str]) {
    let setup = claude_setup(name);

    let finished = setup.claude(flags);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [1, 1, 1, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        Vec::<String>::new()
    );
    assert_eq!(
        strings(&summary["unmatched"]["exclude"]),
        Vec::<String>::new()
    );
    // The excluded session's subagent is left out with it.
    assert_eq!(setup.stored_raws(), want(&[A3]));
}

#[test]
fn claude_code_include_of_a_project_and_exclude_of_a_session_stores_the_other_session() {
    claude_include_and_exclude(
        "selection_claude_include_then_exclude",
        &["--include=-home-a-proj", "--exclude=-home-a-proj/s1"],
    );
}

#[test]
fn claude_code_the_order_of_include_and_exclude_changes_nothing() {
    claude_include_and_exclude(
        "selection_claude_exclude_then_include",
        &["--exclude=-home-a-proj/s1", "--include=-home-a-proj"],
    );
}

#[test]
fn claude_code_an_include_that_matches_nothing_fails_after_the_rest_is_stored() {
    let setup = claude_setup("selection_claude_include_matches_nothing");

    let finished = setup.claude(&["--include=-home-a-proj", "--include=-home-nowhere"]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [3, 4, 4, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        owned(&["-home-nowhere"])
    );
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4]));
    assert_eq!(
        last_line(&finished),
        "the filter matched nothing for --include -home-nowhere; everything else was sent",
        "{}",
        finished.stderr
    );
}

#[test]
fn claude_code_an_exclude_that_matches_nothing_is_a_notice_and_does_not_fail() {
    let setup = claude_setup("selection_claude_exclude_matches_nothing");

    let finished = setup.claude(&["--exclude=-home-nowhere"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [4, 5, 5, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["exclude"]),
        owned(&["-home-nowhere"])
    );
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        Vec::<String>::new()
    );
    assert!(
        finished
            .stderr
            .contains("--exclude -home-nowhere: left out nothing in this run"),
        "{}",
        finished.stderr
    );
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4, B1]));
}

#[test]
fn claude_code_an_exclude_of_a_session_of_a_project_the_include_left_out_is_a_notice() {
    let setup = claude_setup("selection_claude_exclude_of_a_left_out_project");

    let finished = setup.claude(&["--include=-home-b-site", "--exclude=-home-a-proj/s1"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [1, 1, 1, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["exclude"]),
        owned(&["-home-a-proj/s1"])
    );
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        Vec::<String>::new()
    );
    assert_eq!(setup.stored_raws(), want(&[B1]));
}

#[cfg(target_os = "linux")]
#[test]
fn claude_code_a_project_directory_that_is_not_utf8_is_walked_with_excludes_and_passed_over_with_an_include()
 {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let setup = claude_setup("selection_claude_project_not_utf8");
    let raw = r#"{"type":"user","n":"r1"}"#;
    let odd = setup
        .source
        .join(OsString::from_vec(b"-home-raw-\x90".to_vec()));
    fs::create_dir_all(&odd).expect("the project directory is made");
    fs::write(odd.join("r1.jsonl"), lines(&[raw])).expect("the transcript is written");

    // The dry run shows the group with the byte that is not UTF-8 escaped.
    let document = setup.claude_dry_both(&["--exclude=-home-b-site"]);
    assert_eq!(document["entries"], 5);
    let groups = document["names"].as_array().expect("the names");
    let group = groups
        .iter()
        .find(|group| group["name"] == "-home-raw-\\x90")
        .expect("the group of the project whose name is not UTF-8");
    assert_eq!(
        group,
        &json!({
            "name": "-home-raw-\\x90",
            "sessions": 1,
            "entries": 1,
            "bytes": raw.len(),
            "names": [
                {"name": "-home-raw-\\x90/r1", "entries": 1, "bytes": raw.len()},
            ],
        })
    );

    // With an exclude of another project only, its transcript is stored.
    let finished = setup.claude(&["--exclude=-home-b-site"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, CLAUDE), [4, 5, 5, 0, 0, 0]);
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4, raw]));

    // With an include, it is passed over: no skip, and the exit is 0.
    let selected = setup.claude(&["--include=-home-a-proj"]);
    assert_eq!(selected.code, Some(0), "{}", selected.stderr);
    assert_eq!(counts(&summary_of(&selected), CLAUDE), [3, 4, 0, 4, 0, 0]);
    let listed = setup.claude_dry_both(&["--include=-home-a-proj"]);
    let names: Vec<&str> = listed["names"]
        .as_array()
        .expect("the names")
        .iter()
        .map(|group| group["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, [PROJ_A]);
}

#[cfg(target_os = "linux")]
#[test]
fn claude_code_a_project_directory_that_cannot_be_listed_is_never_listed_beside_an_included_one() {
    let setup = claude_setup("selection_claude_unreadable_project");
    let locked = setup.source.join("-home-locked-dir");
    fs::create_dir_all(&locked).expect("the project directory is made");
    fs::write(locked.join("l1.jsonl"), lines(&[r#"{"n":"l1"}"#]))
        .expect("the transcript is written");
    // Whatever happens below, the modes are given back.
    let _unlock = Unlock(setup.dir.clone());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("the mode is set");
    if fs::read_dir(&locked).is_ok() {
        // A user that permissions do not bind: the situation cannot be made.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("the mode is set");
        eprintln!("the user can list a directory of mode 000: nothing more is asserted");
        return;
    }

    let finished = setup.claude(&["--include=-home-a-proj"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    // No skip: the directory is not selected and so never listed.
    assert_eq!(counts(&summary_of(&finished), CLAUDE), [3, 4, 4, 0, 0, 0]);
    assert_eq!(setup.stored_raws(), want(&[A1, A2, A3, A4]));

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755))
        .expect("the mode is given back");
}

#[test]
fn claude_code_a_dry_run_counts_the_names_and_sends_nothing() {
    let setup = claude_setup("selection_claude_dry_run");

    let document = setup.claude_dry_both(&[]);
    assert_eq!(document["source"], CLAUDE);
    assert_eq!(document["dry_run"], true);
    // read, entries, skipped, unread times
    assert_eq!(document["read"], 4);
    assert_eq!(document["entries"], 5);
    assert_eq!(
        document["bytes"],
        size(&[A1, A2, A3, A4, B1]),
        "the bytes of the lines, not of the files"
    );
    assert_eq!(document["skipped"], 0);
    assert_eq!(document["unread_times"], 0);
    assert_eq!(document["filter"], json!({"include": [], "exclude": []}));
    assert_eq!(document["unmatched"], json!({"include": [], "exclude": []}));
    assert_eq!(
        document["names"],
        json!([
            {
                "name": PROJ_A,
                "sessions": 2,
                "entries": 4,
                "bytes": size(&[A1, A2, A3, A4]),
                "names": [
                    {"name": "-home-a-proj/s1", "entries": 3, "bytes": size(&[A1, A2, A4])},
                    {"name": "-home-a-proj/s2", "entries": 1, "bytes": size(&[A3])},
                ],
            },
            {
                "name": PROJ_B,
                "sessions": 1,
                "entries": 1,
                "bytes": size(&[B1]),
                "names": [
                    {"name": "-home-b-site/s3", "entries": 1, "bytes": size(&[B1])},
                ],
            },
        ])
    );

    // With an include it lists only what it selects.
    let selected = setup.claude_dry_both(&["--include=-home-b-site"]);
    assert_eq!(selected["entries"], 1);
    assert_eq!(selected["bytes"], size(&[B1]));
    assert_eq!(
        selected["filter"],
        json!({"include": [PROJ_B], "exclude": []})
    );
    assert_eq!(
        selected["names"],
        json!([
            {
                "name": PROJ_B,
                "sessions": 1,
                "entries": 1,
                "bytes": size(&[B1]),
                "names": [
                    {"name": "-home-b-site/s3", "entries": 1, "bytes": size(&[B1])},
                ],
            },
        ])
    );
    assert_eq!(setup.stored(), Vec::new());
}

#[cfg(target_os = "linux")]
#[test]
fn claude_code_a_dry_run_over_a_transcript_whose_name_is_not_utf8_skips_it_and_exits_1() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let setup = setup("selection_claude_dry_run_name_not_utf8");
    setup.write(&format!("{PROJ_A}/good.jsonl"), lines(&[A1]).as_bytes());
    let bad = setup
        .source
        .join(PROJ_A)
        .join(OsString::from_vec(b"bad-\xff.jsonl".to_vec()));
    fs::write(&bad, lines(&[A2])).expect("the bad file is written");

    let finished = setup.claude_dry(&[], false);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    let document = summary_of(&finished);
    assert_eq!(document["dry_run"], true);
    assert_eq!(document["skipped"], 1, "{document}");
    assert_eq!(document["entries"], 1);
    assert_eq!(
        last_line(&finished),
        "1 skipped, each on a line above; everything else was counted",
        "{}",
        finished.stderr
    );
    assert_eq!(setup.stored(), Vec::new());
}

// Antigravity CLI.

const ANTIGRAVITY: &str = "antigravity-cli";

/// Made-up conversation identifiers, and a third that is not there.
const ROOT: &str = "aaaa0000-0000-4000-8000-000000000001";
const CHILD: &str = "bbbb0000-0000-4000-8000-000000000002";
const ABSENT: &str = "cccc0000-0000-4000-8000-000000000003";

/// Where the full transcript of a conversation is, below its directory.
const FULL: &str = ".system_generated/logs/transcript_full.jsonl";

/// Made-up lines of a transcript, as the harness is described to write them.
const USER_LINE: &str = r#"{"step_index":0,"created_at":"2026-01-02T03:04:05Z","type":"USER_INPUT","status":"DONE","content":"say hello"}"#;
const RUNNING_LINE: &str = r#"{"step_index":1,"created_at":"2026-01-02T03:04:06Z","type":"RUN_COMMAND","status":"RUNNING","content":"list the files"}"#;
const ROOT_LINE: &str = r#"{"step_index":0,"created_at":"2026-01-02T03:04:04Z","type":"USER_INPUT","status":"DONE","content":"start here"}"#;

/// A case over two conversations: `ROOT` with one line and `CHILD` with two.
fn antigravity_setup(name: &str) -> Setup {
    let setup = setup(name);
    setup.write(
        &format!("brain/{ROOT}/{FULL}"),
        lines(&[ROOT_LINE]).as_bytes(),
    );
    setup.write(
        &format!("brain/{CHILD}/{FULL}"),
        lines(&[USER_LINE, RUNNING_LINE]).as_bytes(),
    );
    setup
}

impl Setup {
    fn antigravity(&self, extra: &[&str]) -> Finished {
        self.collect(ANTIGRAVITY, &["--dir", text(&self.source)], extra)
    }

    fn antigravity_dry_both(&self, extra: &[&str]) -> Value {
        self.dry_both(ANTIGRAVITY, &["--dir", text(&self.source)], extra)
    }
}

#[test]
fn antigravity_include_of_a_conversation_stores_only_its_lines() {
    let setup = antigravity_setup("selection_antigravity_include");

    let finished = setup.antigravity(&[&format!("--include={CHILD}")]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, ANTIGRAVITY), [1, 2, 2, 0, 0, 0]);
    assert_eq!(strings(&summary["filter"]["include"]), owned(&[CHILD]));
    assert_eq!(setup.stored_raws(), want(&[USER_LINE, RUNNING_LINE]));
    assert_eq!(setup.stored_sessions(), BTreeSet::from([CHILD.to_owned()]));
}

#[test]
fn antigravity_exclude_of_a_conversation_stores_only_the_other() {
    let setup = antigravity_setup("selection_antigravity_exclude");

    let finished = setup.antigravity(&[&format!("--exclude={CHILD}")]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, ANTIGRAVITY), [1, 1, 1, 0, 0, 0]);
    assert_eq!(strings(&summary["filter"]["exclude"]), owned(&[CHILD]));
    assert_eq!(setup.stored_raws(), want(&[ROOT_LINE]));
    assert_eq!(setup.stored_sessions(), BTreeSet::from([ROOT.to_owned()]));
}

#[test]
fn antigravity_include_of_a_conversation_that_is_not_there_fails_and_stores_nothing() {
    let setup = antigravity_setup("selection_antigravity_include_matches_nothing");

    let finished = setup.antigravity(&[&format!("--include={ABSENT}")]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, ANTIGRAVITY), [0, 0, 0, 0, 0, 0]);
    assert_eq!(strings(&summary["unmatched"]["include"]), owned(&[ABSENT]));
    assert_eq!(setup.stored(), Vec::new());
    assert_eq!(
        last_line(&finished),
        format!("the filter matched nothing for --include {ABSENT}; everything else was sent"),
        "{}",
        finished.stderr
    );
}

#[test]
fn antigravity_a_dry_run_counts_the_conversations_and_sends_nothing() {
    let setup = antigravity_setup("selection_antigravity_dry_run");

    let document = setup.antigravity_dry_both(&[]);
    assert_eq!(document["source"], ANTIGRAVITY);
    assert_eq!(document["read"], 2);
    assert_eq!(document["entries"], 3);
    assert_eq!(
        document["bytes"],
        size(&[ROOT_LINE, USER_LINE, RUNNING_LINE])
    );
    assert_eq!(document["skipped"], 0);
    assert_eq!(
        document["names"],
        json!([
            {"name": ROOT, "entries": 1, "bytes": size(&[ROOT_LINE])},
            {"name": CHILD, "entries": 2, "bytes": size(&[USER_LINE, RUNNING_LINE])},
        ])
    );

    let include = format!("--include={CHILD}");
    let selected = setup.antigravity_dry_both(&[&include]);
    assert_eq!(selected["entries"], 2);
    assert_eq!(
        selected["names"],
        json!([
            {"name": CHILD, "entries": 2, "bytes": size(&[USER_LINE, RUNNING_LINE])},
        ])
    );
    assert_eq!(
        selected["filter"],
        json!({"include": [CHILD], "exclude": []})
    );
    assert_eq!(setup.stored(), Vec::new());
}

// OpenCode.

const OPENCODE: &str = "opencode";

/// The tables of the older generation, after its first published migration.
const V1_SCHEMA: &str = "
    CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, data TEXT NOT NULL,
        time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
    CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL,
        data TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);";

/// The sessions of the two databases: made-up identifiers and the time of their
/// session row in milliseconds.
const ALPHA_1: (&str, i64) = ("ses_a1", 1_767_323_000_000);
const ALPHA_2: (&str, i64) = ("ses_a2", 1_767_324_000_000);
const BETA_1: (&str, i64) = ("ses_b1", 1_767_325_000_000);

/// The statements that add a session, a message and a part of it.
fn session_sql((id, base): (&str, i64)) -> String {
    let (message_created, message_updated) = (base + 10, base + 11);
    let (part_created, part_updated) = (base + 20, base + 21);
    let updated = base + 1;
    format!(
        r#"INSERT INTO session VALUES ('{id}', '/work/x', {base}, {updated});
        INSERT INTO message VALUES ('m_{id}', '{id}', '{{"role":"user"}}', {message_created}, {message_updated});
        INSERT INTO part VALUES ('p_{id}', 'm_{id}', '{id}', '{{"n":1}}', {part_created}, {part_updated});"#
    )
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

/// The raw bytes of the three rows `session_sql` adds.
fn session_raws((id, base): (&str, i64)) -> Vec<String> {
    let quoted = format!("\"{id}\"");
    let message = format!("\"m_{id}\"");
    let part = format!("\"p_{id}\"");
    let at = |offset: i64| (base + offset).to_string();
    let (session_created, session_updated) = (at(0), at(1));
    let (message_created, message_updated) = (at(10), at(11));
    let (part_created, part_updated) = (at(20), at(21));
    vec![
        raw_row(
            "session",
            &[
                ("directory", r#""/work/x""#),
                ("id", quoted.as_str()),
                ("time_created", session_created.as_str()),
                ("time_updated", session_updated.as_str()),
            ],
        ),
        raw_row(
            "message",
            &[
                ("data", r#"{"role":"user"}"#),
                ("id", message.as_str()),
                ("session_id", quoted.as_str()),
                ("time_created", message_created.as_str()),
                ("time_updated", message_updated.as_str()),
            ],
        ),
        raw_row(
            "part",
            &[
                ("data", r#"{"n":1}"#),
                ("id", part.as_str()),
                ("message_id", message.as_str()),
                ("session_id", quoted.as_str()),
                ("time_created", part_created.as_str()),
                ("time_updated", part_updated.as_str()),
            ],
        ),
    ]
}

/// The bytes of the rows of these sessions.
fn session_bytes(sessions: &[(&str, i64)]) -> usize {
    sessions
        .iter()
        .flat_map(|session| session_raws(*session))
        .map(|raw| raw.len())
        .sum()
}

/// A WAL database of the older generation with the rows of these sessions,
/// closed.
fn create_db(path: &Path, sessions: &[(&str, i64)]) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("the directory is made");
    let conn = Connection::open(path).expect("the database is made");
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .expect("the journal mode is set");
    assert_eq!(mode, "wal");
    conn.execute_batch(V1_SCHEMA).expect("the tables are made");
    for session in sessions {
        conn.execute_batch(&session_sql(*session))
            .expect("the rows are added");
    }
    // The last connection to close removes the `-wal` and the `-shm`.
    conn.close()
        .map_err(|(_, error)| error)
        .expect("the connection closes");
}

/// The databases of the profiles `alpha` (two sessions) and `beta` (one), and
/// the `--db` values that name them.
fn opencode_databases(setup: &Setup) -> Vec<String> {
    let alpha = setup.source.join("alpha/opencode.db");
    let beta = setup.source.join("beta/opencode.db");
    create_db(&alpha, &[ALPHA_1, ALPHA_2]);
    create_db(&beta, &[BETA_1]);
    vec![
        format!("alpha={}", text(&alpha)),
        format!("beta={}", text(&beta)),
    ]
}

/// `--db <value>` for each value.
fn db_flags(dbs: &[String]) -> Vec<&str> {
    let mut flags = Vec::new();
    for db in dbs {
        flags.push("--db");
        flags.push(db.as_str());
    }
    flags
}

impl Setup {
    fn opencode(&self, dbs: &[String], extra: &[&str]) -> Finished {
        self.collect(OPENCODE, &db_flags(dbs), extra)
    }

    fn opencode_dry_both(&self, dbs: &[String], extra: &[&str]) -> Value {
        self.dry_both(OPENCODE, &db_flags(dbs), extra)
    }
}

#[test]
fn opencode_include_of_a_session_exclude_of_a_profile_and_a_full_run_store_the_rest() {
    let setup = setup("selection_opencode_include_exclude_and_full");
    let dbs = opencode_databases(&setup);

    // One session of one profile: its three rows.
    let first = setup.opencode(&dbs, &["--include=alpha/ses_a1"]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let summary = summary_of(&first);
    assert_eq!(counts(&summary, OPENCODE)[1..], [3, 3, 0, 0, 0]);
    assert_eq!(
        strings(&summary["filter"]["include"]),
        owned(&["alpha/ses_a1"])
    );
    let stored = setup.stored();
    assert_eq!(stored.len(), 3);
    assert!(
        stored
            .iter()
            .all(|entry| entry.session == "ses_a1" && entry.profile.as_deref() == Some("alpha")),
        "{stored:?}"
    );
    let streams: Vec<&str> = stored.iter().map(|entry| entry.stream.as_str()).collect();
    assert_eq!(streams, ["v1:message", "v1:part", "v1:session"]);

    // Everything but the profile `alpha`: the other database's rows.
    let second = setup.opencode(&dbs, &["--exclude=alpha"]);
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    let summary = summary_of(&second);
    assert_eq!(counts(&summary, OPENCODE)[1..], [3, 3, 0, 0, 0]);
    assert_eq!(
        setup.stored_sessions(),
        BTreeSet::from(["ses_a1".to_owned(), "ses_b1".to_owned()])
    );
    assert_eq!(setup.stored().len(), 6);

    // A full run after them stores only the rest.
    let full = setup.opencode(&dbs, &[]);
    assert_eq!(full.code, Some(0), "{}", full.stderr);
    let summary = summary_of(&full);
    assert_eq!(counts(&summary, OPENCODE)[1..], [9, 3, 6, 0, 0]);
    assert_eq!(
        setup.stored_sessions(),
        BTreeSet::from([
            "ses_a1".to_owned(),
            "ses_a2".to_owned(),
            "ses_b1".to_owned()
        ])
    );
    assert_eq!(setup.stored().len(), 9);
}

#[test]
fn opencode_a_database_the_filter_leaves_out_is_never_opened() {
    let setup = setup("selection_opencode_exclude_a_database_that_is_not_one");
    let mut dbs = opencode_databases(&setup);
    // A file that is not a database, under a profile of its own.
    let junk = setup.source.join("junk/notes.db");
    fs::create_dir_all(junk.parent().expect("a parent")).expect("the directory is made");
    fs::write(&junk, "just words ".repeat(40)).expect("the file is written");
    dbs.push(format!("junk={}", text(&junk)));

    let finished = setup.opencode(&dbs, &["--exclude=junk"]);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let summary = summary_of(&finished);
    // Nine rows of the two databases, and no skip for the third.
    assert_eq!(counts(&summary, OPENCODE)[1..], [9, 9, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["exclude"]),
        Vec::<String>::new()
    );
    assert_eq!(setup.stored().len(), 9);
}

#[test]
fn opencode_include_of_a_session_that_is_not_there_fails() {
    let setup = setup("selection_opencode_include_matches_nothing");
    let dbs = opencode_databases(&setup);

    let finished = setup.opencode(&dbs, &["--include=alpha/ses_nowhere"]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    let summary = summary_of(&finished);
    assert_eq!(counts(&summary, OPENCODE)[1..], [0, 0, 0, 0, 0]);
    assert_eq!(
        strings(&summary["unmatched"]["include"]),
        owned(&["alpha/ses_nowhere"])
    );
    assert_eq!(setup.stored(), Vec::new());
    assert_eq!(
        last_line(&finished),
        "the filter matched nothing for --include alpha/ses_nowhere; everything else was sent",
        "{}",
        finished.stderr
    );
}

#[test]
fn opencode_a_dry_run_counts_the_profiles_and_their_sessions_and_sends_nothing() {
    let setup = setup("selection_opencode_dry_run");
    let dbs = opencode_databases(&setup);

    let document = setup.opencode_dry_both(&dbs, &[]);
    assert_eq!(document["source"], OPENCODE);
    assert_eq!(document["entries"], 9);
    assert_eq!(
        document["bytes"],
        session_bytes(&[ALPHA_1, ALPHA_2, BETA_1])
    );
    assert_eq!(document["skipped"], 0);
    assert_eq!(
        document["names"],
        json!([
            {
                "name": "alpha",
                "sessions": 2,
                "entries": 6,
                "bytes": session_bytes(&[ALPHA_1, ALPHA_2]),
                "names": [
                    {"name": "alpha/ses_a1", "entries": 3, "bytes": session_bytes(&[ALPHA_1])},
                    {"name": "alpha/ses_a2", "entries": 3, "bytes": session_bytes(&[ALPHA_2])},
                ],
            },
            {
                "name": "beta",
                "sessions": 1,
                "entries": 3,
                "bytes": session_bytes(&[BETA_1]),
                "names": [
                    {"name": "beta/ses_b1", "entries": 3, "bytes": session_bytes(&[BETA_1])},
                ],
            },
        ])
    );

    // With an include it lists only what it selects.
    let selected = setup.opencode_dry_both(&dbs, &["--include=alpha/ses_a2"]);
    assert_eq!(selected["entries"], 3);
    assert_eq!(
        selected["names"],
        json!([
            {
                "name": "alpha",
                "sessions": 1,
                "entries": 3,
                "bytes": session_bytes(&[ALPHA_2]),
                "names": [
                    {"name": "alpha/ses_a2", "entries": 3, "bytes": session_bytes(&[ALPHA_2])},
                ],
            },
        ])
    );
    assert_eq!(setup.stored(), Vec::new());
}
