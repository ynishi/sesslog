//! A collect run asks the service which entries the vault holds and sends only
//! the others, and `--host` names the host; run as the binary against a service
//! started in the test process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. The log
//! directory is named with `--dir`. Standard input is piped and closed at once.
//! The service is `support::Service`, which counts the calls of `put_batch` and
//! of `held`; the command's API key is a token of the scope `ingest` alone, and
//! the test reads back with a token of the scope `read`.
//!
//! The transcripts are files the test writes from text written in the test: no
//! real session log is read or copied. Every run has a time limit.

#![cfg(unix)]

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sesslog::app::{RangeFilter, Store};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::domain::VaultId;
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::{Service, vault};

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// Lines of a transcript, written for these tests.
const LINE_0: &str = r#"{"type":"user","n":0}"#;
const LINE_1: &str = r#"{"type":"assistant","n":1}"#;
const LINE_2: &str = r#"{"type":"user","n":2}"#;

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

/// A file with this text that only its owner can read, in the directory.
fn write_secret(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("the file is written");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("the mode is set");
    path
}

/// Reads a pipe to its end on a thread of its own.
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

/// Lines as the text of a file that ends with a line break.
fn lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Everything a case needs: a service, a vault on it with the command's key,
/// a store that reads the vault, and the log directory.
struct Setup {
    dir: PathBuf,
    logs: PathBuf,
    service: Service,
    vault: VaultId,
    token_file: PathBuf,
    reader: HttpStore,
    runtime: Runtime,
}

fn setup(name: &str) -> Setup {
    let dir = test_dir(name);
    let service = Service::start();
    let vault = vault(7);
    let ingest = service.issue(vault, &[Scope::Ingest]);
    let token_file = write_secret(&dir, "token", &format!("{}\n", ingest.token));
    let read = service.issue(vault, &[Scope::Read]);
    let url = ServiceUrl::parse(service.url()).expect("the service's URL");
    let token = ApiToken::new(Zeroizing::new(read.token)).expect("a token");
    let reader = HttpStore::new(url, token, Timeouts::DEFAULT).expect("a store");
    let logs = dir.join("projects");
    fs::create_dir_all(&logs).expect("the log directory is made");
    Setup {
        logs,
        service,
        vault,
        token_file,
        reader,
        runtime: Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime"),
        dir,
    }
}

impl Setup {
    /// Writes the transcript of the session `s1` of the project `proj-a`.
    fn write(&self, content: &str) {
        let path = self.logs.join("proj-a").join("s1.jsonl");
        fs::create_dir_all(path.parent().expect("a parent")).expect("the parents are made");
        fs::write(&path, content).expect("the transcript is written");
    }

    /// Runs `sesslog collect claude-code --dir <logs>` with these flags, with
    /// the vault in `SESSLOG_VAULT`.
    fn collect_as(&self, vault: VaultId, flags: &[&str]) -> Finished {
        let vault = vault.to_string();
        let mut args = vec!["collect", "claude-code", "--dir", text(&self.logs)];
        args.extend_from_slice(flags);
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

    fn collect(&self, flags: &[&str]) -> Finished {
        self.collect_as(self.vault, flags)
    }

    /// The raw texts of every entry of the vault, in arrival order.
    fn stored(&self) -> Vec<String> {
        let limit = std::num::NonZeroU32::new(500).expect("a limit");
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
                let raw = stored.entry().raw();
                found.push(raw.as_text().expect("the raw is text").to_owned());
            }
            after = page.next();
            if after.is_none() {
                return found;
            }
        }
    }
}

/// The counts of the one summary a run printed: entries, stored, already
/// stored.
fn counts(finished: &Finished) -> [u64; 3] {
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    let mut documents = finished.stdout.lines();
    let document = documents.next().expect("a summary is printed");
    assert!(documents.next().is_none(), "{}", finished.stdout);
    let summary: Value = serde_json::from_str(document).expect("the summary is JSON");
    ["entries", "stored", "already_stored"].map(|key| summary[key].as_u64().expect("a count"))
}

#[test]
fn a_second_run_asks_and_puts_nothing_and_a_changed_or_new_line_is_sent() {
    let setup = setup("held_only_what_is_new");
    setup.write(&lines(&[LINE_0, LINE_1]));

    // entries, stored, already stored
    assert_eq!(counts(&setup.collect(&[])), [2, 2, 0]);
    assert_eq!(setup.service.put_and_held_calls(), (1, 1));

    let second = setup.collect(&[]);
    assert_eq!(counts(&second), [2, 0, 2]);
    assert_eq!(
        setup.service.put_and_held_calls(),
        (1, 2),
        "the second run asked once and put no batch"
    );
    assert_eq!(second.stderr, "");

    // The first line changed in place and a line added: both are sent, and the
    // unchanged line is not.
    let changed = r#"{"type":"user","n":0,"edited":true}"#;
    setup.write(&lines(&[changed, LINE_1, LINE_2]));
    assert_eq!(counts(&setup.collect(&[])), [3, 2, 1]);
    assert_eq!(setup.service.put_and_held_calls(), (2, 3));
    assert_eq!(setup.stored(), vec![LINE_0, LINE_1, changed, LINE_2]);
}

#[test]
fn the_host_flag_names_the_host_of_every_entry_stored() {
    let setup = setup("held_host_flag");
    setup.write(&lines(&[LINE_0, LINE_1]));
    assert_eq!(counts(&setup.collect(&["--host", "box-1"])), [2, 2, 0]);
    assert_eq!(
        support::hosts(&setup.runtime, &setup.reader, setup.vault),
        BTreeSet::from(["box-1".to_owned()])
    );

    // An entry the vault holds keeps the host it was stored with.
    setup.write(&lines(&[LINE_0, LINE_1, LINE_2]));
    assert_eq!(counts(&setup.collect(&["--host", "box-2"])), [3, 1, 2]);
    assert_eq!(
        support::hosts(&setup.runtime, &setup.reader, setup.vault),
        BTreeSet::from(["box-1".to_owned(), "box-2".to_owned()])
    );

    // A host that is not a label is a usage error, and nothing is asked.
    let refused = setup.collect(&["--host="]);
    assert_eq!(refused.code, Some(2), "{}", refused.stderr);
    assert_eq!(refused.stdout, "");
    assert_eq!(setup.service.put_and_held_calls(), (2, 2));
}

#[test]
fn a_key_of_another_vault_is_refused_at_the_first_question() {
    let setup = setup("held_wrong_vault");
    setup.write(&lines(&[LINE_0]));
    let finished = setup.collect_as(vault(8), &[]);
    assert_eq!(finished.code, Some(1), "{}", finished.stderr);
    assert_eq!(finished.stdout, "", "no summary");
    assert!(
        finished.stderr.contains("asking the store what it holds")
            && finished.stderr.contains("wrong_vault")
            && finished
                .stderr
                .contains("the service refused the API key read from"),
        "{}",
        finished.stderr
    );
    assert_eq!(setup.service.put_and_held_calls(), (0, 0));
    assert!(setup.stored().is_empty());
}
