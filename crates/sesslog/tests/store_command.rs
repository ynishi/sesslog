//! The store commands, run as the binary against a service started in the test
//! process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. Standard
//! input is piped and closed at once, so it is never a terminal and the binary
//! never prompts; every passphrase comes from a file in the directory. The
//! service is `support::Service`, on a port the system gives. A case makes its
//! keyring with `sesslog key init`, reads the vault with `sesslog key show`,
//! issues a token of that vault in the service, and seals and puts its entries
//! with the same keyring; the raw bytes are short synthetic texts, never a real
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
use sesslog::app::{RangeFilter, Store, StoredEntry};
use sesslog::client::{ApiToken, HttpStore, ServiceUrl, Timeouts};
use sesslog::crypto::{
    EntryHeader, Keyring, Passphrase, RawEntry, RawSessionId, RawStreamId, SlotId,
};
use sesslog::domain::{Ciphertext, Envelope, Sequence, Source, Timestamp, VaultId};
use sesslog::infra::stream::{binary_to_text, time_to_text};
use sesslog::random::OsRandom;
use sesslog_server::auth::Scope;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

use support::{Service, vault};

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

/// Everything a case needs: a keyring made by the binary, a service, and a token
/// of the keyring's vault.
struct Setup {
    dir: PathBuf,
    key_file: PathBuf,
    pass: PathBuf,
    keyring: Keyring,
    vault: VaultId,
    service: Service,
    token: String,
    token_file: PathBuf,
    runtime: Runtime,
    ingest: HttpStore,
}

fn setup(name: &str) -> Setup {
    let dir = test_dir(name);
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"), 0o600);
    let key_file = dir.join("keyring");
    let initialised = run(
        &dir,
        &["key", "init", "--passphrase-file", text(&pass)],
        &[("SESSLOG_KEY_FILE", text(&key_file))],
    );
    assert_eq!(initialised.code, Some(0), "{}", initialised.stderr);
    let shown = run(
        &dir,
        &["key", "show", "--passphrase-file", text(&pass)],
        &[("SESSLOG_KEY_FILE", text(&key_file))],
    );
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let vault_text = shown
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("vault: "))
        .expect("the vault is shown")
        .to_owned();

    let passphrase = Passphrase::new(PASSPHRASE.to_owned()).expect("a passphrase");
    let bytes = fs::read(&key_file).expect("the key file is read");
    let keyring = Keyring::from_protected(&bytes, &passphrase).expect("the keyring opens");
    let vault = keyring.vault_id();
    assert_eq!(vault.to_string(), vault_text);

    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read, Scope::Ingest]);
    let token_file = write_file(&dir, "token", &format!("{}\n", issued.token), 0o600);
    let ingest = adapter(&service, vault, &[Scope::Ingest]);
    Setup {
        runtime: runtime(),
        ingest,
        dir,
        key_file,
        pass,
        keyring,
        vault,
        service,
        token: issued.token,
        token_file,
    }
}

impl Setup {
    /// The variables of a command of this setup: the key file, the service and
    /// the token's file.
    fn variables(&self) -> Vec<(&'static str, String)> {
        vec![
            ("SESSLOG_KEY_FILE", text(&self.key_file).to_owned()),
            ("SESSLOG_STORE_URL", self.service.url().to_owned()),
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
    fn put(&self, envelopes: Vec<Envelope>) {
        self.runtime
            .block_on(self.ingest.put_batch(self.vault, envelopes))
            .expect("the entries are put through the adapter");
    }

    /// Seals an entry of this setup's keyring.
    fn seal(&self, session: &str, stream: &str, slot: &str, seq: i64, raw: &[u8]) -> Envelope {
        seal(&self.keyring, session, stream, slot, seq, raw)
    }

    /// The pass file as a flag value.
    fn pass(&self) -> &str {
        text(&self.pass)
    }
}

/// The envelope with the first byte of its ciphertext flipped, so that it no
/// longer opens while every outer field stays as sealed.
fn altered(envelope: Envelope) -> Envelope {
    let mut parts = envelope.into_parts();
    let mut bytes = parts.ciphertext.into_vec();
    bytes[0] ^= 1;
    parts.ciphertext = Ciphertext::new(bytes);
    Envelope::new(parts)
}

fn seal(
    keyring: &Keyring,
    session: &str,
    stream: &str,
    slot: &str,
    seq: i64,
    raw: &[u8],
) -> Envelope {
    let entry = RawEntry {
        header: EntryHeader {
            source: Source::ClaudeCode,
            session: RawSessionId::new(session.to_owned()).expect("a session id"),
            stream: RawStreamId::new(stream.to_owned()).expect("a stream id"),
            parent_session: None,
            slot: SlotId::new(slot.to_owned()).expect("a slot id"),
            host: "host-a".to_owned(),
            profile: None,
            workspace_hint: None,
            source_updated_at: None,
        },
        raw: raw.to_vec(),
        source_version: None,
        seq: Sequence::new(seq),
        event_time: None,
        observed_at: Timestamp::from_unix_micros(1_700_000_000_000_001).expect("a time"),
    };
    sesslog::crypto::seal(keyring, &entry, &mut OsRandom::new()).expect("the entry is sealed")
}

fn id_text(envelope: &Envelope) -> String {
    binary_to_text(envelope.entry_id().as_array())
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
    let utf8 = setup.seal("s1", "main", "line:1", 1, br#"{"n":1}"#);
    let binary_bytes = [0xFF_u8, 0xFE, 0x00, b'{'];
    let binary = setup.seal("s1", "main", "line:2", 2, &binary_bytes);
    setup.put(vec![utf8.clone(), binary.clone()]);
    let rt = runtime();
    let store = adapter(&setup.service, setup.vault, &[Scope::Read]);
    let stored = rt
        .block_on(store.get_by_id(setup.vault, utf8.entry_id()))
        .expect("a get")
        .expect("the entry is stored");

    let got = setup.run(&["get", &id_text(&utf8), "--passphrase-file", setup.pass()]);
    assert_eq!(got.code, Some(0), "{}", got.stderr);
    let lines = json_lines(&got.stdout);
    assert_eq!(lines.len(), 1, "{}", got.stdout);
    let view = &lines[0];
    assert_eq!(view["entry_id"], id_text(&utf8));
    assert_eq!(view["raw"], r#"{"n":1}"#);
    assert_eq!(view["raw_encoding"], "utf8");
    assert_eq!(view["raw_session_id"], "s1");
    assert_eq!(view["raw_stream_id"], "main");
    assert_eq!(view["slot_id"], "line:1");
    assert_eq!(view["host"], "host-a");
    assert_eq!(view["source"], "claude-code");
    assert_eq!(
        view["session_key"],
        binary_to_text(utf8.session_key().as_array())
    );
    assert_eq!(view["ingest_seq"], stored.ingest_seq().get());
    assert_eq!(view["ingested_at"], time_to_text(stored.ingested_at()));
    assert!(view["profile"].is_null() && view["parent_session_id"].is_null());

    let got = setup.run(&["get", &id_text(&binary), "--passphrase-file", setup.pass()]);
    assert_eq!(got.code, Some(0), "{}", got.stderr);
    let view = &json_lines(&got.stdout)[0];
    assert_eq!(view["raw_encoding"], "base64url");
    assert_eq!(view["raw"], binary_to_text(&binary_bytes));

    let missing = setup.seal("s9", "main", "line:9", 9, b"never stored");
    let none = setup.run(&["get", &id_text(&missing), "--passphrase-file", setup.pass()]);
    assert_eq!(none.code, Some(1), "{}", none.stderr);
    assert!(none.stdout.is_empty(), "{}", none.stdout);
    assert_no_token(&none, &setup.token);
}

#[test]
fn scan_a_session_of_two_streams() {
    let setup = setup("scan_a_session_of_two_streams");
    // Put in an order that is not the session's.
    let entries = [
        setup.seal("s1", "main", "line:3", 3, b"m3"),
        setup.seal("s1", "side", "line:1", 1, b"s1"),
        setup.seal("s1", "main", "line:1", 1, b"m1"),
        setup.seal("s1", "side", "line:2", 2, b"s2"),
        setup.seal("s1", "main", "line:2", 2, b"m2"),
    ];
    let other = setup.seal("s2", "main", "line:1", 1, b"other session");
    setup.put(entries.to_vec());
    setup.put(vec![other]);

    let mut expected = entries.to_vec();
    expected.sort_by_key(|envelope| (envelope.stream_key(), envelope.seq()));
    let session = binary_to_text(entries[0].session_key().as_array());
    let scanned = setup.run(&[
        "scan",
        "--source",
        "claude-code",
        &session,
        "--passphrase-file",
        setup.pass(),
    ]);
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

    let main_stream = binary_to_text(entries[0].stream_key().as_array());
    let one = setup.run(&[
        "scan",
        "--source",
        "claude-code",
        "--stream",
        &main_stream,
        &session,
        "--passphrase-file",
        setup.pass(),
    ]);
    assert_eq!(one.code, Some(0), "{}", one.stderr);
    let views = json_lines(&one.stdout);
    assert_eq!(views.len(), 3);
    assert!(views.iter().all(|view| view["raw_stream_id"] == "main"));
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
    let sealed: Vec<Envelope> = (1..=5)
        .map(|n| {
            let session = format!("s{}", n % 2);
            let slot = format!("line:{n}");
            setup.seal(&session, "main", &slot, n, slot.as_bytes())
        })
        .collect();
    setup.put(sealed);

    // Export with no passphrase and no key file.
    let file = setup.dir.join("export.jsonl");
    let variables = service_variables(&setup.service, &setup.token_file);
    let exported = run(&setup.dir, &["export", "--output", text(&file)], &variables);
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

    // Import into a second, empty service, with a key that may only ingest, in
    // a directory with no key file.
    let second = Service::start();
    let ingest_only = second.issue(setup.vault, &[Scope::Ingest]);
    let ingest_file = write_file(
        &setup.dir,
        "ingest-token",
        &format!("{}\n", ingest_only.token),
        0o600,
    );
    let importing = setup.dir.join("importing");
    fs::create_dir_all(&importing).expect("the directory is made");
    assert!(!importing.join("keyring").exists());
    let variables = service_variables(&second, &ingest_file);
    let imported = run(&importing, &["import", text(&file)], &variables);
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
    let envelopes = |entries: &[StoredEntry]| -> Vec<Envelope> {
        entries
            .iter()
            .map(|entry| entry.envelope().clone())
            .collect()
    };
    assert_eq!(envelopes(&to), envelopes(&from));

    // The same file again stores nothing.
    let again = run(&importing, &["import", text(&file)], &variables);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    let summary = &json_lines(&again.stdout)[0];
    assert_eq!(summary["records"], 5);
    assert_eq!(summary["stored"], 0);
    assert_eq!(summary["already_stored"], 5);
    assert_eq!(range(&rt, &second_store, setup.vault).len(), 5);
    assert_no_token(&imported, &ingest_only.token);
}

#[test]
fn entry_that_does_not_open() {
    let setup = setup("entry_that_does_not_open");
    let first = setup.seal("s1", "main", "line:1", 1, b"one");
    // Sealed by the vault's own keyring, so it is in the same session, then
    // altered so that it does not open.
    let bad = altered(setup.seal("s1", "main", "line:2", 2, b"two"));
    let third = setup.seal("s1", "main", "line:3", 3, b"three");
    setup
        .service
        .put_direct(setup.vault, vec![first.clone(), bad.clone(), third]);

    let session = binary_to_text(first.session_key().as_array());
    let scanned = setup.run(&[
        "scan",
        "--source",
        "claude-code",
        &session,
        "--passphrase-file",
        setup.pass(),
    ]);
    assert_eq!(scanned.code, Some(1));
    assert!(
        scanned.stderr.contains(&id_text(&bad)),
        "{}",
        scanned.stderr
    );
    let printed = json_lines(&scanned.stdout);
    assert_eq!(printed.len(), 1, "{}", scanned.stdout);
    assert_eq!(printed[0]["entry_id"], id_text(&first));
}

#[test]
fn keyring_of_another_vault() {
    let setup = setup("keyring_of_another_vault");
    let entry = setup.seal("s1", "main", "line:1", 1, b"one");
    setup.put(vec![entry.clone()]);
    // A token of another vault than the keyring's.
    let elsewhere = vault(9);
    let issued = setup.service.issue(elsewhere, &[Scope::Read]);
    let token_file = write_file(
        &setup.dir,
        "other-token",
        &format!("{}\n", issued.token),
        0o600,
    );
    let variables = [
        ("SESSLOG_KEY_FILE", text(&setup.key_file)),
        ("SESSLOG_STORE_URL", setup.service.url()),
        ("SESSLOG_API_KEY_FILE", text(&token_file)),
    ];
    let got = run(
        &setup.dir,
        &["get", &id_text(&entry), "--passphrase-file", setup.pass()],
        &variables,
    );
    assert_eq!(got.code, Some(1), "{}", got.stderr);
    assert!(got.stdout.is_empty(), "{}", got.stdout);
    assert!(
        got.stderr.contains(&setup.vault.to_string()),
        "{}",
        got.stderr
    );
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

#[test]
fn sessions() {
    let setup = setup("sessions");
    setup.put(vec![
        setup.seal("s1", "main", "line:1", 1, b"a"),
        setup.seal("s1", "main", "line:2", 2, b"b"),
    ]);
    let newest = setup.seal("s2", "main", "line:1", 1, b"c");
    setup.put(vec![newest.clone()]);

    let listed = setup.run(&["sessions"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let heads = json_lines(&listed.stdout);
    assert_eq!(heads.len(), 2, "{}", listed.stdout);
    assert_eq!(
        heads[0]["session_key"],
        binary_to_text(newest.session_key().as_array())
    );
    assert_eq!(heads[0]["entry_count"], 1);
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
    setup.put(vec![setup.seal("s1", "main", "line:1", 1, b"a")]);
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
    let sealed: Vec<Envelope> = (1..=1_100)
        .map(|n| setup.seal("s1", "main", &format!("line:{n}"), n, b"x"))
        .collect();
    setup.put(sealed);
    // The first read is the key's vault, the second the first page, which is
    // written to the file; the third fails.
    setup.service.fail_range_from(3);
    let file = setup.dir.join("export.jsonl");
    let failed = setup.run(&["export", "--output", text(&file)]);
    assert_eq!(failed.code, Some(1), "{}", failed.stderr);
    assert!(!file.exists(), "no file is left at the path");
    assert_no_token(&failed, &setup.token);
}

#[test]
fn import_of_another_vault() {
    let setup = setup("import_of_another_vault");
    setup.put(vec![setup.seal("s1", "main", "line:1", 1, b"a")]);
    let file = setup.dir.join("export.jsonl");
    let variables = service_variables(&setup.service, &setup.token_file);
    let exported = run(&setup.dir, &["export", "--output", text(&file)], &variables);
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
    let sealed: Vec<Envelope> = (1..=3)
        .map(|n| setup.seal("s1", "main", &format!("line:{n}"), n, b"x"))
        .collect();
    setup.put(sealed);
    let file = setup.dir.join("export.jsonl");
    let variables = service_variables(&setup.service, &setup.token_file);
    let exported = run(&setup.dir, &["export", "--output", text(&file)], &variables);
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
