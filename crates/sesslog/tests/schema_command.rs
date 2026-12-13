//! `sesslog schema`, run as the binary against a service started in the test
//! process.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. Standard
//! input is piped and closed at once, so it is never a terminal and the binary
//! never prompts; every passphrase comes from a file in the directory. The
//! service is `support::Service`, on a port the system gives. A case makes its
//! keyring with `sesslog key init`, issues a token of that vault in the
//! service, and seals and puts its entries with the same keyring; the raw bytes
//! are short synthetic texts, never a real session log. A case reads no other
//! case's directory, and none checks log output. Every run has a time limit, so
//! a command that waits fails the case.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sesslog::crypto::{
    EntryHeader, Keyring, Passphrase, RawEntry, RawSessionId, RawStreamId, SlotId,
};
use sesslog::domain::{Ciphertext, Envelope, Sequence, Source, SourceVersion, Timestamp, VaultId};
use sesslog::infra::stream::binary_to_text;
use sesslog::random::OsRandom;
use sesslog_server::auth::Scope;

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

/// Everything a case needs: a keyring made by the binary, a service, and a token
/// of the keyring's vault.
struct Setup {
    dir: PathBuf,
    key_file: PathBuf,
    pass: PathBuf,
    keyring: Keyring,
    vault: VaultId,
    service: Service,
    token_file: PathBuf,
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

    let passphrase = Passphrase::new(PASSPHRASE.to_owned()).expect("a passphrase");
    let bytes = fs::read(&key_file).expect("the key file is read");
    let keyring = Keyring::from_protected(&bytes, &passphrase).expect("the keyring opens");
    let vault = keyring.vault_id();

    let service = Service::start();
    let issued = service.issue(vault, &[Scope::Read]);
    let token_file = write_file(&dir, "token", &format!("{}\n", issued.token), 0o600);
    Setup {
        dir,
        key_file,
        pass,
        keyring,
        vault,
        service,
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

    /// Seals an entry of this setup's keyring, of this source version.
    fn seal(&self, slot: &str, seq: i64, raw: &[u8], version: Option<&str>) -> Envelope {
        seal(&self.keyring, slot, seq, raw, version)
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

fn seal(keyring: &Keyring, slot: &str, seq: i64, raw: &[u8], version: Option<&str>) -> Envelope {
    let entry = RawEntry {
        header: EntryHeader {
            source: Source::ClaudeCode,
            session: RawSessionId::new("s1".to_owned()).expect("a session id"),
            stream: RawStreamId::new("main".to_owned()).expect("a stream id"),
            parent_session: None,
            slot: SlotId::new(slot.to_owned()).expect("a slot id"),
            host: "host-a".to_owned(),
            profile: None,
            workspace_hint: None,
            source_updated_at: None,
        },
        raw: raw.to_vec(),
        source_version: version.map(|text| SourceVersion::new(text).expect("a version")),
        seq: Sequence::new(seq),
        event_time: None,
        observed_at: Timestamp::from_unix_micros(1_700_000_000_000_001).expect("a time"),
    };
    sesslog::crypto::seal(keyring, &entry, &mut OsRandom::new()).expect("the entry is sealed")
}

fn id_text(envelope: &Envelope) -> String {
    binary_to_text(envelope.entry_id().as_array())
}

#[test]
fn schema_reports_the_scenario() {
    let setup = setup("schema_reports_the_scenario");
    let entries = [
        (br#"{"type":"user","id":1}"#.as_slice(), Some("1.0")),
        (br#"{"type":"user","id":"x"}"#.as_slice(), Some("1.0")),
        (br#"{"type":"tool","name":"n"}"#.as_slice(), Some("1.0")),
        (
            br#"{"type":"user","id":2,"new":true}"#.as_slice(),
            Some("1.1"),
        ),
        (br#"{"type":"tool","name":"m"}"#.as_slice(), Some("1.1")),
        (b"this is not json".as_slice(), Some("1.1")),
    ];
    let sealed: Vec<Envelope> = entries
        .iter()
        .enumerate()
        .map(|(n, (raw, version))| {
            let seq = i64::try_from(n).expect("a small number") + 1;
            setup.seal(&format!("line:{seq}"), seq, raw, *version)
        })
        .collect();
    setup.service.put_direct(setup.vault, sealed);

    let schema = setup.run(&["schema", "--passphrase-file", setup.pass()]);
    assert_eq!(schema.code, Some(0), "{}", schema.stderr);
    let doc: Value = serde_json::from_str(&schema.stdout).expect("one JSON document");
    assert_eq!(schema.stdout.lines().count(), 1, "{}", schema.stdout);
    assert_eq!(doc["kind_key"], "type");
    assert_eq!(doc["entries"], 6);
    assert_eq!(doc["groups_cut"], 0);

    let groups = doc["groups"].as_array().expect("groups");
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["source"], "claude-code");
    assert_eq!(groups[0]["source_version"], "1.0");
    assert_eq!(groups[0]["entries"], 3);
    assert_eq!(groups[0]["not_json"], 0);
    let user = &groups[0]["kinds"]["user"];
    assert_eq!(user["entries"], 2);
    assert_eq!(
        user["keys"][".id"],
        json!({"entries": 2, "types": {"integer": 1, "string": 1}})
    );
    assert_eq!(groups[0]["kinds"]["tool"]["entries"], 1);
    assert_eq!(groups[1]["source_version"], "1.1");
    assert_eq!(groups[1]["entries"], 3);
    assert_eq!(groups[1]["not_json"], 1);
    assert_eq!(
        groups[1]["kinds"]["user"]["keys"][".new"],
        json!({"entries": 1, "types": {"boolean": 1}})
    );

    let changes = doc["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["from"], "1.0");
    assert_eq!(changes[0]["to"], "1.1");
    assert_eq!(changes[0]["kinds_added"], json!([]));
    assert_eq!(changes[0]["kinds_dropped"], json!([]));
    assert_eq!(
        changes[0]["keys_added"],
        json!([{"kind": "user", "path": ".new", "types": ["boolean"]}])
    );
    assert_eq!(changes[0]["keys_dropped"], json!([]));
    assert_eq!(
        changes[0]["types_changed"],
        json!([{"kind": "user", "path": ".id", "from": ["integer", "string"], "to": ["integer"]}])
    );
}

#[test]
fn schema_with_a_keyring_of_another_vault() {
    let setup = setup("schema_with_a_keyring_of_another_vault");
    let entry = setup.seal("line:1", 1, br#"{"type":"a"}"#, None);
    setup.service.put_direct(setup.vault, vec![entry]);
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
    let schema = run(
        &setup.dir,
        &["schema", "--passphrase-file", setup.pass()],
        &variables,
    );
    assert_eq!(schema.code, Some(1), "{}", schema.stderr);
    assert!(schema.stdout.is_empty(), "{}", schema.stdout);
    assert!(
        schema.stderr.contains(&setup.vault.to_string()),
        "{}",
        schema.stderr
    );
    assert!(
        schema.stderr.contains(&elsewhere.to_string()),
        "{}",
        schema.stderr
    );
}

#[test]
fn schema_stops_at_an_entry_that_does_not_open() {
    let setup = setup("schema_stops_at_an_entry_that_does_not_open");
    let first = setup.seal("line:1", 1, br#"{"type":"a"}"#, None);
    // Sealed by the vault's own keyring, then altered so that it does not open.
    let bad = altered(setup.seal("line:2", 2, br#"{"type":"a"}"#, None));
    let third = setup.seal("line:3", 3, br#"{"type":"a"}"#, None);
    setup
        .service
        .put_direct(setup.vault, vec![first, bad.clone(), third]);

    let schema = setup.run(&["schema", "--passphrase-file", setup.pass()]);
    assert_eq!(schema.code, Some(1), "{}", schema.stderr);
    assert!(schema.stderr.contains(&id_text(&bad)), "{}", schema.stderr);
    assert!(schema.stdout.is_empty(), "{}", schema.stdout);
}
