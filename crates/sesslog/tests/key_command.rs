//! The `key` commands, run as the binary.
//!
//! Each case runs the binary as a child process with the environment cleared
//! and only the variables it needs set, in a directory of its own under
//! `CARGO_TARGET_TMPDIR`, named for the test and emptied at its start. Standard
//! input is always piped, so it is never a terminal and the binary never
//! prompts; every secret comes from a file in the directory or from piped
//! standard input. A case reads no other case's directory, and none checks log
//! output. Every run has a time limit, so a command that waits fails the case.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary of the package.
const BINARY: &str = env!("CARGO_BIN_EXE_sesslog");

/// The longest a run may take.
const TIME_LIMIT: Duration = Duration::from_secs(120);

const PASSPHRASE: &str = "correct horse battery staple";
const OTHER_PASSPHRASE: &str = "an entirely different phrase";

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

/// A file with this text in the directory.
fn write_file(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("the file is written");
    path
}

/// Runs the binary with exactly these variables, this standard input (empty
/// when `None`, closed at once) and a time limit.
fn run_with(args: &[&str], variables: &[(&str, &Path)], stdin: Option<&str>) -> Finished {
    let mut child = Command::new(BINARY)
        .env_clear()
        .envs(variables.iter().copied())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    let mut input = child.stdin.take().expect("standard input is piped");
    if let Some(text) = stdin {
        input
            .write_all(text.as_bytes())
            .expect("standard input is written");
    }
    drop(input);
    let started = Instant::now();
    loop {
        if child.try_wait().expect("the child is polled").is_some() {
            break;
        }
        if started.elapsed() > TIME_LIMIT {
            child.kill().expect("the child is killed");
            let _ = child.wait();
            panic!("{args:?} ran past its time limit");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().expect("the output is read");
    Finished {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// A key command with `SESSLOG_KEY_FILE` naming `key_file`.
fn key(key_file: &Path, args: &[&str], stdin: Option<&str>) -> Finished {
    let mut full = vec!["key"];
    full.extend_from_slice(args);
    run_with(&full, &[("SESSLOG_KEY_FILE", key_file)], stdin)
}

/// `key init` with the passphrase in `pass`; returns the recovery string.
fn init(key_file: &Path, pass: &Path) -> String {
    let pass = pass.to_str().expect("the path is text");
    let finished = key(key_file, &["init", "--passphrase-file", pass], None);
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    finished.stdout.trim_end().to_owned()
}

fn show(key_file: &Path, pass: &Path) -> Finished {
    let pass = pass.to_str().expect("the path is text");
    key(key_file, &["show", "--passphrase-file", pass], None)
}

fn no_temporary_file(key_file: &Path) {
    let mut name = key_file.as_os_str().to_owned();
    name.push(".new");
    assert!(!Path::new(&name).exists(), "{name:?} is left");
}

#[test]
fn init_then_show() {
    let dir = test_dir("init_then_show");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");

    let recovery = init(&key_file, &pass);
    assert!(recovery.starts_with("slkey1"), "{recovery}");
    assert!(!recovery.contains('\n'));
    let mode = fs::metadata(&key_file)
        .expect("the key file exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "{mode:o}");
    no_temporary_file(&key_file);

    let shown = show(&key_file, &pass);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    assert!(shown.stdout.starts_with("vault: "), "{}", shown.stdout);
    assert!(
        shown.stdout.contains("generations: k1\n"),
        "{}",
        shown.stdout
    );
    assert!(shown.stdout.contains("current: k1"), "{}", shown.stdout);
    assert!(!shown.stdout.contains(&recovery));
    assert!(!shown.stderr.contains(&recovery));
}

#[test]
fn export_then_import() {
    let dir = test_dir("export_then_import");
    let first = dir.join("first");
    let second = dir.join("second");
    fs::create_dir_all(&first).expect("the directory is made");
    fs::create_dir_all(&second).expect("the directory is made");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let other = write_file(&dir, "other", &format!("{OTHER_PASSPHRASE}\n"));
    let first_key = first.join("keyring");
    let second_key = second.join("keyring");

    let recovery = init(&first_key, &pass);
    let exported = key(
        &first_key,
        &["export", "--passphrase-file", pass.to_str().expect("text")],
        None,
    );
    assert_eq!(exported.code, Some(0), "{}", exported.stderr);
    assert_eq!(exported.stdout.trim_end(), recovery);

    let imported = key(
        &second_key,
        &[
            "import",
            "--recovery-stdin",
            "--passphrase-file",
            other.to_str().expect("text"),
        ],
        Some(&exported.stdout),
    );
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    assert_eq!(imported.stdout, "");
    no_temporary_file(&second_key);

    let before = show(&first_key, &pass);
    let after = show(&second_key, &other);
    assert_eq!(before.code, Some(0), "{}", before.stderr);
    assert_eq!(after.code, Some(0), "{}", after.stderr);
    assert_eq!(before.stdout, after.stdout);
}

#[test]
fn rotate() {
    let dir = test_dir("rotate");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    let first_recovery = init(&key_file, &pass);
    let before = show(&key_file, &pass);

    let rotated = key(
        &key_file,
        &["rotate", "--passphrase-file", pass.to_str().expect("text")],
        None,
    );
    assert_eq!(rotated.code, Some(0), "{}", rotated.stderr);
    let second_recovery = rotated.stdout.trim_end();
    assert!(second_recovery.starts_with("slkey1"), "{second_recovery}");
    assert_ne!(second_recovery, first_recovery);
    assert!(
        !rotated.stderr.is_empty(),
        "the change is said on standard error"
    );
    no_temporary_file(&key_file);

    let after = show(&key_file, &pass);
    assert_eq!(after.code, Some(0), "{}", after.stderr);
    let vault = |text: &str| text.lines().next().expect("a vault line").to_owned();
    assert_eq!(vault(&before.stdout), vault(&after.stdout));
    assert!(
        after.stdout.contains("generations: k1 k2\n"),
        "{}",
        after.stdout
    );
    assert!(after.stdout.contains("current: k2"), "{}", after.stdout);
}

#[test]
fn loose_key_file() {
    let dir = test_dir("loose_key_file");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    init(&key_file, &pass);
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).expect("the mode is set");

    let shown = show(&key_file, &pass);
    assert_eq!(shown.code, Some(1), "{}", shown.stderr);
    assert_eq!(shown.stdout, "");
}

#[test]
fn existing_key_file() {
    let dir = test_dir("existing_key_file");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    init(&key_file, &pass);
    let before = fs::read(&key_file).expect("the key file is read");

    let again = key(
        &key_file,
        &["init", "--passphrase-file", pass.to_str().expect("text")],
        None,
    );
    assert_eq!(again.code, Some(1), "{}", again.stderr);
    assert_eq!(again.stdout, "");
    assert_eq!(fs::read(&key_file).expect("the key file is read"), before);
    no_temporary_file(&key_file);
}

#[test]
fn busy() {
    let dir = test_dir("busy");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let pass_arg = pass.to_str().expect("text");

    // rotate, with a key file
    let key_file = dir.join("keyring");
    init(&key_file, &pass);
    let before = fs::read(&key_file).expect("the key file is read");
    let temporary = write_file(&dir, "keyring.new", "left by another command");
    let rotated = key(&key_file, &["rotate", "--passphrase-file", pass_arg], None);
    assert_eq!(rotated.code, Some(1), "{}", rotated.stderr);
    assert_eq!(rotated.stdout, "");
    assert_eq!(fs::read(&key_file).expect("the key file is read"), before);
    assert_eq!(
        fs::read_to_string(&temporary).expect("the temporary file is read"),
        "left by another command"
    );

    // init, with no key file
    let fresh = dir.join("fresh");
    let temporary = write_file(&dir, "fresh.new", "left by another command");
    let initiated = key(&fresh, &["init", "--passphrase-file", pass_arg], None);
    assert_eq!(initiated.code, Some(1), "{}", initiated.stderr);
    assert_eq!(initiated.stdout, "");
    assert!(!fresh.exists());
    assert_eq!(
        fs::read_to_string(&temporary).expect("the temporary file is read"),
        "left by another command"
    );
}

#[test]
fn wrong_passphrase() {
    let dir = test_dir("wrong_passphrase");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let other = write_file(&dir, "other", &format!("{OTHER_PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    let recovery = init(&key_file, &pass);

    let shown = show(&key_file, &other);
    assert_eq!(shown.code, Some(1), "{}", shown.stderr);
    assert_eq!(shown.stdout, "");
    for secret in [PASSPHRASE, OTHER_PASSPHRASE, recovery.as_str()] {
        assert!(!shown.stderr.contains(secret), "{}", shown.stderr);
    }
}

#[test]
fn failure_inside_the_lock() {
    let dir = test_dir("failure_inside_the_lock");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let other = write_file(&dir, "other", &format!("{OTHER_PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    init(&key_file, &pass);
    no_temporary_file(&key_file);
    let before = fs::read(&key_file).expect("the key file is read");

    let rotated = key(
        &key_file,
        &["rotate", "--passphrase-file", other.to_str().expect("text")],
        None,
    );
    assert_eq!(rotated.code, Some(1), "{}", rotated.stderr);
    assert_eq!(rotated.stdout, "");
    assert_eq!(fs::read(&key_file).expect("the key file is read"), before);
    no_temporary_file(&key_file);
}

#[test]
fn no_terminal_and_no_source() {
    let dir = test_dir("no_terminal_and_no_source");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));
    let key_file = dir.join("keyring");
    init(&key_file, &pass);

    let shown = key(&key_file, &["show"], None);
    assert_eq!(shown.code, Some(1), "{}", shown.stderr);
    assert_eq!(shown.stdout, "");
}

#[test]
fn default_place() {
    let dir = test_dir("default_place");
    let pass = write_file(&dir, "pass", &format!("{PASSPHRASE}\n"));

    let finished = run_with(
        &[
            "key",
            "init",
            "--passphrase-file",
            pass.to_str().expect("text"),
        ],
        &[("HOME", dir.as_path())],
        None,
    );
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
    assert!(
        dir.join(".config")
            .join("sesslog")
            .join("keyring")
            .is_file()
    );
}
