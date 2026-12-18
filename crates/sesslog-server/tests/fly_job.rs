//! The job script of a deploy, `scripts/fly-job.sh`, against a stand-in for
//! `fly`.
//!
//! The script starts one machine of the job's app, waits until it has stopped,
//! prints its log, removes it, and exits with the job's own exit code, which it
//! reads from the machine's exit event (DEC-32). Each test writes, into a
//! directory of its own, a `fly` that records its arguments in `calls.log` and
//! answers from files (`before.json` for the machines listed until a machine was
//! run, `after.json` after), and puts that directory first on the `PATH` of the
//! script. No platform is reached, and the tests need `bash` and `jq` and no
//! database.
//!
//! The machines are written as the platform shows them (the probe of DEC-32's
//! trial): an `exit` event holds `request.exit_event`, which holds `exit_code`
//! unless the code is 0.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The script under test.
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/fly-job.sh");

/// The image the job runs from, as the recipe names it.
const IMAGE: &str = "registry.fly.io/the-app:abc123";

/// What the stand-in's answer to `fly secrets list` holds. The script must never
/// ask for it, and it must be nowhere in what the script prints.
const SECRET: &str = "owner-password-canary";

/// The stand-in for `fly`: it records every call and answers from the files.
const STAND_IN: &str = r#"#!/usr/bin/env bash
d="@DIR@"
printf '%s\n' "$*" >> "$d/calls.log"
case "$1 $2" in
    "machine list")
        if [ -e "$d/started" ]; then cat "$d/after.json"; else cat "$d/before.json"; fi
        ;;
    "machine run")
        : > "$d/started"
        echo "machine created"
        ;;
    "machine destroy")
        ;;
    "secrets list")
        echo "@SECRET@"
        ;;
    *)
        if [ "$1" = logs ]; then
            echo "the log of the job"
        else
            echo "the stand-in does not know: $*" >&2
            exit 99
        fi
        ;;
esac
"#;

/// A directory with the stand-in in it, removed when the test ends.
struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    /// The stand-in, with `before` as the machines of the job's app until a
    /// machine is run and `after` from then on.
    fn new(before: &Value, after: &Value) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sesslog-fly-job-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).expect("a directory for the stand-in");
        let program = dir.join("fly");
        let text = STAND_IN
            .replace("@DIR@", dir.to_str().expect("a path of text"))
            .replace("@SECRET@", SECRET);
        fs::write(&program, text).expect("the stand-in is written");
        make_executable(&program);
        fs::write(dir.join("before.json"), before.to_string()).expect("before.json");
        fs::write(dir.join("after.json"), after.to_string()).expect("after.json");
        Self { dir }
    }

    /// The script, run with the stand-in first on its `PATH`, for the machine
    /// `job-migrate` of `the-app-job` in `nrt`, running `migrate`.
    fn command(&self, limit: &str) -> Command {
        let path = format!(
            "{}:{}",
            self.dir.display(),
            std::env::var("PATH").expect("a PATH")
        );
        let mut command = Command::new("bash");
        command
            .arg(SCRIPT)
            .args(["the-app-job", IMAGE, "job-migrate", "nrt", "--", "migrate"])
            .env("PATH", path)
            .env("FLY_JOB_POLL", "0.1")
            .env("FLY_JOB_LIMIT", limit)
            // What a deploy holds in its shell is never given to the script as
            // an argument, and the script reads none of it.
            .env("PGPASSWORD", SECRET)
            .stdin(Stdio::null());
        command
    }

    /// The calls the stand-in recorded, one per line.
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The position in the calls of the first one that starts with `prefix`.
    fn position(&self, prefix: &str) -> Option<usize> {
        self.calls()
            .iter()
            .position(|call| call.starts_with(prefix))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // arch-lint: allow(no-silent-result-drop) reason="removing the directory of a test is best effort in a Drop, and a leftover is in the temporary directory under a name of its own"
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("the stand-in is executable");
}

/// A machine as the platform lists it: `events` newest last by their times.
fn machine(id: &str, state: &str, events: &[Value]) -> Value {
    json!({ "id": id, "name": "job-migrate", "state": state, "events": events })
}

/// An exit event, with the code only when it is not 0, as the platform leaves it.
fn exit_event(time: u64, code: Option<i64>) -> Value {
    let mut exit = json!({ "guest_signal": -1, "signal": -1 });
    if let Some(code) = code {
        exit["exit_code"] = json!(code);
    }
    json!({
        "type": "exit",
        "status": "stopped",
        "timestamp": time,
        "request": { "exit_event": exit },
    })
}

fn start_event(time: u64) -> Value {
    json!({ "type": "start", "status": "started", "timestamp": time })
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn run(fixture: &Fixture, limit: &str) -> Output {
    fixture
        .command(limit)
        .output()
        .expect("bash runs the script")
}

/// The one call of the script that starts the machine, as `fly` is given it.
fn run_call() -> String {
    format!(
        "machine run {IMAGE} --app the-app-job --name job-migrate --region nrt \
         --restart no --detach -- migrate"
    )
}

#[test]
fn a_job_that_exits_0_passes_and_its_machine_is_removed() {
    // The exit event of a zero has no `exit_code`, as the platform leaves it.
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine(
            "new1",
            "stopped",
            &[start_event(1), exit_event(2, None)]
        )]),
    );
    let output = run(&fixture, "30");
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("the log of the job"));
    let calls = fixture.calls();
    assert!(calls.contains(&run_call()), "{calls:?}");
    assert!(
        calls.contains(&"machine destroy --force --app the-app-job new1".to_owned()),
        "{calls:?}"
    );
    assert!(
        calls.contains(&"logs --app the-app-job --machine new1 --no-tail".to_owned()),
        "{calls:?}"
    );
    // The machine is read before it is removed.
    let log = fixture.position("logs ").expect("the log is read");
    let removed = fixture.position("machine destroy").expect("it is removed");
    assert!(log < removed, "{calls:?}");
}

#[test]
fn a_job_that_exits_3_fails_naming_the_code_and_its_machine_is_removed() {
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine(
            "new1",
            "stopped",
            &[start_event(1), exit_event(2, Some(3))]
        )]),
    );
    let output = run(&fixture, "30");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("exited with code 3"),
        "{}",
        text(&output.stderr)
    );
    assert!(text(&output.stdout).contains("the log of the job"));
    assert!(
        fixture
            .calls()
            .contains(&"machine destroy --force --app the-app-job new1".to_owned())
    );
}

#[test]
fn the_last_exit_event_decides_whatever_the_order_of_the_events() {
    // Newest first, as the platform lists them: the later exit is 0.
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine(
            "new1",
            "stopped",
            &[exit_event(9, None), exit_event(2, Some(1)), start_event(1)]
        )]),
    );
    let output = run(&fixture, "30");
    assert!(output.status.success(), "{}", text(&output.stderr));
}

#[test]
fn a_machine_that_stays_started_past_the_limit_is_removed_and_the_job_fails() {
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine("new1", "started", &[start_event(1)])]),
    );
    let output = run(&fixture, "1");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("did not stop in time"),
        "{}",
        text(&output.stderr)
    );
    assert!(
        fixture
            .calls()
            .contains(&"machine destroy --force --app the-app-job new1".to_owned())
    );
}

#[test]
fn a_stopped_machine_of_the_same_name_is_removed_before_the_new_one_runs() {
    let fixture = Fixture::new(
        &json!([machine("old1", "stopped", &[exit_event(1, Some(1))])]),
        &json!([machine("new1", "stopped", &[exit_event(2, None)])]),
    );
    let output = run(&fixture, "30");
    assert!(output.status.success(), "{}", text(&output.stderr));
    let calls = fixture.calls();
    let old = calls
        .iter()
        .position(|call| call == "machine destroy --force --app the-app-job old1")
        .expect("the old machine is removed");
    let started = fixture.position("machine run").expect("the job is started");
    assert!(old < started, "{calls:?}");
}

#[test]
fn a_machine_of_the_same_name_in_another_state_is_left_alone_and_nothing_runs() {
    for state in ["started", "starting", "stopping", "created"] {
        let fixture = Fixture::new(
            &json!([machine("old1", state, &[start_event(1)])]),
            &json!([]),
        );
        let output = run(&fixture, "30");
        assert_eq!(output.status.code(), Some(1), "{state}");
        assert!(
            text(&output.stderr).contains("may still be running"),
            "{state}: {}",
            text(&output.stderr)
        );
        let calls = fixture.calls();
        assert!(
            calls.iter().all(
                |call| !call.starts_with("machine run") && !call.starts_with("machine destroy")
            ),
            "{state}: {calls:?}"
        );
    }
}

#[test]
fn a_stopped_machine_with_no_exit_event_is_a_failure() {
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine("new1", "stopped", &[start_event(1)])]),
    );
    let output = run(&fixture, "30");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("no exit event"),
        "{}",
        text(&output.stderr)
    );
    // The machine goes all the same.
    assert!(
        fixture
            .calls()
            .contains(&"machine destroy --force --app the-app-job new1".to_owned())
    );
}

#[test]
fn the_script_reads_and_prints_no_secret() {
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine("new1", "stopped", &[exit_event(2, Some(3))])]),
    );
    let output = run(&fixture, "30");
    assert!(!text(&output.stdout).contains(SECRET));
    assert!(!text(&output.stderr).contains(SECRET));
    let calls = fixture.calls();
    assert!(
        calls.iter().all(|call| !call.contains(SECRET)),
        "a secret reached fly: {calls:?}"
    );
    assert!(
        calls.iter().all(|call| !call.starts_with("secrets")),
        "the script asked for the secrets: {calls:?}"
    );
}

#[test]
fn a_signal_while_it_waits_removes_the_machine_it_started() {
    let fixture = Fixture::new(
        &json!([]),
        &json!([machine("new1", "started", &[start_event(1)])]),
    );
    let mut child = fixture
        .command("60")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("bash runs the script");
    // Waiting: the machine was run and has been read at least once more.
    let started = Instant::now();
    loop {
        let reads = fixture
            .calls()
            .iter()
            .filter(|call| call.starts_with("machine list"))
            .count();
        if fixture.position("machine run").is_some() && reads >= 3 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the script never began to wait: {:?}",
            fixture.calls()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let signalled = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(signalled.success());
    let finished = Instant::now();
    loop {
        if child.try_wait().expect("a status").is_some() {
            break;
        }
        assert!(
            finished.elapsed() < Duration::from_secs(20),
            "the script did not end after the signal"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().expect("the output");
    assert!(!output.status.success());
    assert!(
        fixture
            .calls()
            .contains(&"machine destroy --force --app the-app-job new1".to_owned()),
        "{:?}",
        fixture.calls()
    );
}

#[test]
fn arguments_missing_is_a_usage_error_and_runs_nothing() {
    let fixture = Fixture::new(&json!([]), &json!([]));
    let output = Command::new("bash")
        .arg(SCRIPT)
        .args(["the-app-job", IMAGE])
        .env(
            "PATH",
            format!(
                "{}:{}",
                fixture.dir.display(),
                std::env::var("PATH").expect("a PATH")
            ),
        )
        .output()
        .expect("bash runs the script");
    assert_eq!(output.status.code(), Some(2));
    assert!(fixture.calls().is_empty());
}
