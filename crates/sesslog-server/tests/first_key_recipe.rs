//! The recipes `first-key` and `admin-job` of the Justfile, read and not run
//! (DEC-33, V-33): they call `fly` and `docker`, which a test does not.
//!
//! What is read is what the decision says of them: the token is drawn with no
//! network and shown before anything is started on the platform; the job is
//! given the digest alone; the recipe ends by saying whether the key is known
//! to be stored; no recipe sets a database URL; `admin-job` refuses `key first`
//! and `audit prune`. The tests need no `just`, no `fly` and no database.
#![cfg(unix)]

use std::fs;

/// The Justfile of the repository.
const JUSTFILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Justfile");

/// The words of the line `admin key first` fails with when the vault has a
/// usable admin key, which `first-key` looks for in the job's log.
const USABLE_ADMIN_TEXT: &str = "the vault has a usable admin key";

/// The text of one recipe: from its header line to the next line that starts at
/// the left margin and is not a comment or an attribute.
fn recipe(name: &str) -> String {
    let text = fs::read_to_string(JUSTFILE).expect("the Justfile is read");
    let mut lines = text.lines();
    let header = lines
        .by_ref()
        .find(|line| line.starts_with(&format!("{name} ")) || *line == format!("{name}:"))
        .unwrap_or_else(|| panic!("the recipe {name} is in the Justfile"));
    let mut body = vec![header.to_owned()];
    for line in lines {
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        body.push(line.to_owned());
    }
    body.join("\n")
}

/// The position of `needle` in `text`, which must be there.
fn at(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} is in the recipe:\n{text}"))
}

#[test]
fn the_token_is_drawn_with_no_network_and_shown_before_the_job_starts() {
    let first_key = recipe("first-key");
    let draw = at(&first_key, "--network none");
    assert!(first_key[draw..].contains("key draw"));
    let shown = at(&first_key, "echo \"$token\"");
    let job = at(&first_key, "scripts/fly-job.sh");
    assert!(draw < shown && shown < job, "draw, show, then the job");
}

#[test]
fn the_job_is_given_the_digest_alone_and_the_token_is_on_no_command_line() {
    let first_key = recipe("first-key");
    let job = &first_key[at(&first_key, "scripts/fly-job.sh")..];
    let command: String = job.lines().take(3).collect::<Vec<_>>().join("\n");
    assert!(command.contains("admin key first"), "{command}");
    assert!(command.contains("--digest \"$digest\""), "{command}");
    assert!(!command.contains("$token"), "{command}");
    for line in first_key.lines().filter(|line| line.contains("docker run")) {
        assert!(!line.contains("$token"), "{line}");
    }
}

#[test]
fn the_recipe_ends_by_saying_whether_the_key_is_known_to_be_stored() {
    let first_key = recipe("first-key");
    assert!(first_key.contains("the key is stored"));
    assert!(first_key.contains("it is not known whether the key is stored"));
    assert!(first_key.contains("nothing was stored"));
    assert!(
        first_key.contains(USABLE_ADMIN_TEXT),
        "the log's line that tells nothing was stored is looked for"
    );
    // A key stored unseen is found and revoked with the operator's job.
    assert!(first_key.contains("key list --vault"));
    assert!(first_key.contains("key revoke"));
}

#[test]
fn admin_job_runs_an_admin_command_in_the_services_image_and_refuses_two() {
    let admin_job = recipe("admin-job");
    assert!(
        admin_job.contains("job-target"),
        "the image the service runs"
    );
    assert!(admin_job.contains("-- admin \"$@\""));
    assert!(admin_job.contains("comes_after key first"));
    assert!(admin_job.contains("comes_after audit prune"));
    assert!(admin_job.contains("just first-key") && admin_job.contains("just audit-prune"));
}

#[test]
fn no_recipe_sets_a_database_url_or_a_credential() {
    for name in [
        "first-key",
        "admin-job",
        "job-target",
        "audit-prune",
        "deploy",
    ] {
        let text = recipe(name);
        for forbidden in [
            "SESSLOG_SERVER_DATABASE_URL=",
            "export SESSLOG_SERVER_DATABASE_URL",
            "postgres://",
            "PGPASSWORD=",
        ] {
            assert!(!text.contains(forbidden), "{name} has {forbidden}");
        }
    }
}
