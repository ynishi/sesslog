//! The `sesslog` command: parses arguments, calls the library, prints the
//! result. It is built only with the `cli` feature (on by default).
//!
//! The argument parser's definition, in `src/cli/mod.rs`, is the only
//! description of the commands: help, the command list and validation come from
//! it, not from a second hand-kept table. Structured input is read from a file
//! argument, not pasted into the command line. No secret is an argument. The
//! secrets of the keyring (the passphrase and the recovery string) are never a
//! variable of the environment either: they are typed at a prompt, or read from
//! a file or from standard input. The API key of the service may be the
//! variable `SESSLOG_API_KEY`, though a file is the form to prefer, since every
//! child process inherits a variable.
//!
//! How the command is used is the "Command line" section of the crate doc in
//! `src/lib.rs`. A long-running process of the same user (the collector that
//! watches a harness's log) is a subcommand of this command. The service that
//! someone hosts for others is a package of its own, `sesslog-server`, with its
//! own binary.
//!
//! # Flow
//!
//! This file is the composition root. It is the one place of the binary that
//! reads the environment, asks the system for its host name and asks whether
//! standard input is a terminal; what it reads goes to the commands as values.
//!
//! ```text
//! argv ──> cli::parse ──(usage error: clap prints it, exit 2)
//!   │
//!   └─> Cli
//!
//! SESSLOG_KEY_FILE, XDG_CONFIG_HOME, HOME,
//! SESSLOG_STORE_URL, SESSLOG_API_KEY_FILE, SESSLOG_API_KEY,
//! CLAUDE_CONFIG_DIR, OPENCODE_DB, XDG_DATA_HOME,
//! the host name (whoami),
//! stdin is a terminal? ──> cli::Env
//! OsRandom ──> &mut dyn RandomSource
//!
//! cli::run(Cli, Env, rng) ──> Ok: exit 0
//!                         └─> Err: "sesslog: <error and its causes>" on stderr, exit 1
//! ```
//!
//! # Invariants
//!
//! - The command's own code reads the environment here, with `var_os`, and
//!   nowhere else in the binary (the loader of the system's root certificates,
//!   a dependency, also reads `SSL_CERT_FILE` and `SSL_CERT_DIR`);
//!   `arch-lint.toml` denies `std::env` and `std::io::IsTerminal` under
//!   `src/cli/`, and `std::env` also under `src/client/`. clap's `env`
//!   attribute is not used, so the order of each flag and variable is decided
//!   in one function over values. The variables are those of the key file
//!   (`SESSLOG_KEY_FILE`, `XDG_CONFIG_HOME`, `HOME`) and those of the store
//!   (`SESSLOG_STORE_URL`, `SESSLOG_API_KEY_FILE`, `SESSLOG_API_KEY`), and
//!   `CLAUDE_CONFIG_DIR`, which moves the directory of Claude Code's logs, and
//!   `OPENCODE_DB` and `XDG_DATA_HOME`, which say where OpenCode's database is.
//!   The host name is read here too, with `whoami`, and given as a value.
//! - No secret is an argument. The keyring's secrets are never a variable; the
//!   API key may be `SESSLOG_API_KEY`, and the file is the form to prefer.
//! - A usage error is printed by clap and exits with code 2, and a failure of
//!   a command exits with code 1. The exit codes and the output streams are in
//!   the "Command line" section of the crate doc.
//!
//! # Errors
//!
//! A failure of a command is one line on standard error that starts with
//! `sesslog:`, then the error and its causes. No error holds a passphrase, a
//! recovery string or an API key. The module docs of `cli::key_file`,
//! `cli::secret_input`, `cli::store_config`, `cli::store` and `cli::collect` say
//! what each of their errors means.

mod cli;

use std::io::IsTerminal;
use std::process::ExitCode;

use sesslog::random::OsRandom;

fn main() -> ExitCode {
    let cli = match cli::parse(std::env::args_os()) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    let env = cli::Env {
        key_file: std::env::var_os("SESSLOG_KEY_FILE"),
        xdg_config_home: std::env::var_os("XDG_CONFIG_HOME"),
        home: std::env::var_os("HOME"),
        store_url: std::env::var_os("SESSLOG_STORE_URL"),
        api_key_file: std::env::var_os("SESSLOG_API_KEY_FILE"),
        api_key: std::env::var_os("SESSLOG_API_KEY"),
        claude_config_dir: std::env::var_os("CLAUDE_CONFIG_DIR"),
        opencode_db: std::env::var_os("OPENCODE_DB"),
        xdg_data_home: std::env::var_os("XDG_DATA_HOME"),
        host: whoami::hostname(),
        stdin_is_terminal: std::io::stdin().is_terminal(),
    };
    let mut rng = OsRandom::new();
    match cli::run(cli, env, &mut rng) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sesslog: {error:#}");
            ExitCode::FAILURE
        }
    }
}
