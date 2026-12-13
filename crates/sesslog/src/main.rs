//! The `sesslog` command: parses arguments, calls the library, prints the
//! result. It is built only with the `cli` feature (on by default).
//!
//! The argument parser's definition, in `src/cli/mod.rs`, is the only
//! description of the commands: help, the command list and validation come from
//! it, not from a second hand-kept table. Structured input is read from a file
//! argument, not pasted into the command line. A secret is never an argument or
//! a variable of the environment: it is typed at a prompt, or read from a file
//! or from standard input.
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
//! reads the environment and asks whether standard input is a terminal; what it
//! reads goes to the commands as values.
//!
//! ```text
//! argv ──> cli::parse ──(usage error: clap prints it, exit 2)
//!   │
//!   └─> Cli
//!
//! SESSLOG_KEY_FILE, XDG_CONFIG_HOME, HOME, stdin is a terminal? ──> cli::Env
//! OsRandom ──> &mut dyn RandomSource
//!
//! cli::run(Cli, Env, rng) ──> Ok: exit 0
//!                         └─> Err: "sesslog: <error and its causes>" on stderr, exit 1
//! ```
//!
//! # Invariants
//!
//! - The environment is read here with `var_os` and nowhere else in the binary;
//!   `arch-lint.toml` denies `std::env` and `std::io::IsTerminal` under
//!   `src/cli/`.
//! - A usage error is printed by clap and exits with code 2, and a failure of
//!   a command exits with code 1. The exit codes and the output streams are in
//!   the "Command line" section of the crate doc.
//!
//! # Errors
//!
//! A failure of a command is one line on standard error that starts with
//! `sesslog:`, then the error and its causes. No error holds a passphrase or a
//! recovery string. The module docs of `cli::key_file` and `cli::secret_input`
//! say what each of their errors means.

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
