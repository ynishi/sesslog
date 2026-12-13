//! The parser's definition of the command and the dispatch to the commands.
//!
//! The definition below is the list of commands. `main.rs` parses, reads the
//! environment into [`Env`] and calls [`run`]; nothing under `src/cli/` reads
//! the environment or asks whether standard input is a terminal.
//!
//! # Flow
//!
//! ```text
//! Cli ──> KeyFilePath::resolve(--key-file, Env)         one place decides the path
//!   │
//!   └──> SecretSource::resolve(flags, Env.stdin_is_terminal)   one place per secret
//!           │
//!           └──> key::{init, import, export, rotate, show}
//! ```
//!
//! # Invariants
//!
//! - A secret is never an argument. clap refuses two sources of one secret, and
//!   both secrets from standard input, as a usage error.
//! - The key file's variable is read by `main.rs` and given in [`Env`], not
//!   declared as a clap `env`, so the order of the flag and the variable is
//!   decided in [`KeyFilePath::resolve`] alone.
//!
//! # Errors
//!
//! [`run`] returns every failure as an [`anyhow::Error`] for `main.rs` to print.
//! The key commands refuse to run off Unix.

mod key;
mod key_file;
mod secret_input;

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use sesslog::crypto::RandomSource;

use key_file::{KeyFileError, KeyFilePath};
use secret_input::{SecretInputError, SecretSource};

/// The `sesslog` command.
#[derive(Debug, Parser)]
#[command(name = "sesslog", version, about)]
pub(crate) struct Cli {
    /// The key file, instead of the default place.
    #[arg(long, global = true, value_name = "PATH")]
    key_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage the keyring of a vault.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Create the keyring of a new vault and print its recovery string.
    Init(PassphraseArgs),
    /// Create the key file from a recovery string.
    Import {
        #[command(flatten)]
        recovery: RecoveryArgs,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Print the recovery string of the keyring in the key file.
    Export(PassphraseArgs),
    /// Add a generation and print the new recovery string.
    Rotate(PassphraseArgs),
    /// Print the vault identifier and the generations, and no secret.
    Show(PassphraseArgs),
}

/// Where a passphrase comes from, when not from the prompt.
#[derive(Debug, Args)]
#[group(multiple = false)]
struct PassphraseArgs {
    /// Read the passphrase from this file.
    #[arg(long, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,
    /// Read the passphrase from standard input.
    #[arg(long)]
    passphrase_stdin: bool,
}

/// Where a recovery string comes from, when not from the prompt.
#[derive(Debug, Args)]
#[group(multiple = false)]
struct RecoveryArgs {
    /// Read the recovery string from this file.
    #[arg(long, value_name = "PATH")]
    recovery_file: Option<PathBuf>,
    /// Read the recovery string from standard input.
    #[arg(long, conflicts_with = "passphrase_stdin")]
    recovery_stdin: bool,
}

impl PassphraseArgs {
    fn source(self, stdin_is_terminal: bool) -> Result<SecretSource, SecretInputError> {
        SecretSource::resolve(
            self.passphrase_file,
            self.passphrase_stdin,
            stdin_is_terminal,
        )
    }
}

impl RecoveryArgs {
    fn source(self, stdin_is_terminal: bool) -> Result<SecretSource, SecretInputError> {
        SecretSource::resolve(self.recovery_file, self.recovery_stdin, stdin_is_terminal)
    }
}

/// What `main.rs` read from the environment and the terminal.
pub(crate) struct Env {
    /// `SESSLOG_KEY_FILE`.
    pub(crate) key_file: Option<OsString>,
    /// `XDG_CONFIG_HOME`.
    pub(crate) xdg_config_home: Option<OsString>,
    /// `HOME`.
    pub(crate) home: Option<OsString>,
    /// Whether standard input is a terminal.
    pub(crate) stdin_is_terminal: bool,
}

/// Parses the arguments; a usage error is for the caller to print and exit on.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(args)
}

/// Runs the command.
///
/// # Errors
///
/// Every failure of a command, with its causes.
pub(crate) fn run(cli: Cli, env: Env, rng: &mut dyn RandomSource) -> anyhow::Result<()> {
    if cfg!(not(unix)) {
        return Err(KeyFileError::UnsupportedPlatform.into());
    }
    let Command::Key { command } = cli.command;
    let path = KeyFilePath::resolve(cli.key_file, env.key_file, env.xdg_config_home, env.home)?;
    let terminal = env.stdin_is_terminal;
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    match command {
        KeyCommand::Init(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::init(&path, &passphrase, rng, &mut out, &mut err)
        }
        KeyCommand::Import {
            recovery,
            passphrase,
        } => {
            let recovery = recovery.source(terminal)?;
            let passphrase = passphrase.source(terminal)?;
            key::import(&path, &recovery, &passphrase, rng, &mut err)
        }
        KeyCommand::Export(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::export(&path, &passphrase, &mut out)
        }
        KeyCommand::Rotate(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::rotate(&path, &passphrase, rng, &mut out, &mut err)
        }
        KeyCommand::Show(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::show(&path, &passphrase, &mut out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse_args(args: &[&str]) -> Result<Cli, clap::Error> {
        parse(args.iter().map(|arg| OsString::from(*arg)))
    }

    fn conflicts(args: &[&str]) -> bool {
        matches!(parse_args(args), Err(e) if e.kind() == ErrorKind::ArgumentConflict)
    }

    #[test]
    fn two_sources_of_one_passphrase_are_refused() {
        for command in ["init", "import", "export", "rotate", "show"] {
            let mut args = vec!["sesslog", "key", command];
            if command == "import" {
                args.push("--recovery-file=r");
            }
            args.extend(["--passphrase-file=p", "--passphrase-stdin"]);
            assert!(conflicts(&args), "{command}");
        }
    }

    #[test]
    fn two_sources_of_the_recovery_string_are_refused() {
        assert!(conflicts(&[
            "sesslog",
            "key",
            "import",
            "--recovery-file=r",
            "--recovery-stdin",
        ]));
    }

    #[test]
    fn both_secrets_on_standard_input_are_refused() {
        assert!(conflicts(&[
            "sesslog",
            "key",
            "import",
            "--recovery-stdin",
            "--passphrase-stdin",
        ]));
    }

    #[test]
    fn one_source_for_each_secret_is_accepted() {
        for args in [
            &["sesslog", "key", "init"][..],
            &["sesslog", "key", "init", "--passphrase-stdin"],
            &["sesslog", "key", "show", "--passphrase-file=p"],
            &[
                "sesslog",
                "key",
                "import",
                "--recovery-stdin",
                "--passphrase-file=p",
            ],
            &[
                "sesslog",
                "key",
                "import",
                "--recovery-file=r",
                "--passphrase-stdin",
            ],
            &["sesslog", "key", "rotate", "--key-file=k"],
            &["sesslog", "--key-file=k", "key", "export"],
        ] {
            assert!(parse_args(args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn a_secret_is_not_an_argument() {
        for flag in ["--passphrase=x", "--recovery=x", "--password=x"] {
            assert!(
                parse_args(&["sesslog", "key", "init", flag]).is_err(),
                "{flag}"
            );
        }
    }
}
