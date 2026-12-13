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
//!   ├──> SecretSource::resolve(flags, Env.stdin_is_terminal)   one place per secret
//!   │       │
//!   │       └──> key::{init, import, export, rotate, show}
//!   │
//!   └──> a store command:
//!          StoreUrl::resolve(--store-url, Env)          one place decides the URL
//!          ApiKeySource::resolve(--api-key-file, Env)   one place decides the API key
//!            │
//!            └──> HttpStore ──> BlockingStore (a runtime of one thread, built here
//!                   │                          and only for these commands)
//!                   ├──> store::{sessions, get, scan, export, import}
//!                   │      (get and scan also open the keyring: SecretSource, KeyFilePath)
//!                   │
//!                   ├──> schema::schema: the same as scan (SecretSource, KeyFilePath,
//!                   │      key::open_keyring, store::check_vault), then the range scan of
//!                   │      store::BlockingStore::scan_range in pages of store::ENTRY_PAGE
//!                   │      ──> schema_report::SchemaReport (the module doc of `schema` has its flow)
//!                   │
//!                   ├──> collect claude-code: SecretSource, KeyFilePath, key::open_keyring,
//!                   │      Env.host, ClaudeCodeDir::resolve(--dir, Env), the system clock,
//!                   │      Filter::new(--include.., --exclude..)
//!                   │      ──> collect::run (the module doc of `collect` has its flow)
//!                   ├──> collect antigravity-cli: the same, with
//!                   │      AntigravityDir::resolve(--dir, Env.home)
//!                   └──> collect opencode: the same, and
//!                          OpencodeConfig::resolve(--db.., Env) in place of the directory
//!
//!   a collect command with --dry-run: no store command is reached; only
//!     Filter::new, the directory (or OpencodeConfig::resolve), and
//!     collect::dry_run ──> the document on standard output
//! ```
//!
//! # Invariants
//!
//! - No secret is an argument. clap refuses two sources of one secret, and both
//!   secrets from standard input, as a usage error. The API key has no flag
//!   that takes its text: it is a file (`--api-key-file`) or the variable
//!   `SESSLOG_API_KEY`. The passphrase and the recovery string are never read
//!   from the environment.
//! - The variables are read by `main.rs` and given in [`Env`], not declared as
//!   a clap `env`, so the order of each flag and variable is decided in one
//!   function: [`KeyFilePath::resolve`], [`StoreUrl::resolve`] and
//!   [`ApiKeySource::resolve`].
//! - The commands that need no store (`key`) build no runtime and read no
//!   store configuration, and the commands that need one read it before they
//!   ask for a passphrase.
//! - `export`, `import` and `sessions` take no passphrase: they carry sealed
//!   entries or the store's own metadata, and open nothing. `get`, `scan` and
//!   `schema` open entries, so they take one and check first that the keyring
//!   and the API key are of one vault.
//! - A `collect` command is a variant of [`CollectCommand`] and a module of
//!   `collect`; the host name and the variables that say where a harness keeps
//!   its logs are read by `main.rs` and given in [`Env`], like the other
//!   variables.
//! - A `collect` command takes `--include`, `--exclude` and `--dry-run`, the same
//!   three on each harness. With `--dry-run` the arm resolves the directory or
//!   the databases and nothing else: it reads no store configuration, API key,
//!   keyring or passphrase (a passphrase flag given with it is accepted and
//!   unread) and uses no host name or clock, so a scheduled command line takes
//!   `--dry-run` as it is. A pattern that cannot be one is a usage error.
//!
//! # Errors
//!
//! [`run`] returns every failure as an [`anyhow::Error`] for `main.rs` to print.
//! The commands refuse to run off Unix. A `401` or a `403` of the service is
//! reported with where the API key was read from, never the key.

mod collect;
mod key;
mod key_file;
mod schema;
mod schema_report;
mod secret_input;
mod store;
mod store_config;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use sesslog::client::{ClientError, HttpStore, Timeouts};
use sesslog::crypto::RandomSource;
use sesslog::domain::{EntryId, SessionKey, Source, StreamKey};
use sesslog::infra::stream::binary_from_text;

use collect::{
    AntigravityDir, ClaudeCodeDir, DbArg, Filter, OpencodeConfig, Pattern, parse_db_arg,
};
use key_file::{KeyFileError, KeyFilePath};
use schema_report::KindKey;
use secret_input::{SecretInputError, SecretSource};
use store::BlockingStore;
use store_config::{ApiKeySource, KeyOrigin, StoreUrl};

/// The `sesslog` command.
#[derive(Debug, Parser)]
#[command(name = "sesslog", version, about)]
pub(crate) struct Cli {
    /// The key file, instead of the default place.
    #[arg(long, global = true, value_name = "PATH")]
    key_file: Option<PathBuf>,
    /// The URL of the service, instead of `SESSLOG_STORE_URL`.
    #[arg(long, global = true, value_name = "URL")]
    store_url: Option<String>,
    /// The file that holds the API key, instead of `SESSLOG_API_KEY_FILE` or
    /// `SESSLOG_API_KEY`.
    #[arg(long, global = true, value_name = "PATH")]
    api_key_file: Option<PathBuf>,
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
    /// List the sessions of the vault of the API key, newest first, as JSON
    /// Lines.
    Sessions {
        /// Print at most this many sessions.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        limit: Option<u32>,
    },
    /// Print one entry, opened, as one JSON document.
    Get {
        /// The entry identifier, as base64url text.
        #[arg(value_name = "ENTRY", value_parser = parse_entry_id)]
        entry: EntryId,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Print the entries of one session, opened, as JSON Lines, in the
    /// session's order.
    Scan {
        /// The harness the session came from, by its canonical name.
        #[arg(long, value_name = "SOURCE", value_parser = parse_source)]
        source: Source,
        /// Only this stream of the session, as base64url text.
        #[arg(long, value_name = "STREAM_KEY", value_parser = parse_stream_key)]
        stream: Option<StreamKey>,
        /// The blind key of the session, as base64url text.
        #[arg(value_name = "SESSION_KEY", value_parser = parse_session_key)]
        session_key: SessionKey,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Print the kinds, keys and JSON types of the stored entries, per source
    /// and source version, and what each version changed, as one JSON document.
    Schema {
        /// The top-level key whose value names the kind of an entry.
        #[arg(
            long,
            value_name = "KEY",
            default_value = "type",
            value_parser = parse_kind_key
        )]
        kind_key: KindKey,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Write every entry of the vault of the API key to a new file, sealed as
    /// it is stored.
    Export {
        /// The file to create; an existing file is refused.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Store the entries of an export file in the vault the file names.
    Import {
        /// The file `export` wrote.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Read a harness's log, seal each entry and store it.
    Collect {
        #[command(subcommand)]
        command: CollectCommand,
    },
}

#[derive(Debug, Subcommand)]
enum CollectCommand {
    /// Collect the transcripts of Claude Code, one entry for each line.
    ClaudeCode {
        /// The directory of the project directories, instead of
        /// `$CLAUDE_CONFIG_DIR/projects`, or `projects` in the directory
        /// `.claude` of `$HOME`.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Collect the full transcripts of Antigravity CLI, one entry for each
    /// line, with the parent of each conversation.
    AntigravityCli {
        /// The directory of the harness, instead of `.gemini/antigravity-cli`
        /// in `$HOME`.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Collect the sessions of OpenCode, one entry for each row of its
    /// databases.
    Opencode {
        /// A database to read, with the profile it is read under; repeat the
        /// flag for more. Without any, the database OpenCode itself uses:
        /// `$OPENCODE_DB`, else `opencode.db` in `opencode` of
        /// `$XDG_DATA_HOME`, or of `.local/share` in `$HOME`.
        #[arg(
            long = "db",
            value_name = "[PROFILE=]PATH",
            value_parser = parse_db_arg
        )]
        db: Vec<DbArg>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        #[command(flatten)]
        filter: FilterArgs,
    },
}

/// The flags every collector takes to select sessions: the same three, with the
/// same meaning, on each. The crate doc's collecting section says what a
/// pattern is and what a selection name is.
#[derive(Debug, Args)]
struct FilterArgs {
    /// Select only the sessions whose name matches PATTERN, a name of
    /// `/`-separated parts anchored at its first part, with `*` and `?` in a
    /// part; repeat the flag for more. Write a value that starts with `-` as
    /// `--include=PATTERN`. `--dry-run` lists the names.
    #[arg(
        long = "include",
        value_name = "PATTERN",
        value_parser = Pattern::parse,
        allow_hyphen_values = true
    )]
    include: Vec<Pattern>,
    /// Leave out the sessions whose name matches PATTERN, written as for
    /// `--include`; it wins over an include, in any order.
    #[arg(
        long = "exclude",
        value_name = "PATTERN",
        value_parser = Pattern::parse,
        allow_hyphen_values = true
    )]
    exclude: Vec<Pattern>,
    /// Count what would be sent, by selection name, and send nothing: no
    /// store, API key, keyring or passphrase is read.
    #[arg(long)]
    dry_run: bool,
}

impl FilterArgs {
    /// The filter the flags give, and whether the run is a dry run.
    fn into_parts(self) -> (Filter, bool) {
        (Filter::new(self.include, self.exclude), self.dry_run)
    }
}

/// An entry identifier of the command line.
fn parse_entry_id(text: &str) -> Result<EntryId, String> {
    let bytes = binary_from_text(text).map_err(|error| error.to_string())?;
    EntryId::try_from(bytes.as_slice()).map_err(|error| error.to_string())
}

/// A session key of the command line.
fn parse_session_key(text: &str) -> Result<SessionKey, String> {
    let bytes = binary_from_text(text).map_err(|error| error.to_string())?;
    SessionKey::try_from(bytes.as_slice()).map_err(|error| error.to_string())
}

/// A stream key of the command line.
fn parse_stream_key(text: &str) -> Result<StreamKey, String> {
    let bytes = binary_from_text(text).map_err(|error| error.to_string())?;
    StreamKey::try_from(bytes.as_slice()).map_err(|error| error.to_string())
}

/// A source of the command line, by its canonical name.
fn parse_source(text: &str) -> Result<Source, String> {
    text.parse::<Source>().map_err(|error| error.to_string())
}

/// A kind key of the command line: not empty, and at most 128 bytes.
fn parse_kind_key(text: &str) -> Result<KindKey, String> {
    KindKey::new(text)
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
    /// `SESSLOG_STORE_URL`.
    pub(crate) store_url: Option<OsString>,
    /// `SESSLOG_API_KEY_FILE`.
    pub(crate) api_key_file: Option<OsString>,
    /// `SESSLOG_API_KEY`.
    pub(crate) api_key: Option<OsString>,
    /// `CLAUDE_CONFIG_DIR`.
    pub(crate) claude_config_dir: Option<OsString>,
    /// `OPENCODE_DB`.
    pub(crate) opencode_db: Option<OsString>,
    /// `XDG_DATA_HOME`.
    pub(crate) xdg_data_home: Option<OsString>,
    /// The host name of the system, or why it could not be read. A command
    /// that seals an entry fails when it is an error, naming the cause.
    pub(crate) host: Result<String, whoami::Error>,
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
    let Cli {
        key_file,
        store_url,
        api_key_file,
        command,
    } = cli;
    let Env {
        key_file: key_file_var,
        xdg_config_home,
        home,
        store_url: store_url_var,
        api_key_file: api_key_file_var,
        api_key: api_key_var,
        claude_config_dir,
        opencode_db,
        xdg_data_home,
        host,
        stdin_is_terminal: terminal,
    } = env;
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    match command {
        Command::Key { command } => {
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home)?;
            run_key(command, &path, terminal, rng, &mut out, &mut err)
        }
        Command::Sessions { limit } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            store::sessions(&store, limit, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Export { output } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            store::export(&store, &output, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Import { file } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            store::import(&store, &file, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Get { entry, passphrase } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home)?;
            let keyring = key::open_keyring(&path, &pass)?;
            store::check_vault(&store, &keyring)
                .and_then(|()| store::get_entry(&store, &keyring, entry, &mut out))
                .map_err(|error| explain(error, &origin))
        }
        Command::Scan {
            source,
            stream,
            session_key,
            passphrase,
        } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home)?;
            let keyring = key::open_keyring(&path, &pass)?;
            let scan = sesslog::app::SessionScan {
                source,
                session_key,
                stream_key: stream,
            };
            store::check_vault(&store, &keyring)
                .and_then(|()| store::scan_entries(&store, &keyring, scan, &mut out).map(|_| ()))
                .map_err(|error| explain(error, &origin))
        }
        Command::Schema {
            kind_key,
            passphrase,
        } => {
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home)?;
            let keyring = key::open_keyring(&path, &pass)?;
            store::check_vault(&store, &keyring)
                .and_then(|()| {
                    schema::schema(&store, &keyring, kind_key, store::ENTRY_PAGE, &mut out)
                })
                .map_err(|error| explain(error, &origin))
        }
        Command::Collect {
            command:
                CollectCommand::ClaudeCode {
                    dir,
                    passphrase,
                    filter,
                },
        } => {
            let (filter, dry_run) = filter.into_parts();
            if dry_run {
                let dir = ClaudeCodeDir::resolve(dir, claude_config_dir, home)?;
                return collect::dry_run(
                    Source::ClaudeCode,
                    &filter,
                    |sink| collect::collect_claude_code(&dir, &filter, sink),
                    &mut out,
                    &mut err,
                );
            }
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home.clone())?;
            let keyring = key::open_keyring(&path, &pass)?;
            let host = collect::host_name(host)?;
            let dir = ClaudeCodeDir::resolve(dir, claude_config_dir, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                keyring: &keyring,
                rng,
                clock: &mut clock,
                host,
                diag: &mut err,
            };
            collect::run(
                context,
                Source::ClaudeCode,
                &filter,
                |sink| collect::collect_claude_code(&dir, &filter, sink),
                &mut out,
            )
            .map_err(|error| explain(error, &origin))
        }
        Command::Collect {
            command:
                CollectCommand::AntigravityCli {
                    dir,
                    passphrase,
                    filter,
                },
        } => {
            let (filter, dry_run) = filter.into_parts();
            if dry_run {
                let dir = AntigravityDir::resolve(dir, home)?;
                return collect::dry_run(
                    Source::AntigravityCli,
                    &filter,
                    |sink| collect::collect_antigravity(&dir, &filter, sink),
                    &mut out,
                    &mut err,
                );
            }
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home.clone())?;
            let keyring = key::open_keyring(&path, &pass)?;
            let host = collect::host_name(host)?;
            let dir = AntigravityDir::resolve(dir, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                keyring: &keyring,
                rng,
                clock: &mut clock,
                host,
                diag: &mut err,
            };
            collect::run(
                context,
                Source::AntigravityCli,
                &filter,
                |sink| collect::collect_antigravity(&dir, &filter, sink),
                &mut out,
            )
            .map_err(|error| explain(error, &origin))
        }
        Command::Collect {
            command:
                CollectCommand::Opencode {
                    db,
                    passphrase,
                    filter,
                },
        } => {
            let (filter, dry_run) = filter.into_parts();
            if dry_run {
                let config = OpencodeConfig::resolve(db, opencode_db, xdg_data_home, home)?;
                return collect::dry_run(
                    Source::OpenCode,
                    &filter,
                    |sink| collect::collect_opencode(&config, &filter, sink),
                    &mut out,
                    &mut err,
                );
            }
            let (store, origin) = open_store(
                store_url,
                api_key_file,
                store_url_var,
                api_key_file_var,
                api_key_var,
            )?;
            let pass = passphrase.source(terminal)?;
            let path = KeyFilePath::resolve(key_file, key_file_var, xdg_config_home, home.clone())?;
            let keyring = key::open_keyring(&path, &pass)?;
            let host = collect::host_name(host)?;
            let config = OpencodeConfig::resolve(db, opencode_db, xdg_data_home, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                keyring: &keyring,
                rng,
                clock: &mut clock,
                host,
                diag: &mut err,
            };
            collect::run(
                context,
                Source::OpenCode,
                &filter,
                |sink| collect::collect_opencode(&config, &filter, sink),
                &mut out,
            )
            .map_err(|error| explain(error, &origin))
        }
    }
}

/// Runs a key command.
fn run_key(
    command: KeyCommand,
    path: &KeyFilePath,
    terminal: bool,
    rng: &mut dyn RandomSource,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    match command {
        KeyCommand::Init(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::init(path, &passphrase, rng, out, err)
        }
        KeyCommand::Import {
            recovery,
            passphrase,
        } => {
            let recovery = recovery.source(terminal)?;
            let passphrase = passphrase.source(terminal)?;
            key::import(path, &recovery, &passphrase, rng, err)
        }
        KeyCommand::Export(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::export(path, &passphrase, out)
        }
        KeyCommand::Rotate(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::rotate(path, &passphrase, rng, out, err)
        }
        KeyCommand::Show(passphrase) => {
            let passphrase = passphrase.source(terminal)?;
            key::show(path, &passphrase, out)
        }
    }
}

/// Settles the store URL and the API key, and starts the store: the commands
/// that reach a service call it before they ask for a passphrase. It also
/// returns where the key was read from, to name in a refusal.
fn open_store(
    url_flag: Option<String>,
    key_flag: Option<PathBuf>,
    url_var: Option<OsString>,
    key_file_var: Option<OsString>,
    key_var: Option<OsString>,
) -> anyhow::Result<(BlockingStore<HttpStore>, KeyOrigin)> {
    let url = StoreUrl::resolve(url_flag.as_deref(), url_var.as_deref())?;
    let source = ApiKeySource::resolve(key_flag, key_file_var, key_var)?;
    let origin = source.origin();
    let token = source.load()?;
    let http = HttpStore::new(url, token, Timeouts::DEFAULT)?;
    let store =
        BlockingStore::new(http).context("the runtime of the store commands did not start")?;
    Ok((store, origin))
}

/// Says where the API key was read from when the service refused it (`401`
/// or `403`), and leaves any other error as it is. It names the flag, the
/// variable or the file, never the key.
fn explain(error: anyhow::Error, origin: &KeyOrigin) -> anyhow::Error {
    let refused = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ClientError>(),
            Some(ClientError::Status {
                status: 401 | 403,
                ..
            })
        )
    });
    if refused {
        error.context(format!(
            "the service refused the API key read from {origin}"
        ))
    } else {
        error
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

    /// 32 bytes of zeros as the text of an entry identifier.
    fn entry_text() -> String {
        "A".repeat(43)
    }

    /// 16 bytes of zeros as the text of a session or stream key.
    fn key_text() -> String {
        "A".repeat(22)
    }

    fn kind_of(args: &[&str]) -> Option<ErrorKind> {
        parse_args(args).err().map(|error| error.kind())
    }

    #[test]
    fn the_five_store_commands_parse() {
        let entry = entry_text();
        let key = key_text();
        let cases: Vec<Vec<&str>> = vec![
            vec!["sesslog", "sessions"],
            vec!["sesslog", "sessions", "--limit", "5"],
            vec!["sesslog", "get", &entry],
            vec!["sesslog", "get", &entry, "--passphrase-file=p"],
            vec!["sesslog", "get", &entry, "--passphrase-stdin"],
            vec!["sesslog", "scan", "--source", "claude-code", &key],
            vec![
                "sesslog",
                "scan",
                "--source",
                "claude-code",
                "--stream",
                &key,
                &key,
                "--passphrase-file=p",
            ],
            vec!["sesslog", "export", "--output", "out.jsonl"],
            vec!["sesslog", "import", "in.jsonl"],
        ];
        for args in cases {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_a_usage_error() {
        let entry = entry_text();
        let key = key_text();
        for args in [
            vec!["sesslog", "sessions", "--limit", "0"],
            vec!["sesslog", "sessions", "--limit", "many"],
            vec!["sesslog", "get", "not base64!"],
            vec!["sesslog", "get", "AAAA"],
            vec!["sesslog", "scan", "--source", "not-a-harness", &key],
            vec!["sesslog", "scan", "--source", "claude-code", "AAAA"],
            vec![
                "sesslog",
                "scan",
                "--source",
                "claude-code",
                "--stream",
                "AAAA",
                &key,
            ],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::ValueValidation), "{args:?}");
        }
        assert_eq!(
            kind_of(&["sesslog", "scan", &key]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "export"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "import"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "get"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert!(conflicts(&[
            "sesslog",
            "get",
            &entry,
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
    }

    #[test]
    fn export_import_and_sessions_take_no_passphrase_source() {
        for args in [
            vec!["sesslog", "export", "--output", "o", "--passphrase-file=p"],
            vec!["sesslog", "export", "--output", "o", "--passphrase-stdin"],
            vec!["sesslog", "import", "f", "--passphrase-file=p"],
            vec!["sesslog", "import", "f", "--passphrase-stdin"],
            vec!["sesslog", "sessions", "--passphrase-file=p"],
            vec!["sesslog", "sessions", "--passphrase-stdin"],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::UnknownArgument), "{args:?}");
        }
    }

    #[test]
    fn the_collect_command_parses_with_a_directory_and_a_passphrase_source() {
        for args in [
            vec!["sesslog", "collect", "claude-code"],
            vec!["sesslog", "collect", "claude-code", "--dir", "d"],
            vec!["sesslog", "collect", "claude-code", "--passphrase-file=p"],
            vec!["sesslog", "collect", "claude-code", "--passphrase-stdin"],
            vec![
                "sesslog",
                "--store-url=https://x.example",
                "collect",
                "claude-code",
                "--dir=d",
                "--passphrase-file=p",
            ],
        ] {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_antigravity_collect_command_parses_with_a_directory_and_a_passphrase_source() {
        for args in [
            vec!["sesslog", "collect", "antigravity-cli"],
            vec!["sesslog", "collect", "antigravity-cli", "--dir", "d"],
            vec![
                "sesslog",
                "collect",
                "antigravity-cli",
                "--passphrase-file=p",
            ],
            vec![
                "sesslog",
                "collect",
                "antigravity-cli",
                "--passphrase-stdin",
            ],
            vec![
                "sesslog",
                "--store-url=https://x.example",
                "collect",
                "antigravity-cli",
                "--dir=d",
                "--passphrase-file=p",
            ],
        ] {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_opencode_command_parses_repeated_databases_and_a_passphrase_source() {
        for args in [
            vec!["sesslog", "collect", "opencode"],
            vec!["sesslog", "collect", "opencode", "--db", "a.db"],
            vec!["sesslog", "collect", "opencode", "--db=work=/a/b.db"],
            vec![
                "sesslog",
                "collect",
                "opencode",
                "--db",
                "one=/a.db",
                "--db",
                "/b.db",
                "--passphrase-file=p",
            ],
        ] {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn a_malformed_database_of_the_opencode_command_is_a_usage_error() {
        for value in ["", "=x", "p=", "bad profile=x"] {
            assert_eq!(
                kind_of(&["sesslog", "collect", "opencode", "--db", value]),
                Some(ErrorKind::ValueValidation),
                "{value:?}"
            );
        }
        assert!(conflicts(&[
            "sesslog",
            "collect",
            "opencode",
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
    }

    #[test]
    fn the_collect_command_refuses_what_it_does_not_take() {
        assert!(conflicts(&[
            "sesslog",
            "collect",
            "claude-code",
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
        assert!(conflicts(&[
            "sesslog",
            "collect",
            "antigravity-cli",
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
        assert!(conflicts(&[
            "sesslog",
            "collect",
            "opencode",
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
        assert!(parse_args(&["sesslog", "collect"]).is_err());
        assert!(parse_args(&["sesslog", "collect", "no-such-harness"]).is_err());
        assert_eq!(
            kind_of(&["sesslog", "collect", "claude-code", "--passphrase=x"]),
            Some(ErrorKind::UnknownArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "collect", "antigravity-cli", "--passphrase=x"]),
            Some(ErrorKind::UnknownArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "collect", "opencode", "--passphrase=x"]),
            Some(ErrorKind::UnknownArgument)
        );
    }

    /// The harnesses' collect commands, by their names.
    const COLLECTORS: [&str; 3] = ["claude-code", "antigravity-cli", "opencode"];

    /// The includes, the excludes and the dry run a collect command parsed to.
    fn selection(args: &[&str]) -> (Vec<String>, Vec<String>, bool) {
        let cli = parse_args(args).unwrap();
        let Command::Collect { command } = cli.command else {
            panic!("not a collect command: {args:?}");
        };
        let (CollectCommand::ClaudeCode { filter, .. }
        | CollectCommand::AntigravityCli { filter, .. }
        | CollectCommand::Opencode { filter, .. }) = command;
        let texts = |patterns: &[Pattern]| -> Vec<String> {
            patterns.iter().map(|p| p.as_str().to_owned()).collect()
        };
        (
            texts(&filter.include),
            texts(&filter.exclude),
            filter.dry_run,
        )
    }

    #[test]
    fn every_collector_takes_include_exclude_and_dry_run_with_one_meaning() {
        for collector in COLLECTORS {
            let base = ["sesslog", "collect", collector];
            assert_eq!(selection(&base), (vec![], vec![], false), "{collector}");
            let mut args = base.to_vec();
            args.extend([
                "--include",
                "a",
                "--exclude=b/c",
                "--include=*/d",
                "--exclude",
                "e?",
                "--dry-run",
            ]);
            assert_eq!(
                selection(&args),
                (
                    vec!["a".to_owned(), "*/d".to_owned()],
                    vec!["b/c".to_owned(), "e?".to_owned()],
                    true
                ),
                "{collector}"
            );
        }
    }

    #[test]
    fn a_pattern_that_starts_with_a_dash_is_taken_attached_or_apart() {
        for collector in COLLECTORS {
            for args in [
                vec!["sesslog", "collect", collector, "--include=-a-b"],
                vec!["sesslog", "collect", collector, "--include", "-a-b"],
            ] {
                assert_eq!(selection(&args).0, vec!["-a-b".to_owned()], "{args:?}");
            }
            for args in [
                vec!["sesslog", "collect", collector, "--exclude=-a-b/-s"],
                vec!["sesslog", "collect", collector, "--exclude", "-a-b/-s"],
            ] {
                assert_eq!(selection(&args).1, vec!["-a-b/-s".to_owned()], "{args:?}");
            }
        }
    }

    #[test]
    fn a_flag_where_a_pattern_is_expected_is_a_usage_error_and_not_a_run() {
        for collector in COLLECTORS {
            for flag in ["--include", "--exclude"] {
                assert!(
                    parse_args(&["sesslog", "collect", collector, flag, "--dry-run"]).is_err(),
                    "{collector} {flag}"
                );
                assert!(
                    parse_args(&["sesslog", "collect", collector, &format!("{flag}=--x")]).is_err(),
                    "{collector} {flag}"
                );
            }
        }
    }

    #[test]
    fn a_malformed_pattern_is_a_usage_error() {
        for collector in COLLECTORS {
            for value in ["", "/", "/a", "a/", "a//b", "--a", "--"] {
                for flag in ["--include", "--exclude"] {
                    let attached = format!("{flag}={value}");
                    assert_eq!(
                        kind_of(&["sesslog", "collect", collector, &attached]),
                        Some(ErrorKind::ValueValidation),
                        "{collector} {attached:?}"
                    );
                }
            }
            // A name that starts with `--` is written with `?` first.
            assert!(parse_args(&["sesslog", "collect", collector, "--include=?-x"]).is_ok());
        }
    }

    #[test]
    fn a_dry_run_takes_a_passphrase_flag_and_the_flags_of_a_run() {
        for collector in COLLECTORS {
            for args in [
                vec!["sesslog", "collect", collector, "--dry-run"],
                vec![
                    "sesslog",
                    "collect",
                    collector,
                    "--dry-run",
                    "--passphrase-file=p",
                ],
                vec![
                    "sesslog",
                    "collect",
                    collector,
                    "--passphrase-stdin",
                    "--dry-run",
                ],
                vec![
                    "sesslog",
                    "--store-url=https://x.example",
                    "collect",
                    collector,
                    "--dry-run",
                    "--include=-a",
                ],
            ] {
                assert!(selection(&args).2, "{args:?}");
            }
            // Two sources of one passphrase stay refused with it.
            assert!(conflicts(&[
                "sesslog",
                "collect",
                collector,
                "--dry-run",
                "--passphrase-file=p",
                "--passphrase-stdin",
            ]));
        }
    }

    #[test]
    fn no_collector_takes_a_flag_named_after_a_harnesss_grouping() {
        for collector in COLLECTORS {
            for flag in ["--project=a", "--session=a", "--project", "--session"] {
                assert_eq!(
                    kind_of(&["sesslog", "collect", collector, flag]),
                    Some(ErrorKind::UnknownArgument),
                    "{collector} {flag}"
                );
            }
        }
    }

    #[test]
    fn the_schema_command_parses_with_a_kind_key_and_a_passphrase_source() {
        for args in [
            vec!["sesslog", "schema"],
            vec!["sesslog", "schema", "--kind-key", "kind"],
            vec!["sesslog", "schema", "--kind-key=kind"],
            vec!["sesslog", "schema", "--passphrase-file=p"],
            vec!["sesslog", "schema", "--passphrase-stdin"],
            vec![
                "sesslog",
                "--store-url=https://x.example",
                "schema",
                "--kind-key=role",
                "--passphrase-file=p",
            ],
        ] {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_schema_command_refuses_what_it_does_not_take() {
        let long = "k".repeat(129);
        for args in [
            vec!["sesslog", "schema", "--kind-key", ""],
            vec!["sesslog", "schema", "--kind-key", &long],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::ValueValidation), "{args:?}");
        }
        assert!(conflicts(&[
            "sesslog",
            "schema",
            "--passphrase-file=p",
            "--passphrase-stdin",
        ]));
        assert_eq!(
            kind_of(&["sesslog", "schema", "--passphrase=x"]),
            Some(ErrorKind::UnknownArgument)
        );
        assert!(parse_args(&["sesslog", "schema", "extra"]).is_err());
    }

    #[test]
    fn the_store_flags_are_global_and_no_flag_takes_a_token() {
        for args in [
            vec!["sesslog", "--store-url=https://x.example", "sessions"],
            vec!["sesslog", "sessions", "--store-url=https://x.example"],
            vec!["sesslog", "--api-key-file=k", "import", "f"],
            vec![
                "sesslog",
                "export",
                "--output",
                "o",
                "--api-key-file",
                "k",
                "--store-url",
                "https://x.example",
            ],
        ] {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
        for flag in [
            "--api-key=x",
            "--api-key",
            "--token=x",
            "--api-token=x",
            "--key=x",
        ] {
            assert!(
                parse_args(&["sesslog", "sessions", flag]).is_err(),
                "{flag}"
            );
        }
    }
}
