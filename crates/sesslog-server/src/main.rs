//! The `sesslog-server` command: reads its configuration, starts the service of
//! the library, and runs until it is stopped; applies the migrations; and
//! administers API keys and audit events straight on the database.
//!
//! How the service is configured and run, the commands with their exit codes and
//! the database role each needs, and how the first key of a vault is made are in
//! the crate doc in `src/lib.rs`. This module is the only place that reads the
//! environment, the system clock and the signals; the library takes the values.
//!
//! # Flow
//!
//! ```text
//! parse_cli (clap; flags and their environment variables; whether `serve` was given a burst)
//!   │ a usage error: exit 2, printed by clap
//!   ▼
//! every command opens its pool through open_pool:
//!   URL + DatabaseTls::from_settings + connect_options (module database_tls) ──> the pool
//!   │ a refused TLS setting, or a failed connection explained: exit 1, before any request
//!   ▼
//! migrate pool ──> PgStore::open (applies the migrations)                       the owner role
//! serve   logging ──> ServeArgs::limits (Limits::new checks the six settings together; refused: exit 1)
//!           ──> pool ──> PgStore::connect (checks them) ──> with_read_timeout(the request's time)
//!           ──> http::router ──> http::serve (own accept loop)
//!                                                                      │ SIGINT / SIGTERM
//!                                                                      ▼ graceful shutdown
//! admin   pool ──> PgStore::connect ──> deployment_reach() ──┬─ key issue / list / revoke:
//!                                                             │     keys::issue_key / KeyStore::{list_keys, revoke_key}
//!                                                             │     issue: the token alone on stdout, the record on stderr
//!                                                             ├─ audit list:  AuditLog::list_events ──> a line each, newest first
//!                                                             ├─ audit prune: PgStore::prune_audit_events(cut-off from the clock)
//!                                                             │                the owner role
//!                                                             └─ derive:      PgStore::derive_again(vault or every vault)
//!                                                                              ──> the counts on stdout
//!                           exit 0 done, 1 failed (database, refused input, key not found, a role that
//!                           may not prune), 2 usage
//! ```
//!
//! # Invariants
//!
//! - The database URL is read from the environment only, because a flag would
//!   show it in the process list. It is held in a type whose `Debug` hides it,
//!   and is never logged or put in an error. The role of a command is the one
//!   the URL names: the binary has no second URL.
//! - How the connection to the database is protected is decided once, by the
//!   `DatabaseTls` of the module `database_tls`, from the two TLS settings and
//!   the environment, and `open_pool` is its one caller: no command reads or sets
//!   TLS anywhere else. `verify-full` is the default and `disable` is the one way
//!   out, which writes a warning line on standard error for every command and
//!   nothing on standard output. The facts of sqlx this rests on are listed in
//!   the doc of that module, to be checked again on every upgrade of sqlx.
//! - Only `migrate` applies a migration: `serve` and `admin` check them and
//!   write nothing.
//! - The token of a key issued by the command is printed on standard output
//!   alone, on one line, so that it can be piped into a secret store; everything
//!   else is on standard error.
//! - The command's reach is the deployment's: `PgStore::deployment_reach` is
//!   the one way to it, and this is its one caller.
//! - The limits of a request are six settings, each a flag and a variable, whose
//!   defaults are the constants of the library and written nowhere else. They are
//!   made into one `Limits` by the library's `Limits::new`, once, when `serve`
//!   starts; zero is refused wherever a number is taken, and `--key-rate off` is
//!   the one way to turn a limit off.
//! - The clock is read here and passed to the library as a value, the cut-off of
//!   a prune included.
//!
//! # Errors
//!
//! A failure is printed as a line on standard error with its causes, and the
//! exit code is 1. `anyhow` is used here and nowhere in the library, which has
//! typed errors.

mod database_tls;

use std::env::VarError;
use std::error::Error as StdError;
use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use database_tls::{
    CA_FILE_VARIABLE, ConnectFailure, DatabaseTls, PGSSL_VARIABLES, TLS_VARIABLE, TlsMode,
    connect_options, explain_connect_error,
};
use sesslog_core::domain::{DomainError, Timestamp, VaultId};
use sesslog_core::infra::stream::{FieldError, time_from_text, time_to_text};
use sesslog_server::PgStore;
use sesslog_server::audit::{ActorKind, AuditEventId, AuditEventIdError, AuditLog, RecordedEvent};
use sesslog_server::auth::{
    ApiKey, EnvError, KeyId, KeyIdError, KeyLabel, LabelError, Scope, ScopeError, Scopes, TokenEnv,
};
use sesslog_server::http::{
    self, ByteSize, DEFAULT_BODY_MEMORY_MIB, DEFAULT_BODY_READ_SECS, DEFAULT_HEADER_READ_SECS,
    DEFAULT_KEY_BURST, DEFAULT_KEY_RATE_PER_SECOND, DEFAULT_REQUEST_SECS, KeyRate, Limits,
    MAX_LIMIT, ServiceOptions, router,
};
use sesslog_server::keys::{IssueRequest, KeyStore, RevokeOutcome, issue_key};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

/// The environment variable that names the database. It holds a secret, so it
/// is never a flag.
const DATABASE_URL_VARIABLE: &str = "SESSLOG_SERVER_DATABASE_URL";

/// The environment variable of the log filter.
const LOG_VARIABLE: &str = "SESSLOG_SERVER_LOG";

/// The filter when [`LOG_VARIABLE`] is not set.
const DEFAULT_LOG_FILTER: &str = "info";

/// How long audit events are kept by default, in days.
const DEFAULT_KEEP_DAYS: u32 = 365;

/// The microseconds in a day.
const MICROS_PER_DAY: i64 = 86_400_000_000;

/// The sesslog server.
#[derive(Debug, Parser)]
#[command(name = "sesslog-server", version, about)]
struct Cli {
    #[command(flatten)]
    settings: Settings,
    #[command(subcommand)]
    command: Command,
}

/// The settings every command takes. Each has a flag and an environment
/// variable; the database URL has the variable only.
#[derive(Debug, Args)]
struct Settings {
    /// The address `serve` listens on. Behind a proxy that terminates TLS, keep
    /// it loopback or private.
    #[arg(
        long,
        env = "SESSLOG_SERVER_LISTEN",
        default_value = "127.0.0.1:8080",
        global = true
    )]
    listen: SocketAddr,
    /// The most connections the pool opens: it bounds the requests that reach
    /// the database at once, and every authenticated request also takes one for
    /// a moment to record the key's last use.
    #[arg(
        long,
        env = "SESSLOG_SERVER_DB_MAX_CONNECTIONS",
        default_value_t = 16,
        global = true
    )]
    db_max_connections: u32,
    /// How long a request waits for a connection of the pool, in seconds.
    #[arg(
        long,
        env = "SESSLOG_SERVER_DB_ACQUIRE_TIMEOUT_SECS",
        default_value_t = 30,
        global = true
    )]
    db_acquire_timeout_secs: u64,
    /// How the connection to PostgreSQL is protected: `verify-full` (TLS, the
    /// certificate checked up to a trusted CA and against the host of the
    /// database URL) or `disable` (a plain connection, which a warning
    /// reports). The keys of TLS in the database URL and the PGSSL* variables
    /// are refused: this is the one source.
    #[arg(
        long = "database-tls",
        env = TLS_VARIABLE,
        value_enum,
        default_value_t = TlsMode::VerifyFull,
        global = true
    )]
    database_tls: TlsMode,
    /// A PEM file of CA certificates to trust, besides the system's store, for
    /// the connection to PostgreSQL. It is read when a command starts. Not
    /// with `--database-tls disable`.
    #[arg(
        long = "database-ca-file",
        env = CA_FILE_VARIABLE,
        global = true
    )]
    database_ca_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Apply the migrations. Run it with the owner role, at the time you
    /// choose: `serve` and `admin` only check them.
    Migrate,
    /// Serve the HTTP API until SIGINT or SIGTERM.
    Serve(ServeArgs),
    /// Administer the service straight on the database.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

/// What `serve` takes beside the settings of every command: the limits of a
/// request. Each has a flag and an environment variable, none is secret, and the
/// defaults are the constants of the library (`sesslog_server::http::DEFAULT_*`),
/// written nowhere else. The six are checked together by `Limits::new` before
/// `serve` connects to the database.
#[derive(Debug, Args)]
struct ServeArgs {
    /// How long a connection has to send the head of a request, in seconds, 1 to
    /// 3600. A connection that does not is closed without an answer.
    #[arg(
        long,
        env = "SESSLOG_SERVER_HEADER_READ_TIMEOUT_SECS",
        default_value_t = DEFAULT_HEADER_READ_SECS,
        value_parser = parse_positive
    )]
    header_read_timeout_secs: u64,
    /// How long the body of a batch has to arrive, in seconds, 1 to 3600, from the
    /// start of the handler. Past it the answer is 408.
    #[arg(
        long,
        env = "SESSLOG_SERVER_BODY_READ_TIMEOUT_SECS",
        default_value_t = DEFAULT_BODY_READ_SECS,
        value_parser = parse_positive
    )]
    body_read_timeout_secs: u64,
    /// How long a request has to be answered, in seconds, 1 to 3600 and longer than
    /// the body's. Past it the answer is 503.
    #[arg(
        long,
        env = "SESSLOG_SERVER_REQUEST_TIMEOUT_SECS",
        default_value_t = DEFAULT_REQUEST_SECS,
        value_parser = parse_positive
    )]
    request_timeout_secs: u64,
    /// The memory the request bodies held at once may use, in MiB: from one body of
    /// the worst case (some 705 MiB) to 65536.
    #[arg(
        long,
        env = "SESSLOG_SERVER_BODY_MEMORY_MIB",
        default_value_t = DEFAULT_BODY_MEMORY_MIB,
        value_parser = parse_positive
    )]
    body_memory_mib: u64,
    /// The requests a second one key may make, or `off` for no rate: the one way
    /// to turn the limit off.
    #[arg(
        long,
        env = "SESSLOG_SERVER_KEY_RATE",
        default_value_t = KeyRateSetting::PerSecond(DEFAULT_KEY_RATE_PER_SECOND),
        value_parser = parse_key_rate
    )]
    key_rate: KeyRateSetting,
    /// How many requests one key may make at once from rest. A burst given
    /// explicitly, by flag or variable, is refused with `--key-rate off`.
    #[arg(
        long,
        env = "SESSLOG_SERVER_KEY_BURST",
        default_value_t = DEFAULT_KEY_BURST,
        value_parser = parse_positive_burst
    )]
    key_burst: u32,
    /// Whether the burst was given and not defaulted: clap does not say, so
    /// `parse_cli` asks `ArgMatches::value_source`.
    #[arg(skip)]
    key_burst_given: bool,
}

/// Parses the command line and the environment. It is `Cli::parse` with one
/// more fact: whether `serve` was given a burst, which its default would hide.
fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut matches = Cli::command().try_get_matches_from(args)?;
    let given = matches
        .subcommand_matches("serve")
        .and_then(|serve| serve.value_source("key_burst"))
        .is_some_and(|source| source != ValueSource::DefaultValue);
    let mut cli = Cli::from_arg_matches_mut(&mut matches)
        .map_err(|error| error.format(&mut Cli::command()))?;
    if let Command::Serve(serve) = &mut cli.command {
        serve.key_burst_given = given;
    }
    Ok(cli)
}

/// The rate of a key as it is written: requests a second, or `off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRateSetting {
    Off,
    PerSecond(u32),
}

impl fmt::Display for KeyRateSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::PerSecond(per_second) => write!(f, "{per_second}"),
        }
    }
}

fn parse_positive(text: &str) -> Result<u64, String> {
    match text.parse::<u64>() {
        Ok(number) if number > 0 => Ok(number),
        _ => Err("a whole number above zero".to_owned()),
    }
}

fn parse_positive_burst(text: &str) -> Result<u32, String> {
    match text.parse::<u32>() {
        Ok(number) if number > 0 => Ok(number),
        _ => Err("a whole number above zero".to_owned()),
    }
}

fn parse_key_rate(text: &str) -> Result<KeyRateSetting, String> {
    if text == "off" {
        return Ok(KeyRateSetting::Off);
    }
    match text.parse::<u32>() {
        Ok(number) if number > 0 => Ok(KeyRateSetting::PerSecond(number)),
        _ => Err("`off` or a whole number above zero".to_owned()),
    }
}

impl ServeArgs {
    /// The limits these settings make, checked together by `Limits::new`. A value
    /// that cannot work is refused with its setting named.
    fn limits(&self) -> Result<Limits> {
        let key_rate = match (self.key_rate, self.key_burst_given) {
            (KeyRateSetting::Off, true) => {
                bail!("--key-burst cannot be given with --key-rate off")
            }
            (KeyRateSetting::Off, false) => KeyRate::Off,
            (KeyRateSetting::PerSecond(per_second), _) => KeyRate::PerKey {
                per_second: NonZeroU32::new(per_second).context("--key-rate must be above zero")?,
                burst: NonZeroU32::new(self.key_burst).context("--key-burst must be above zero")?,
            },
        };
        let body_memory = ByteSize::from_mib(self.body_memory_mib)
            .context("--body-memory-mib must be above zero and not overflow")?;
        Limits::new(
            Duration::from_secs(self.header_read_timeout_secs),
            Duration::from_secs(self.body_read_timeout_secs),
            Duration::from_secs(self.request_timeout_secs),
            body_memory,
            key_rate,
        )
        .context("the limits of a request are refused")
    }
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Issue, list and revoke API keys.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// List and prune the audit events.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Derive again the tags that are behind this binary's rules: those made by
    /// rules of a lower version and those no rules have derived yet, after an
    /// upgrade whose rules changed, and once on a store that held entries
    /// before it had tags. Tags of a higher version and tags added by a person
    /// or an agent are left alone.
    Derive(DeriveArgs),
}

#[derive(Debug, Args)]
struct DeriveArgs {
    /// The vault to derive; without it, every vault.
    #[arg(long, value_parser = parse_vault)]
    vault: Option<VaultId>,
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// List the audit events of one vault, or of every vault, newest first.
    List(AuditListArgs),
    /// Delete the audit events older than a number of days. Run it with the
    /// owner role: the runtime role may not delete.
    Prune(PruneArgs),
}

#[derive(Debug, Args)]
struct AuditListArgs {
    /// The vault to list; without it, every event, those of unknown tokens
    /// included.
    #[arg(long, value_parser = parse_vault)]
    vault: Option<VaultId>,
    /// List the events below this event identifier, to go on from a page.
    #[arg(long, value_parser = parse_event_id)]
    before: Option<AuditEventId>,
    /// How many events to print: 1 to 1000.
    #[arg(long, value_parser = parse_limit, default_value = "100")]
    limit: NonZeroU32,
}

#[derive(Debug, Args)]
struct PruneArgs {
    /// Keep the events of this many days, and delete the older ones.
    #[arg(long, default_value_t = DEFAULT_KEEP_DAYS)]
    keep_days: u32,
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Issue a key. The token is printed alone on standard output, once; the
    /// key's record goes to standard error.
    Issue(IssueArgs),
    /// List the keys of one vault, or of every vault.
    List(ListArgs),
    /// Revoke a key of any vault. Revoking twice keeps the first time.
    Revoke(RevokeArgs),
}

#[derive(Debug, Args)]
struct IssueArgs {
    /// The vault the key reaches: a UUID the operator chooses for it, which the
    /// client is given beside the key and writes in its store configuration.
    #[arg(long, value_parser = parse_vault)]
    vault: VaultId,
    /// What a person calls the key: 1 to 100 characters, no control character.
    #[arg(long, value_parser = parse_label)]
    label: KeyLabel,
    /// What the key may do: ingest, read or admin. Give it once for each scope.
    #[arg(long = "scope", required = true, value_parser = parse_scope)]
    scopes: Vec<Scope>,
    /// When the key stops working, as YYYY-MM-DDTHH:MM:SS.ffffffZ. It must be
    /// in the future. Without it the key does not expire.
    #[arg(long, value_parser = parse_time)]
    expires_at: Option<Timestamp>,
    /// The environment label of the token: 1 to 16 characters of a-z and 0-9.
    /// The default is live.
    #[arg(long, value_parser = parse_env)]
    env: Option<TokenEnv>,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// The vault to list; without it, every vault.
    #[arg(long, value_parser = parse_vault)]
    vault: Option<VaultId>,
}

#[derive(Debug, Args)]
struct RevokeArgs {
    /// The identifier of the key.
    #[arg(value_parser = parse_key_id)]
    key_id: KeyId,
}

fn parse_vault(text: &str) -> Result<VaultId, DomainError> {
    text.parse()
}

fn parse_label(text: &str) -> Result<KeyLabel, LabelError> {
    KeyLabel::new(text)
}

fn parse_scope(text: &str) -> Result<Scope, ScopeError> {
    text.parse()
}

fn parse_time(text: &str) -> Result<Timestamp, FieldError> {
    time_from_text(text)
}

fn parse_env(text: &str) -> Result<TokenEnv, EnvError> {
    TokenEnv::new(text)
}

fn parse_key_id(text: &str) -> Result<KeyId, KeyIdError> {
    text.parse()
}

fn parse_event_id(text: &str) -> Result<AuditEventId, AuditEventIdError> {
    text.parse()
}

fn parse_limit(text: &str) -> Result<NonZeroU32, String> {
    const MESSAGE: &str = "the limit is a whole number from 1 to 1000";
    let limit: u32 = text.parse().map_err(|_| MESSAGE.to_owned())?;
    if limit > MAX_LIMIT {
        return Err(MESSAGE.to_owned());
    }
    NonZeroU32::new(limit).ok_or_else(|| MESSAGE.to_owned())
}

/// The database URL, which may hold a password. Its `Debug` shows none of it.
struct DatabaseUrl(String);

impl DatabaseUrl {
    /// Reads the URL from the environment.
    fn from_environment() -> Result<Self> {
        match std::env::var(DATABASE_URL_VARIABLE) {
            Ok(url) => Ok(Self(url)),
            Err(VarError::NotPresent) => {
                bail!("{DATABASE_URL_VARIABLE} is not set: it names the PostgreSQL database")
            }
            Err(VarError::NotUnicode(_)) => bail!("{DATABASE_URL_VARIABLE} is not text"),
        }
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DatabaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseUrl(..)")
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_cli(std::env::args_os()) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sesslog-server: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Migrate => migrate(&cli.settings).await,
        Command::Serve(args) => serve(&cli.settings, &args).await,
        Command::Admin {
            command: AdminCommand::Key { command },
        } => key_command(&cli.settings, command).await,
        Command::Admin {
            command: AdminCommand::Audit { command },
        } => audit_command(&cli.settings, command).await,
        Command::Admin {
            command: AdminCommand::Derive(args),
        } => derive_command(&cli.settings, &args).await,
    }
}

/// `admin derive`: the tags that are behind this binary's rules, derived again,
/// and the count of what it wrote on standard output.
async fn derive_command(settings: &Settings, args: &DeriveArgs) -> Result<()> {
    let store = connect_store(settings).await?;
    let done = store
        .derive_again(args.vault)
        .await
        .context("the tags could not be derived again")?;
    println!(
        "derived again: {} entries, {} sessions",
        done.entries, done.sessions
    );
    Ok(())
}

/// The microseconds of a duration, saturating.
fn micros_of(duration: Duration) -> i64 {
    // arch-lint: allow(no-silent-result-drop) reason="a duration too long for an i64 of microseconds saturates by design"
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

/// The system clock as a time of the domain: the one place the service reads it.
fn system_clock() -> Timestamp {
    let micros = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(after) => micros_of(after),
        Err(before) => micros_of(before.duration()).saturating_neg(),
    };
    match Timestamp::from_unix_micros(micros) {
        Ok(time) => time,
        Err(_) if micros < 0 => Timestamp::MIN,
        Err(_) => Timestamp::MAX,
    }
}

/// Starts the log subscriber from `SESSLOG_SERVER_LOG`, `info` by default.
fn init_logging() -> Result<()> {
    let directive = match std::env::var(LOG_VARIABLE) {
        Ok(directive) => directive,
        Err(VarError::NotPresent) => DEFAULT_LOG_FILTER.to_owned(),
        Err(VarError::NotUnicode(_)) => bail!("{LOG_VARIABLE} is not text"),
    };
    let filter = EnvFilter::try_new(&directive)
        .with_context(|| format!("{LOG_VARIABLE} is not a log filter"))?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|error| anyhow::anyhow!("cannot start logging: {error}"))
}

/// The names of the `PGSSL*` variables that are present in the environment, which
/// the TLS setting refuses.
fn present_pgssl_variables() -> Vec<&'static str> {
    PGSSL_VARIABLES
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect()
}

/// Opens the pool of the database the URL names, as the role the URL names. It
/// is the one place a pool is built, and so the one place the protection of the
/// connection is applied: a refused TLS setting fails before any connection is
/// attempted, `disable` writes its warning, and a failed handshake is explained.
async fn open_pool(settings: &Settings) -> Result<sqlx::PgPool> {
    let url = DatabaseUrl::from_environment()?;
    // The CA file is read here, off the runtime's threads.
    let mode = settings.database_tls;
    let ca_file = settings.database_ca_file.clone();
    let pg_ssl_env = present_pgssl_variables();
    let tls = tokio::task::spawn_blocking(move || {
        DatabaseTls::from_settings(mode, ca_file.as_deref(), &pg_ssl_env)
    })
    .await
    .context("the TLS settings of the database could not be read")??;
    let options = connect_options(&url, &tls)?;
    if tls.is_disabled() {
        eprintln!(
            "sesslog-server: warning: the connection to the database is not encrypted \
             ({TLS_VARIABLE}=disable)"
        );
    }
    // Written only by `serve`, the one command that starts logging first.
    tracing::info!(database_tls = tls.mode_name(), "connecting to the database");
    let opened = PgPoolOptions::new()
        .max_connections(settings.db_max_connections)
        .acquire_timeout(Duration::from_secs(settings.db_acquire_timeout_secs))
        .connect_with(options)
        .await;
    match opened {
        Ok(pool) => Ok(pool),
        Err(error) => match explain_connect_error(&error, &tls) {
            ConnectFailure::Explained(message) => {
                bail!("cannot connect to the database: {message}")
            }
            ConnectFailure::Unexplained => Err(error).context("cannot connect to the database"),
        },
    }
}

/// Opens the pool and the store, which checks the migrations and applies none.
/// A database that does not hold them is refused, with what to run.
async fn connect_store(settings: &Settings) -> Result<PgStore> {
    let pool = open_pool(settings).await?;
    PgStore::connect(pool)
        .await
        .context("the database does not hold the migrations this binary embeds")
}

/// Applies the migrations, with the role the URL names, which must be able to
/// create and change tables and to create the extension `pg_trgm` (a role that
/// has `CREATE` on the database may; otherwise a superuser makes the extension
/// once beforehand).
///
/// A migration that waited for a lock on a table in use and did not get it in
/// time (the database's error code `55P03`) is told apart from the rest
/// ([`explain_migration_failure`]).
async fn migrate(settings: &Settings) -> Result<()> {
    let pool = open_pool(settings).await?;
    PgStore::open(pool)
        .await
        .map_err(explain_migration_failure)?;
    println!("the migrations are applied");
    Ok(())
}

/// The database's error code for a lock not had within `lock_timeout`.
const LOCK_NOT_AVAILABLE: &str = "55P03";

/// Whether `error` or one of its sources is the database saying a lock was not
/// had in time. The code is read from the error the migration failed with, which
/// the errors above it carry as their source.
fn is_lock_wait(error: &(dyn StdError + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        let code = error
            .downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error)
            .and_then(|database| database.code());
        if code.is_some_and(|code| code == LOCK_NOT_AVAILABLE) {
            return true;
        }
        current = error.source();
    }
    false
}

/// What a failed `migrate` says. A migration that gave up waiting for a lock
/// changed nothing and left no record, so it is run again, when little arrives;
/// any other failure is a role that may not do what a migration needs, or a
/// database that failed.
fn explain_migration_failure<E>(error: E) -> anyhow::Error
where
    E: StdError + Send + Sync + 'static,
{
    let message = if is_lock_wait(&error) {
        "a migration waited for a lock on a table that is in use and did not get it in time; \
         it changed nothing: run `sesslog-server migrate` again, when little arrives"
    } else {
        "the migrations could not be applied (the role must be able to create tables \
         and the extension pg_trgm)"
    };
    anyhow::Error::new(error).context(message)
}

/// Serves the HTTP API until SIGINT or SIGTERM. The limits are checked first,
/// together, so a setting that cannot work stops `serve` before it connects to
/// anything. The connections are drained on the signal; a batch still being put
/// after its request was answered `503` is cut with the process, and its
/// transaction rolled back.
async fn serve(settings: &Settings, args: &ServeArgs) -> Result<()> {
    init_logging()?;
    let limits = args.limits()?;
    // A read the answer of which would come after the request's time is
    // stopped in the database, as the request is stopped by the router.
    let store = connect_store(settings)
        .await?
        .with_read_timeout(Duration::from_secs(args.request_timeout_secs));
    let app = router(store, ServiceOptions::new(system_clock).with_limits(limits));
    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot listen on {}", settings.listen))?;
    tracing::info!(listen = %settings.listen, "serving");
    http::serve(listener, app, &limits, shutdown_signal())
        .await
        .context("the server failed")
}

/// Resolves when the process is told to stop.
async fn shutdown_signal() {
    tokio::select! {
        () = interrupt() => {}
        () = terminate() => {}
    }
    tracing::info!("shutting down");
}

async fn interrupt() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => {}
        Err(error) => {
            tracing::error!(%error, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(unix)]
async fn terminate() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminated) => {
            terminated.recv().await;
        }
        Err(error) => {
            tracing::error!(%error, "cannot listen for SIGTERM");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn terminate() {
    std::future::pending::<()>().await;
}

/// The line `key list` prints for a key, and `key issue` prints on standard
/// error: identifier, vault, prefix, label, scopes, created, expires, revoked,
/// last used and issued by, separated by tabs, with `-` for what is absent.
/// These are the fields of the HTTP key body.
fn record_line(key: &ApiKey) -> String {
    let show = |time: Option<Timestamp>| time.map_or_else(|| "-".to_owned(), time_to_text);
    let issued_by = key
        .issued_by
        .map_or_else(|| "-".to_owned(), |issuer| issuer.to_string());
    [
        key.key_id.to_string(),
        key.vault.to_string(),
        key.prefix.to_string(),
        key.label.to_string(),
        key.scopes.names().join(","),
        time_to_text(key.created_at),
        show(key.expires_at),
        show(key.revoked_at),
        show(key.last_used_at),
        issued_by,
    ]
    .join("\t")
}

/// The line `audit list` prints for an event: identifier, time, kind, outcome,
/// vault, actor (the key's identifier, or `command`), target key, scope and
/// granted scopes, separated by tabs, with `-` for what the event does not have.
fn event_line(recorded: &RecordedEvent) -> String {
    let event = recorded.event();
    // arch-lint: allow(no-silent-result-drop) reason="an Option, not a Result: a field the event does not have prints as a dash"
    let or_dash = |text: Option<String>| text.unwrap_or_else(|| "-".to_owned());
    let actor = match (event.actor_key(), event.actor_kind()) {
        (Some(key), _) => key.to_string(),
        (None, ActorKind::Command) => ActorKind::Command.as_str().to_owned(),
        (None, _) => "-".to_owned(),
    };
    [
        recorded.id().to_string(),
        time_to_text(event.occurred_at()),
        event.kind().as_str().to_owned(),
        event.outcome().as_str().to_owned(),
        or_dash(event.vault().map(|vault| vault.to_string())),
        actor,
        or_dash(event.target_key().map(|key| key.to_string())),
        or_dash(event.scope().map(|scope| scope.to_string())),
        or_dash(
            event
                .granted_scopes()
                .map(|scopes| scopes.names().join(",")),
        ),
    ]
    .join("\t")
}

/// The time before which an audit event is older than `keep_days` days at `now`:
/// the cut-off of a prune. A number of days that reaches before the domain's
/// first time cuts off nothing.
fn prune_cutoff(now: Timestamp, keep_days: u32) -> Timestamp {
    let back = i64::from(keep_days).saturating_mul(MICROS_PER_DAY);
    // arch-lint: allow(no-silent-result-drop) reason="a cut-off before the domain's first time cuts off nothing, so it is the first time by design"
    Timestamp::from_unix_micros(now.unix_micros().saturating_sub(back)).unwrap_or(Timestamp::MIN)
}

/// Runs an audit command, going to the database directly.
async fn audit_command(settings: &Settings, command: AuditCommand) -> Result<()> {
    let store = connect_store(settings).await?;
    match command {
        AuditCommand::List(args) => {
            let page = match args.vault {
                Some(vault) => {
                    let reach = store.deployment_reach().for_vault(vault);
                    store.list_events(&reach, args.before, args.limit).await
                }
                None => {
                    let reach = store.deployment_reach();
                    store.list_events(&reach, args.before, args.limit).await
                }
            }
            .context("the audit events could not be listed")?;
            for event in page.events() {
                println!("{}", event_line(event));
            }
            if let Some(next) = page.next_before() {
                eprintln!("more events follow: go on with --before {next}");
            }
        }
        AuditCommand::Prune(args) => {
            let cutoff = prune_cutoff(system_clock(), args.keep_days);
            let reach = store.deployment_reach();
            let removed = store
                .prune_audit_events(&reach, cutoff)
                .await
                .context("the audit events could not be pruned: this needs the owner role")?;
            println!(
                "pruned {removed} audit events older than {}",
                time_to_text(cutoff)
            );
        }
    }
    Ok(())
}

/// Runs a key command, going to the database directly.
async fn key_command(settings: &Settings, command: KeyCommand) -> Result<()> {
    let store = connect_store(settings).await?;
    match command {
        KeyCommand::Issue(args) => {
            let reach = store.deployment_reach().for_vault(args.vault);
            // The label is an Option, not a Result: the default is `live`.
            let env = args.env.unwrap_or_default();
            let request = IssueRequest {
                label: args.label,
                scopes: Scopes::new(args.scopes)?,
                expires_at: args.expires_at,
                env,
            };
            let issued = issue_key(&store, &reach, system_clock(), request)
                .await
                .context("the key could not be issued")?;
            println!("{}", issued.token().expose());
            eprintln!("{}", record_line(issued.key()));
        }
        KeyCommand::List(args) => {
            let keys = match args.vault {
                Some(vault) => {
                    let reach = store.deployment_reach().for_vault(vault);
                    store.list_keys(&reach).await
                }
                None => store.list_keys(&store.deployment_reach()).await,
            }
            .context("the keys could not be listed")?;
            for key in &keys {
                println!("{}", record_line(key));
            }
        }
        KeyCommand::Revoke(args) => {
            let reach = store.deployment_reach();
            let outcome = store
                .revoke_key(&reach, args.key_id, system_clock())
                .await
                .context("the key could not be revoked")?;
            match outcome {
                RevokeOutcome::Revoked(at) => {
                    println!("revoked {} at {}", args.key_id, time_to_text(at));
                }
                RevokeOutcome::AlreadyRevoked(at) => {
                    println!(
                        "{} was already revoked at {}",
                        args.key_id,
                        time_to_text(at)
                    );
                }
                RevokeOutcome::NotFound => bail!("no key has the identifier {}", args.key_id),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;
    use sesslog_server::auth::{KeyPrefix, TokenHash};
    use uuid::Uuid;

    use super::*;

    const VAULT: &str = "11111111-2222-3333-4444-555555555555";

    // These tests parse a command line against the defaults, so they assume
    // that the SESSLOG_SERVER_* variables are not set in the environment of the
    // test run.
    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        parse_cli(std::iter::once("sesslog-server").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_settings_have_their_defaults() {
        let cli = parse(&["serve"]).unwrap();
        assert_eq!(
            cli.settings.listen,
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(cli.settings.db_max_connections, 16);
        assert_eq!(cli.settings.db_acquire_timeout_secs, 30);
        assert_eq!(cli.settings.database_tls, TlsMode::VerifyFull);
        assert_eq!(cli.settings.database_ca_file, None);
        assert!(matches!(cli.command, Command::Serve(_)));
    }

    /// The arguments of `serve` given on the command line.
    fn serve_args(extra: &[&str]) -> Result<ServeArgs, clap::Error> {
        let mut args = vec!["serve"];
        args.extend_from_slice(extra);
        match parse(&args)?.command {
            Command::Serve(args) => Ok(args),
            other => panic!("not a serve command: {other:?}"),
        }
    }

    #[test]
    fn with_no_flag_and_no_variable_the_settings_give_the_default_limits() {
        let args = serve_args(&[]).unwrap();
        assert_eq!(args.limits().unwrap(), Limits::DEFAULT);
    }

    #[test]
    fn each_limit_has_its_flag_and_its_variable() {
        let command = Cli::command();
        let serve = command.find_subcommand("serve").unwrap();
        for (flag, variable) in [
            (
                "header-read-timeout-secs",
                "SESSLOG_SERVER_HEADER_READ_TIMEOUT_SECS",
            ),
            (
                "body-read-timeout-secs",
                "SESSLOG_SERVER_BODY_READ_TIMEOUT_SECS",
            ),
            (
                "request-timeout-secs",
                "SESSLOG_SERVER_REQUEST_TIMEOUT_SECS",
            ),
            ("body-memory-mib", "SESSLOG_SERVER_BODY_MEMORY_MIB"),
            ("key-rate", "SESSLOG_SERVER_KEY_RATE"),
            ("key-burst", "SESSLOG_SERVER_KEY_BURST"),
        ] {
            let argument = serve
                .get_arguments()
                .find(|argument| argument.get_long() == Some(flag))
                .unwrap_or_else(|| panic!("no flag --{flag}"));
            assert_eq!(
                argument.get_env().and_then(|name| name.to_str()),
                Some(variable),
                "--{flag}"
            );
        }
    }

    #[test]
    fn each_flag_sets_its_limit() {
        let args = serve_args(&[
            "--header-read-timeout-secs",
            "5",
            "--body-read-timeout-secs",
            "10",
            "--request-timeout-secs",
            "20",
            "--body-memory-mib",
            "1024",
            "--key-rate",
            "7",
            "--key-burst",
            "9",
        ])
        .unwrap();
        let limits = args.limits().unwrap();
        assert_eq!(limits.header_read(), Duration::from_secs(5));
        assert_eq!(limits.body_read(), Duration::from_secs(10));
        assert_eq!(limits.request(), Duration::from_secs(20));
        assert_eq!(limits.body_memory(), ByteSize::from_mib(1024).unwrap());
        assert_eq!(
            limits.key_rate(),
            KeyRate::PerKey {
                per_second: NonZeroU32::new(7).unwrap(),
                burst: NonZeroU32::new(9).unwrap(),
            }
        );
        // A rate without a burst takes the default burst.
        let rate_only = serve_args(&["--key-rate", "3"]).unwrap().limits().unwrap();
        assert_eq!(
            rate_only.key_rate(),
            KeyRate::PerKey {
                per_second: NonZeroU32::new(3).unwrap(),
                burst: NonZeroU32::new(DEFAULT_KEY_BURST).unwrap(),
            }
        );
    }

    #[test]
    fn the_rate_may_be_off_and_a_burst_with_off_is_refused() {
        let off = serve_args(&["--key-rate", "off"]).unwrap();
        assert_eq!(off.limits().unwrap().key_rate(), KeyRate::Off);
        let both = serve_args(&["--key-rate", "off", "--key-burst", "5"]).unwrap();
        let error = both.limits().unwrap_err();
        assert!(error.to_string().contains("--key-burst"), "{error}");
    }

    #[test]
    fn zero_and_text_are_refused_by_every_setting() {
        for flag in [
            "--header-read-timeout-secs",
            "--body-read-timeout-secs",
            "--request-timeout-secs",
            "--body-memory-mib",
            "--key-rate",
            "--key-burst",
        ] {
            for value in ["0", "many", ""] {
                assert_eq!(
                    serve_args(&[flag, value]).unwrap_err().kind(),
                    ErrorKind::ValueValidation,
                    "{flag} {value:?}"
                );
            }
        }
    }

    #[test]
    fn settings_that_limits_new_refuses_are_refused_with_the_setting_named() {
        for (extra, named) in [
            (
                &["--header-read-timeout-secs", "3601"][..],
                "header read timeout",
            ),
            (
                &["--body-read-timeout-secs", "3601"][..],
                "body read timeout",
            ),
            (&["--request-timeout-secs", "3601"][..], "request timeout"),
            (
                &[
                    "--body-read-timeout-secs",
                    "120",
                    "--request-timeout-secs",
                    "120",
                ][..],
                "request timeout must be longer",
            ),
            (&["--body-memory-mib", "1"][..], "memory of bodies"),
            (&["--body-memory-mib", "65537"][..], "memory of bodies"),
        ] {
            let error = serve_args(extra).unwrap().limits().unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(named), "{extra:?}: {text}");
        }
    }

    #[test]
    fn the_tls_to_the_database_is_verify_full_or_disable_and_a_ca_file() {
        let off = parse(&["migrate", "--database-tls", "disable"]).unwrap();
        assert_eq!(off.settings.database_tls, TlsMode::Disable);
        let full = parse(&[
            "--database-tls",
            "verify-full",
            "--database-ca-file",
            "/etc/ssl/ca.pem",
            "serve",
        ])
        .unwrap();
        assert_eq!(full.settings.database_tls, TlsMode::VerifyFull);
        assert_eq!(
            full.settings.database_ca_file,
            Some(PathBuf::from("/etc/ssl/ca.pem"))
        );
        // The modes of libpq that verify nothing, or fall back, are not offered.
        for mode in ["require", "prefer", "allow", "verify-ca", "true"] {
            assert_eq!(
                parse(&["serve", "--database-tls", mode])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidValue,
                "{mode}"
            );
        }
    }

    #[test]
    fn a_setting_may_come_before_or_after_the_command() {
        let before = parse(&["--listen", "0.0.0.0:9000", "serve"]).unwrap();
        assert_eq!(before.settings.listen.port(), 9000);
        let after = parse(&[
            "serve",
            "--db-max-connections",
            "4",
            "--db-acquire-timeout-secs",
            "5",
        ])
        .unwrap();
        assert_eq!(after.settings.db_max_connections, 4);
        assert_eq!(after.settings.db_acquire_timeout_secs, 5);
        assert_eq!(
            parse(&["serve", "--listen", "not an address"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
    }

    #[test]
    fn a_key_is_issued_with_a_vault_a_label_and_at_least_one_scope() {
        let cli = parse(&[
            "admin",
            "key",
            "issue",
            "--vault",
            VAULT,
            "--label",
            "ci",
            "--scope",
            "ingest",
            "--scope",
            "read",
            "--expires-at",
            "2030-01-01T00:00:00.000000Z",
            "--env",
            "test",
        ])
        .unwrap();
        let Command::Admin {
            command:
                AdminCommand::Key {
                    command: KeyCommand::Issue(args),
                },
        } = cli.command
        else {
            panic!("not an issue command");
        };
        assert_eq!(args.vault.to_string(), VAULT);
        assert_eq!(args.label.as_str(), "ci");
        assert_eq!(args.scopes, [Scope::Ingest, Scope::Read]);
        assert!(args.expires_at.is_some());
        assert_eq!(args.env.unwrap().as_str(), "test");
    }

    #[test]
    fn a_key_command_with_a_bad_value_is_a_usage_error() {
        let issue = |extra: &[&str]| {
            let mut args = vec!["admin", "key", "issue", "--vault", VAULT, "--label", "ci"];
            args.extend_from_slice(extra);
            parse(&args)
        };
        assert_eq!(
            issue(&[]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            issue(&["--scope", "root"]).unwrap_err().kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            issue(&["--scope", "read", "--env", "Live"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            issue(&["--scope", "read", "--expires-at", "tomorrow"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            parse(&[
                "admin", "key", "issue", "--vault", "nope", "--label", "ci", "--scope", "read"
            ])
            .unwrap_err()
            .kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            parse(&["admin", "key", "revoke", "not-a-uuid"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn a_list_names_one_vault_or_none_and_a_revoke_names_a_key() {
        let all = parse(&["admin", "key", "list"]).unwrap();
        assert!(matches!(
            all.command,
            Command::Admin {
                command: AdminCommand::Key {
                    command: KeyCommand::List(ListArgs { vault: None })
                }
            }
        ));
        let one = parse(&["admin", "key", "list", "--vault", VAULT]).unwrap();
        assert!(matches!(
            one.command,
            Command::Admin {
                command: AdminCommand::Key {
                    command: KeyCommand::List(ListArgs { vault: Some(_) })
                }
            }
        ));
        let revoke = parse(&[
            "admin",
            "key",
            "revoke",
            "01234567-89ab-7def-8123-456789abcdef",
        ])
        .unwrap();
        assert!(matches!(
            revoke.command,
            Command::Admin {
                command: AdminCommand::Key {
                    command: KeyCommand::Revoke(_)
                }
            }
        ));
    }

    #[test]
    fn migrate_is_a_command_of_its_own_and_takes_no_argument() {
        let cli = parse(&["migrate"]).unwrap();
        assert!(matches!(cli.command, Command::Migrate));
        assert_eq!(
            parse(&["migrate", "extra"]).unwrap_err().kind(),
            ErrorKind::UnknownArgument
        );
    }

    #[test]
    fn an_audit_list_names_one_vault_or_none_and_pages_by_event_and_limit() {
        let all = parse(&["admin", "audit", "list"]).unwrap();
        let Command::Admin {
            command:
                AdminCommand::Audit {
                    command: AuditCommand::List(args),
                },
        } = all.command
        else {
            panic!("not an audit list");
        };
        assert!(args.vault.is_none());
        assert!(args.before.is_none());
        assert_eq!(args.limit.get(), 100);

        let paged = parse(&[
            "admin", "audit", "list", "--vault", VAULT, "--before", "42", "--limit", "1000",
        ])
        .unwrap();
        let Command::Admin {
            command:
                AdminCommand::Audit {
                    command: AuditCommand::List(args),
                },
        } = paged.command
        else {
            panic!("not an audit list");
        };
        assert_eq!(args.vault.unwrap().to_string(), VAULT);
        assert_eq!(args.before.unwrap().get(), 42);
        assert_eq!(args.limit.get(), 1000);
    }

    #[test]
    fn an_audit_list_with_a_bad_value_is_a_usage_error() {
        for extra in [
            &["--before", "0"][..],
            &["--before", "1.5"][..],
            &["--before", "x"][..],
            &["--limit", "0"][..],
            &["--limit", "1001"][..],
            &["--limit", "many"][..],
            &["--vault", "nope"][..],
        ] {
            let mut args = vec!["admin", "audit", "list"];
            args.extend_from_slice(extra);
            assert_eq!(
                parse(&args).unwrap_err().kind(),
                ErrorKind::ValueValidation,
                "{extra:?}"
            );
        }
    }

    #[test]
    fn a_prune_keeps_365_days_unless_told_otherwise() {
        let default = parse(&["admin", "audit", "prune"]).unwrap();
        let Command::Admin {
            command:
                AdminCommand::Audit {
                    command: AuditCommand::Prune(args),
                },
        } = default.command
        else {
            panic!("not a prune");
        };
        assert_eq!(args.keep_days, 365);
        let thirty = parse(&["admin", "audit", "prune", "--keep-days", "30"]).unwrap();
        assert!(matches!(
            thirty.command,
            Command::Admin {
                command: AdminCommand::Audit {
                    command: AuditCommand::Prune(PruneArgs { keep_days: 30 })
                }
            }
        ));
        assert_eq!(
            parse(&["admin", "audit", "prune", "--keep-days", "many"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
    }

    #[test]
    fn the_cutoff_of_a_prune_is_that_many_days_before_now() {
        let now = time(1_700_000_000_000_000);
        assert_eq!(prune_cutoff(now, 0), now);
        assert_eq!(
            prune_cutoff(now, 1),
            time(1_700_000_000_000_000 - 86_400_000_000)
        );
        assert_eq!(
            prune_cutoff(now, 365),
            time(1_700_000_000_000_000 - 365 * 86_400_000_000)
        );
        // Too many days to reach before the domain's first time: nothing is
        // older, and nothing overflows.
        assert_eq!(prune_cutoff(now, u32::MAX), Timestamp::MIN);
        assert_eq!(prune_cutoff(Timestamp::MIN, 1), Timestamp::MIN);
    }

    #[test]
    fn an_event_line_has_the_nine_fields_of_the_list() {
        use sesslog_server::audit::AuditEvent;
        use sesslog_server::auth::{Read, authenticate};

        let hash = TokenHash::from_array([0; 32]);
        let failure = authenticate::<Read>(None, &hash, time(5)).unwrap_err();
        let recorded = RecordedEvent::new(
            AuditEventId::new(7).unwrap(),
            AuditEvent::of_failure(&failure),
        );
        let line = event_line(&recorded);
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 9);
        assert_eq!(fields[0], "7");
        assert_eq!(fields[1], time_to_text(time(5)));
        assert_eq!(fields[2], "authentication");
        assert_eq!(fields[3], "unknown_key");
        assert_eq!(fields[4], "-", "an unknown token has no vault");
        assert_eq!(fields[5], "-", "and no actor");
        assert_eq!(fields[6], "-");
        assert_eq!(fields[7], "read");
        assert_eq!(fields[8], "-");
    }

    /// A database error that carries only a SQLSTATE.
    #[derive(Debug)]
    struct SqlState(&'static str);

    impl fmt::Display for SqlState {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "SQLSTATE {}", self.0)
        }
    }

    impl StdError for SqlState {}

    impl sqlx::error::DatabaseError for SqlState {
        fn message(&self) -> &str {
            "a database fault"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.0))
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    /// The error `migrate` meets when a migration fails with this SQLSTATE.
    fn failed_migration(code: &'static str) -> sqlx::migrate::MigrateError {
        sqlx::migrate::MigrateError::ExecuteMigration(sqlx::Error::from(SqlState(code)), 5)
    }

    #[test]
    fn a_migration_that_gave_up_waiting_for_a_lock_says_to_run_it_again() {
        let said = format!(
            "{:#}",
            explain_migration_failure(failed_migration(LOCK_NOT_AVAILABLE))
        );
        assert!(
            said.contains("run `sesslog-server migrate` again"),
            "{said}"
        );
        assert!(
            !said.contains("create tables"),
            "the role is not what is wrong: {said}"
        );
        // The error it failed with is still what follows in the chain.
        assert!(said.contains("SQLSTATE 55P03"), "{said}");
    }

    #[test]
    fn any_other_failure_of_a_migration_says_what_role_it_needs() {
        for error in [
            failed_migration("42501"),
            failed_migration("23505"),
            sqlx::migrate::MigrateError::Execute(sqlx::Error::PoolTimedOut),
            sqlx::migrate::MigrateError::VersionMismatch(5),
        ] {
            let said = format!("{:#}", explain_migration_failure(error));
            assert!(said.contains("create tables"), "{said}");
            assert!(
                !said.contains("run `sesslog-server migrate` again"),
                "{said}"
            );
        }
    }

    #[test]
    fn the_wait_for_a_lock_is_found_through_the_errors_above_it() {
        assert!(is_lock_wait(&failed_migration(LOCK_NOT_AVAILABLE)));
        assert!(is_lock_wait(&sqlx::Error::from(SqlState(
            LOCK_NOT_AVAILABLE
        ))));
        assert!(!is_lock_wait(&failed_migration("40P01")));
        assert!(!is_lock_wait(&sqlx::Error::RowNotFound));
    }

    #[test]
    fn the_database_url_does_not_show_its_password() {
        let url = DatabaseUrl("postgres://user:hunter2@db.example/sesslog".to_owned());
        let shown = format!("{url:?} {:#?}", url);
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("db.example"), "{shown}");
        assert_eq!(url.as_str(), "postgres://user:hunter2@db.example/sesslog");
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn key() -> ApiKey {
        ApiKey {
            key_id: KeyId::from_uuid(Uuid::from_bytes([1; 16])),
            vault: VaultId::from_array([2; VaultId::LEN]),
            prefix: KeyPrefix::from_stored("slk_live_AAAAAAAA".to_owned()),
            secret_hash: TokenHash::from_array([0; 32]),
            label: KeyLabel::new("collector").unwrap(),
            scopes: Scopes::new([Scope::Read, Scope::Ingest]).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: Some(time(2)),
            last_used_at: Some(time(1)),
            issued_by: None,
        }
    }

    #[test]
    fn a_record_has_the_fields_of_the_http_key_body() {
        let line = record_line(&key());
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 10);
        assert_eq!(fields[0], "01010101-0101-0101-0101-010101010101");
        assert_eq!(fields[1], "02020202-0202-0202-0202-020202020202");
        assert_eq!(fields[2], "slk_live_AAAAAAAA");
        assert_eq!(fields[3], "collector");
        assert_eq!(fields[4], "ingest,read");
        assert_eq!(fields[5], time_to_text(time(0)));
        assert_eq!(fields[6], "-");
        assert_eq!(fields[7], time_to_text(time(2)));
        assert_eq!(fields[8], time_to_text(time(1)));
        assert_eq!(fields[9], "-");
    }

    #[test]
    fn the_system_clock_is_a_time_after_the_year_2020() {
        assert!(system_clock() > time(1_577_836_800_000_000));
    }
}
