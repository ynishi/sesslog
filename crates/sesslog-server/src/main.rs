//! The `sesslog-server` command: reads its configuration, starts the service of
//! the library, and runs until it is stopped; applies the migrations and the
//! grants of the runtime role; draws the token of a vault's first key with no
//! database; and administers API keys and audit events straight on the
//! database, as a job on the platform.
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
//! grant   pool ──> grant_runtime_role (the crate's script, one transaction)     the owner role
//! serve   logging ──> ServeArgs::limits (Limits::new checks the six settings together; refused: exit 1)
//!           ──> ServeArgs::pace (Pace::new checks the task's fifteen; refused: exit 1)
//!           ──> one info line: the task's values and its longest hold of a vault lock
//!           ──> pool ──> PgStore::connect (checks them) ──> with_read_timeout(the request's time)
//!                    ──> with_behind_notice(a Notify, which the task is given too)
//!           ──> warn_if_ahead: one warning with the versions, when the database holds
//!               migrations later than the binary's (it runs as the previous version of an upgrade)
//!           ──> one watch of where the derived tags stand (standing_channel): its sender to the task,
//!               a function reading its receiver to the router (ServiceOptions::with_standing)
//!           ──> a watch of the signal to stop, its receivers given to both:
//!                 ├─ http::router ──> http::serve (own accept loop)
//!                 └─ reconcile::run (the task that brings the derived tags in line, one connection,
//!                                    the one writer of where they stand)
//!           SIGINT / SIGTERM, taken once ──> the watch says stop
//!                 ──> the server drains ──> the task is waited for at most 5 seconds ──> exit
//!           the task ends without the signal (a fault of its own) ──> an error in the log, the server serves on
//! admin   pool ──> PgStore::connect ──> deployment_reach() ──┬─ key first / list / revoke:
//!                                                             │     first: PgStore::store_first_key(vault, label, digest, now), one
//!                                                             │            transaction, only while no key of the vault is usable for
//!                                                             │            admin (the record on stdout, no token and no hash)
//!                                                             │     KeyStore::{list_keys, revoke_key}
//!                                                             ├─ audit list:  AuditLog::list_events ──> a line each, newest first
//!                                                             └─ audit prune: PgStore::prune_audit_events(cut-off from the clock)
//!                                                                              the owner role
//!                           exit 0 done, 1 failed (database, refused input, key not found, a vault that
//!                           has a usable admin key, a role that may not prune), 2 usage
//!         these are run as jobs on the platform (`just first-key`, `just admin-job`, `just audit-prune`),
//!         from the image the service runs, with the job's app's connection
//! key draw (no pool, no socket, no setting)
//!         keys::draw_token ──> two lines: `token <text>` and `digest <prefix>.<hash>`
//!         it runs on the operator's machine, in a container with no network (`just first-key`)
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
//!   write nothing. They start on a database that holds every migration the
//!   binary embeds, also when later ones are applied; `serve` says so once at
//!   its start and `admin` says nothing.
//! - Only `grant` applies the grants: it runs the script of the crate
//!   (`RUNTIME_GRANTS`) as it is, in one transaction, and applies no migration. The
//!   binary builds no grant of its own.
//! - No `admin` command prints a token or a hash: they are run as jobs, and
//!   what a job prints is in the platform's log. The one token the binary
//!   makes is `key draw`'s, on the operator's machine, which opens no database
//!   and no socket. `admin key first` takes the digest of that token, which
//!   holds the prefix and the hash, and prints the key's record, which holds
//!   neither the token nor the hash. There is no command that issues a key
//!   with a token: that is the service's route.
//! - The command's reach is the deployment's: `PgStore::deployment_reach` is
//!   the one way to it, and this is its one caller.
//! - The limits of a request are six settings, each a flag and a variable, whose
//!   defaults are the constants of the library and written nowhere else. They are
//!   made into one `Limits` by the library's `Limits::new`, once, when `serve`
//!   starts; zero is refused wherever a number is taken, and `--key-rate off` is
//!   the one way to turn a limit off.
//! - The values of the task that brings the derived tags in line are fifteen
//!   settings, each a flag and a variable whose name starts with
//!   `SESSLOG_SERVER_TAGS_`, whose defaults are the constants of the library's
//!   `reconcile` and written nowhere else. They are taken here as numbers, as
//!   they are; their meaning, ranges and combinations are checked by
//!   `Pace::new` alone, once, when `serve` starts.
//! - `serve` takes the signal to stop once and passes it on by a watch; no other
//!   part listens for a signal.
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
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use database_tls::{
    CA_FILE_VARIABLE, ConnectFailure, DatabaseTls, PGSSL_VARIABLES, TLS_VARIABLE, TlsMode,
    connect_options, explain_connect_error,
};
use sesslog_core::app::TagsStanding;
use sesslog_core::domain::{DomainError, Timestamp, VaultId};
use sesslog_core::infra::stream::time_to_text;
use sesslog_server::PgStore;
use sesslog_server::audit::{ActorKind, AuditEventId, AuditEventIdError, AuditLog, RecordedEvent};
use sesslog_server::auth::{
    ApiKey, DigestError, EnvError, KeyId, KeyIdError, KeyLabel, LabelError, Token, TokenDigest,
    TokenEnv,
};
use sesslog_server::http::{
    self, ByteSize, DEFAULT_BODY_MEMORY_MIB, DEFAULT_BODY_READ_SECS, DEFAULT_HEADER_READ_SECS,
    DEFAULT_KEY_BURST, DEFAULT_KEY_RATE_PER_SECOND, DEFAULT_REQUEST_SECS, KeyRate, Limits,
    MAX_LIMIT, ServiceOptions, router,
};
use sesslog_server::keys::{FirstKeyOutcome, KeyStore, RevokeOutcome, draw_token};
use sesslog_server::reconcile::{
    self, DEFAULT_BACKOFF_FIRST_SECS, DEFAULT_BACKOFF_LONGEST_SECS, DEFAULT_CALL_CLOCK_SECS,
    DEFAULT_CLEAN_SLEEP_SECS, DEFAULT_FILL_WINDOW, DEFAULT_FILL_WINDOWS, DEFAULT_FINISH_CLOCK_SECS,
    DEFAULT_FINISH_STATEMENT_SECS, DEFAULT_FOUND_SLEEP_MS, DEFAULT_IDLE_SECS,
    DEFAULT_LOCK_WAIT_SECS, DEFAULT_PAGE, DEFAULT_READ_CLOCK_SECS, DEFAULT_SEND_SECS,
    DEFAULT_STATEMENT_SECS, Pace, PaceInput,
};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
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

/// How long `serve` waits for the task that brings the derived tags in line
/// after the HTTP server has drained, in seconds. It comes out of the margin of
/// the kill timeout of a deployment.
const TASK_STOP_SECS: u64 = 5;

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
    /// a moment to record the key's last use. The task of `serve` that brings
    /// the derived tags in line holds one more, outside the pool.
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
    /// Give the runtime role its grants, in one transaction. Run it with the
    /// owner role after `migrate`, and again after every migration: the script
    /// is the one file the crate ships, and it is idempotent.
    Grant,
    /// Serve the HTTP API until SIGINT or SIGTERM.
    Serve(ServeArgs),
    /// Administer the service straight on the database. Run these as a job on
    /// the platform, from the image the service runs, and not from an
    /// operator's machine.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Make the token of a key, with no database and no network.
    Key {
        #[command(subcommand)]
        command: TokenCommand,
    },
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Draw a token, and print it and its digest on two lines: `token <the
    /// token>` and `digest <its digest>`. It opens no database and no socket
    /// and reads no setting but its flag. The token is shown here and
    /// nowhere else, and only its digest is given to `admin key first`.
    Draw(DrawArgs),
}

#[derive(Debug, Args)]
struct DrawArgs {
    /// The environment label of the token: 1 to 16 characters of a-z and 0-9.
    /// The default is live.
    #[arg(long, value_parser = parse_env)]
    env: Option<TokenEnv>,
}

/// What `serve` takes beside the settings of every command: the limits of a
/// request, and the values of the task that brings the derived tags in line.
/// Each has a flag and an environment variable, none is secret, and the defaults
/// are the constants of the library (`sesslog_server::http::DEFAULT_*` and
/// `sesslog_server::reconcile::DEFAULT_*`), written nowhere else. The six limits
/// are checked together by `Limits::new`, and the fifteen values of the task by
/// `Pace::new`, before `serve` connects to the database.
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
    /// The arrival numbers of one window of fill of the task that brings the
    /// derived tags in line, 1 to 1,000,000.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_FILL_WINDOW", default_value_t = DEFAULT_FILL_WINDOW)]
    tags_fill_window: u64,
    /// The windows of fill of one pass of the task, 1 to 1,000.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_FILL_WINDOWS", default_value_t = DEFAULT_FILL_WINDOWS)]
    tags_fill_windows: u64,
    /// The rows of a page of entries and of a session the task reads, 1 to 5,000.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_PAGE", default_value_t = DEFAULT_PAGE)]
    tags_page: u64,
    /// The sleep of the task after a pass that found something behind, in
    /// milliseconds, 1 to 3,600,000.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_FOUND_SLEEP_MS", default_value_t = DEFAULT_FOUND_SLEEP_MS)]
    tags_found_sleep_ms: u64,
    /// The sleep of the task after a pass that found nothing, in seconds, 1 to
    /// 3600; a batch that leaves a session behind ends it.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_CLEAN_SLEEP_SECS", default_value_t = DEFAULT_CLEAN_SLEEP_SECS)]
    tags_clean_sleep_secs: u64,
    /// The first backoff of the task after a failed step, in seconds, 1 to 3600
    /// and at most the longest.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_BACKOFF_FIRST_SECS", default_value_t = DEFAULT_BACKOFF_FIRST_SECS)]
    tags_backoff_first_secs: u64,
    /// The longest backoff of the task, in seconds, 1 to 3600.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_BACKOFF_LONGEST_SECS", default_value_t = DEFAULT_BACKOFF_LONGEST_SECS)]
    tags_backoff_longest_secs: u64,
    /// The task's clock of reading a session, in seconds, 1 to 3600 and at least
    /// the statement limit.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_READ_CLOCK_SECS", default_value_t = DEFAULT_READ_CLOCK_SECS)]
    tags_read_clock_secs: u64,
    /// The task's clock of finishing a session under the lock of its vault, in
    /// seconds, 1 to 3600 and more than the lock wait.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_FINISH_CLOCK_SECS", default_value_t = DEFAULT_FINISH_CLOCK_SECS)]
    tags_finish_clock_secs: u64,
    /// The task's clock of any other call, in seconds, 1 to 3600 and at least
    /// the statement limit.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_CALL_CLOCK_SECS", default_value_t = DEFAULT_CALL_CLOCK_SECS)]
    tags_call_clock_secs: u64,
    /// The database's limit of one statement of the task, in seconds, 1 to 3600.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_STATEMENT_SECS", default_value_t = DEFAULT_STATEMENT_SECS)]
    tags_statement_secs: u64,
    /// The limit of one statement of the task while it holds the lock of a
    /// vault, in seconds, 1 to 3600 and at most the statement limit.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_FINISH_STATEMENT_SECS", default_value_t = DEFAULT_FINISH_STATEMENT_SECS)]
    tags_finish_statement_secs: u64,
    /// How long the task waits for the lock of a vault, in seconds, 1 to 3600.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_LOCK_WAIT_SECS", default_value_t = DEFAULT_LOCK_WAIT_SECS)]
    tags_lock_wait_secs: u64,
    /// How long a transaction of the task that holds the lock of a vault may do
    /// nothing before the database ends it, in seconds, 1 to 3600.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_IDLE_SECS", default_value_t = DEFAULT_IDLE_SECS)]
    tags_idle_secs: u64,
    /// How long data the database sends the task may go unacknowledged before
    /// it ends the connection, in seconds, 1 to 3600.
    #[arg(long, env = "SESSLOG_SERVER_TAGS_SEND_SECS", default_value_t = DEFAULT_SEND_SECS)]
    tags_send_secs: u64,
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

    /// The values of the task that brings the derived tags in line, checked by
    /// `Pace::new` against the time of a request. A value that cannot work is
    /// refused with the value named.
    fn pace(&self) -> Result<Pace> {
        let input = PaceInput {
            fill_window: self.tags_fill_window,
            fill_windows: self.tags_fill_windows,
            page: self.tags_page,
            found_sleep_ms: self.tags_found_sleep_ms,
            clean_sleep_secs: self.tags_clean_sleep_secs,
            backoff_first_secs: self.tags_backoff_first_secs,
            backoff_longest_secs: self.tags_backoff_longest_secs,
            read_clock_secs: self.tags_read_clock_secs,
            finish_clock_secs: self.tags_finish_clock_secs,
            call_clock_secs: self.tags_call_clock_secs,
            statement_secs: self.tags_statement_secs,
            finish_statement_secs: self.tags_finish_statement_secs,
            lock_wait_secs: self.tags_lock_wait_secs,
            idle_secs: self.tags_idle_secs,
            send_secs: self.tags_send_secs,
        };
        Pace::new(input, Duration::from_secs(self.request_timeout_secs))
            .context("the values of the task that brings the derived tags in line are refused")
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
    /// Store the first key of a vault, from the digest of a token that
    /// `key draw` printed, only while no key of the vault is usable for the
    /// scope `admin`. The key has the scope `admin` alone and does not
    /// expire. It prints the key's record; a vault that has a usable admin
    /// key exits 1 and stores nothing. Every other key is issued through the
    /// service's route, with that admin key.
    First(FirstArgs),
    /// List the keys of one vault, or of every vault.
    List(ListArgs),
    /// Revoke a key of any vault. Revoking twice keeps the first time.
    Revoke(RevokeArgs),
}

#[derive(Debug, Args)]
struct FirstArgs {
    /// The vault the key reaches: a UUID the operator chooses for it, which the
    /// client is given beside the key and writes in its store configuration.
    #[arg(long, value_parser = parse_vault)]
    vault: VaultId,
    /// What a person calls the key: 1 to 100 characters, no control character.
    #[arg(long, value_parser = parse_label)]
    label: KeyLabel,
    /// The digest of the token, as `key draw` printed it: the prefix, a full
    /// stop and the hash. The token itself is never an argument.
    #[arg(long, value_parser = parse_digest)]
    digest: TokenDigest,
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

fn parse_digest(text: &str) -> Result<TokenDigest, DigestError> {
    text.parse()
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
        Command::Grant => grant(&cli.settings).await,
        Command::Serve(args) => serve(&cli.settings, &args).await,
        Command::Admin {
            command: AdminCommand::Key { command },
        } => key_command(&cli.settings, command).await,
        Command::Admin {
            command: AdminCommand::Audit { command },
        } => audit_command(&cli.settings, command).await,
        Command::Key {
            command: TokenCommand::Draw(args),
        } => key_draw(&args),
    }
}

/// The two lines `key draw` prints for a token: `token <the token>` and
/// `digest <its digest>`.
fn draw_lines(token: &Token) -> [String; 2] {
    [
        format!("token {}", token.expose()),
        format!("digest {}", token.digest()),
    ]
}

/// Runs `key draw`: draws a token and prints it with its digest. It opens no
/// database and no socket and reads no setting but its flag.
fn key_draw(args: &DrawArgs) -> Result<()> {
    // The label is an Option, not a Result: the default is `live`.
    let env = args.env.clone().unwrap_or_default();
    let token = draw_token(&env).context("the token could not be drawn")?;
    for line in draw_lines(&token) {
        println!("{line}");
    }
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

/// Gives the runtime role its grants, with the role the URL names, which must
/// own the tables: the script of the crate ([`sesslog_server::RUNTIME_GRANTS`])
/// runs unchanged in one transaction, and any error rolls it back. It applies
/// no migration and checks none, so on a database not migrated it fails and
/// grants nothing.
async fn grant(settings: &Settings) -> Result<()> {
    let pool = open_pool(settings).await?;
    sesslog_server::grant_runtime_role(&pool)
        .await
        .context("the grants could not be applied (run `migrate` first, with the owner role)")?;
    println!("the grants are applied");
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

/// Serves the HTTP API, with the task that brings the derived tags in line
/// beside it, until SIGINT or SIGTERM. The limits and the values of the task
/// are checked first, so a setting that cannot work stops `serve` before it
/// connects to anything. The connections are drained on the signal; a batch
/// still being put after its request was answered `503` is cut with the
/// process, and its transaction rolled back.
async fn serve(settings: &Settings, args: &ServeArgs) -> Result<()> {
    init_logging()?;
    let limits = args.limits()?;
    let pace = args.pace()?;
    log_pace(&pace);
    let notice = Arc::new(Notify::new());
    // A read the answer of which would come after the request's time is
    // stopped in the database, as the request is stopped by the router.
    let store = connect_store(settings)
        .await?
        .with_read_timeout(Duration::from_secs(args.request_timeout_secs))
        .with_behind_notice(Arc::clone(&notice));
    warn_if_ahead(store.migrations_ahead().versions());
    let (standing, standing_of) = standing_channel();
    let app = router(
        store.clone(),
        ServiceOptions::new(system_clock)
            .with_limits(limits)
            .with_standing(standing_of),
    );
    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot listen on {}", settings.listen))?;
    tracing::info!(listen = %settings.listen, "serving");
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(reconcile::run(
        store,
        pace,
        notice,
        stopping.clone(),
        standing,
    ));
    let server = http::serve(listener, app, &limits, stop_requested(stopping));
    serve_until_stopped(server, task, shutdown_signal(), stop)
        .await
        .context("the server failed")
}

/// Writes one warning, with the versions, when the database holds migrations
/// later than every one this binary embeds, and nothing when it holds none: the
/// database was migrated by a newer binary, and this one runs as the previous
/// version of an upgrade. It is written once, at the start of `serve`, since the
/// state does not change while the process runs; no request is answered
/// differently because of it.
fn warn_if_ahead(versions: &[i64]) {
    if versions.is_empty() {
        return;
    }
    tracing::warn!(
        versions = ?versions,
        "the database holds migrations later than this binary embeds: it was migrated by a \
         newer binary, and this one runs as the previous version of an upgrade"
    );
}

/// The one channel of where the derived tags stand: the sender is the task's
/// alone to write, and the function is what the router reads it by. It begins
/// as [`TagsStanding::NotThrough`], so nothing says the tags are current before
/// the task has been through everything.
fn standing_channel() -> (
    watch::Sender<TagsStanding>,
    impl Fn() -> TagsStanding + Send + Sync + 'static,
) {
    let (sender, receiver) = watch::channel(TagsStanding::NotThrough);
    (sender, move || *receiver.borrow())
}

/// Writes the values of the task in force, and the longest it can hold the
/// lock of a vault, as one line at info.
fn log_pace(pace: &Pace) {
    let limits = pace.limits();
    tracing::info!(
        fill_window = pace.fill_window(),
        fill_windows = pace.fill_windows(),
        page = pace.page(),
        found_sleep = ?pace.found_sleep(),
        clean_sleep = ?pace.clean_sleep(),
        backoff_first = ?pace.backoff_first(),
        backoff_longest = ?pace.backoff_longest(),
        read_clock = ?pace.read_clock(),
        finish_clock = ?pace.finish_clock(),
        call_clock = ?pace.call_clock(),
        statement = ?limits.statement(),
        finish_statement = ?limits.finish_statement(),
        lock_wait = ?limits.lock_wait(),
        idle = ?limits.idle(),
        send = ?limits.send(),
        worst_lock_hold = ?pace.worst_lock_hold(),
        "the values of the task that brings the derived tags in line"
    );
}

/// Resolves when the watch says stop, or when its sender is gone.
async fn stop_requested(mut stop: watch::Receiver<bool>) {
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}

/// Runs `server` and `task` until the server has drained. The signal to stop is
/// taken once from `signal` and passed on by `stop`, which the server and the
/// task each watch. After the drain the task is waited for at most
/// [`TASK_STOP_SECS`], then cut. A task that ends before the signal is logged
/// as an error, and the server serves on.
async fn serve_until_stopped(
    server: impl Future<Output = io::Result<()>>,
    mut task: JoinHandle<()>,
    signal: impl Future<Output = ()>,
    stop: watch::Sender<bool>,
) -> io::Result<()> {
    let mut server = pin!(server);
    let mut signal = pin!(signal);
    let mut signalled = false;
    let mut task_ended = false;
    let served = loop {
        tokio::select! {
            served = &mut server => break served,
            () = &mut signal, if !signalled => {
                signalled = true;
                stop.send_modify(|stopped| *stopped = true);
            }
            ended = &mut task, if !task_ended => {
                task_ended = true;
                match (ended, signalled) {
                    (Ok(()), true) => {}
                    (Err(error), true) => tracing::error!(
                        %error,
                        "the task that brings the derived tags in line failed while it stopped"
                    ),
                    (Ok(()), false) => tracing::error!(
                        "the task that brings the derived tags in line ended without the \
                         signal to stop; the service serves on, and the tags are not brought \
                         in line until the next start"
                    ),
                    (Err(error), false) => tracing::error!(
                        %error,
                        "the task that brings the derived tags in line failed; the service \
                         serves on, and the tags are not brought in line until the next start"
                    ),
                }
            }
        }
    };
    stop.send_modify(|stopped| *stopped = true);
    if !task_ended {
        match tokio::time::timeout(Duration::from_secs(TASK_STOP_SECS), &mut task).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::error!(
                %error,
                "the task that brings the derived tags in line failed while it stopped"
            ),
            Err(_) => {
                task.abort();
                tracing::warn!(
                    "the task that brings the derived tags in line did not end in time after \
                     the drain, and is cut"
                );
            }
        }
    }
    served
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

/// The line `key list` prints for a key, and `key first` prints for the key it
/// stored: identifier, vault, prefix, label, scopes, created, expires, revoked,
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

/// The line `admin key first` fails with when the vault has a usable admin key,
/// naming the key. The recipe `first-key` reads a job's log for this text to tell
/// that nothing was stored from a failure that leaves it unknown.
fn usable_admin_line(vault: VaultId, key: KeyId) -> String {
    format!("{USABLE_ADMIN_TEXT} ({key}); {vault} gets no first key and nothing was stored")
}

/// The words of [`usable_admin_line`] that tell a vault already has a usable
/// admin key. `just first-key` looks for them in the log of the job.
const USABLE_ADMIN_TEXT: &str = "the vault has a usable admin key";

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
        KeyCommand::First(args) => {
            let reach = store.deployment_reach();
            let outcome = store
                .store_first_key(&reach, args.vault, args.label, &args.digest, system_clock())
                .await
                .context("the first key could not be stored")?;
            match outcome {
                FirstKeyOutcome::Stored(key) => println!("{}", record_line(&key)),
                FirstKeyOutcome::HasUsableAdmin(key) => {
                    bail!("{}", usable_admin_line(args.vault, key))
                }
            }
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
    use sesslog_server::auth::{KeyPrefix, Scope, Scopes, TokenHash};
    use uuid::Uuid;

    use super::*;

    const VAULT: &str = "11111111-2222-3333-4444-555555555555";

    /// A writer the log lines of a test are collected in.
    #[derive(Clone, Default)]
    struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Lines {
        type Writer = Lines;

        fn make_writer(&'a self) -> Lines {
            self.clone()
        }
    }

    /// What `warn_if_ahead` writes, for these versions.
    fn warning_for(versions: &[i64]) -> String {
        let lines = Lines::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(lines.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || warn_if_ahead(versions));
        let written = lines.0.lock().unwrap().clone();
        String::from_utf8(written).unwrap()
    }

    #[test]
    fn serve_warns_once_with_the_versions_when_the_database_is_ahead() {
        let said = warning_for(&[7, 8]);
        assert_eq!(said.lines().count(), 1, "{said}");
        assert!(said.contains("WARN"), "{said}");
        assert!(said.contains("[7, 8]"), "{said}");
        assert!(said.contains("previous version of an upgrade"), "{said}");
    }

    #[test]
    fn serve_says_nothing_when_the_database_holds_what_the_binary_embeds() {
        assert_eq!(warning_for(&[]), "");
    }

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

    /// The settings of the task as clap defines them, in the order they are
    /// declared: each flag whose name starts with `tags-`, and its variable.
    fn tags_settings() -> Vec<(String, Option<String>)> {
        let command = Cli::command();
        let serve = command.find_subcommand("serve").unwrap();
        serve
            .get_arguments()
            .filter_map(|argument| {
                let flag = argument.get_long()?;
                flag.starts_with("tags-").then(|| {
                    let variable = argument.get_env().and_then(|name| name.to_str());
                    (flag.to_owned(), variable.map(str::to_owned))
                })
            })
            .collect()
    }

    /// The number of values of the task: the fields of `PaceInput`, as its
    /// `Debug` names them.
    fn pace_fields() -> usize {
        format!("{:?}", PaceInput::DEFAULT).matches(": ").count()
    }

    /// The crate doc of the library, which holds the table of Configuration.
    const CRATE_DOC: &str = include_str!("lib.rs");

    #[test]
    fn with_no_flag_and_no_variable_the_task_has_the_default_values_of_its_pace() {
        let args = serve_args(&[]).unwrap();
        let defaults = Pace::new(
            PaceInput::DEFAULT,
            Duration::from_secs(DEFAULT_REQUEST_SECS),
        )
        .unwrap();
        assert_eq!(args.pace().unwrap(), defaults);
    }

    #[test]
    fn each_value_of_the_task_has_its_flag_and_its_variable() {
        let settings = tags_settings();
        assert_eq!(settings.len(), pace_fields(), "one setting for each value");
        for (flag, variable) in &settings {
            let variable = variable
                .as_deref()
                .unwrap_or_else(|| panic!("--{flag} has no variable"));
            assert!(variable.starts_with("SESSLOG_SERVER_TAGS_"), "--{flag}");
            assert_eq!(
                variable,
                format!("SESSLOG_SERVER_{}", flag.to_uppercase().replace('-', "_")),
                "--{flag} and its variable name one setting"
            );
        }
    }

    #[test]
    fn the_crate_doc_names_every_flag_and_variable_of_the_task() {
        let settings = tags_settings();
        assert!(!settings.is_empty());
        for (flag, variable) in &settings {
            assert!(CRATE_DOC.contains(&format!("`--{flag}`")), "--{flag}");
            if let Some(variable) = variable {
                assert!(CRATE_DOC.contains(&format!("`{variable}`")), "{variable}");
            }
        }
    }

    #[test]
    fn each_flag_sets_its_value_of_the_task() {
        // In the order the flags are declared, which is the order of the
        // fields of `PaceInput` below.
        let values = [
            "7", "3", "9", "50", "20", "2", "200", "100", "12", "40", "25", "8", "4", "6", "11",
        ];
        let settings = tags_settings();
        assert_eq!(settings.len(), values.len());
        let mut extra: Vec<String> = Vec::new();
        for ((flag, _), value) in settings.iter().zip(values) {
            extra.push(format!("--{flag}"));
            extra.push(value.to_owned());
        }
        let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
        let pace = serve_args(&extra).unwrap().pace().unwrap();
        let expected = Pace::new(
            PaceInput {
                fill_window: 7,
                fill_windows: 3,
                page: 9,
                found_sleep_ms: 50,
                clean_sleep_secs: 20,
                backoff_first_secs: 2,
                backoff_longest_secs: 200,
                read_clock_secs: 100,
                finish_clock_secs: 12,
                call_clock_secs: 40,
                statement_secs: 25,
                finish_statement_secs: 8,
                lock_wait_secs: 4,
                idle_secs: 6,
                send_secs: 11,
            },
            Duration::from_secs(DEFAULT_REQUEST_SECS),
        )
        .unwrap();
        assert_eq!(pace, expected);
        assert_eq!(pace.store_settings().page(), 9);
        assert_eq!(pace.found_sleep(), Duration::from_millis(50));
        assert_eq!(pace.worst_lock_hold(), Duration::from_secs(12 + 8 + 11));
    }

    #[test]
    fn a_value_of_the_task_that_pace_new_refuses_is_refused_with_the_value_named() {
        for (extra, named) in [
            (&["--tags-page", "0"][..], "tags page"),
            (&["--tags-fill-window", "1000001"][..], "tags fill window"),
            (&["--tags-lock-wait-secs", "10"][..], "tags lock wait limit"),
            (&["--request-timeout-secs", "35"][..], "request timeout"),
        ] {
            let error = serve_args(extra).unwrap().pace().unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(named), "{extra:?}: {text}");
        }
    }

    #[test]
    fn there_is_no_admin_derive() {
        assert_eq!(
            parse(&["admin", "derive"]).unwrap_err().kind(),
            ErrorKind::InvalidSubcommand
        );
        let command = Cli::command();
        let admin = command.find_subcommand("admin").unwrap();
        assert!(admin.find_subcommand("derive").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_stops_both_the_server_and_the_task() {
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(stop_requested(stopping.clone()));
        let server = async move {
            stop_requested(stopping).await;
            Ok(())
        };
        let (give_signal, signalled) = tokio::sync::oneshot::channel::<()>();
        let signal = async move {
            if signalled.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let serving = tokio::spawn(serve_until_stopped(server, task, signal, stop));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!serving.is_finished(), "it serves until the signal");
        give_signal.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_millis(1), serving).await;
        assert!(
            matches!(ended, Ok(Ok(Ok(())))),
            "both end on the signal: {ended:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_ends_without_the_signal_leaves_the_server_serving() {
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(async {});
        let server = async move {
            stop_requested(stopping).await;
            Ok(())
        };
        let (give_signal, signalled) = tokio::sync::oneshot::channel::<()>();
        let signal = async move {
            if signalled.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let serving = tokio::spawn(serve_until_stopped(server, task, signal, stop));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!serving.is_finished(), "the server serves on");
        give_signal.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_millis(1), serving).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_does_not_end_after_the_drain_is_waited_for_five_seconds() {
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(std::future::pending::<()>());
        let server = async move {
            stop_requested(stopping).await;
            Ok(())
        };
        let started = tokio::time::Instant::now();
        let served = serve_until_stopped(server, task, async {}, stop).await;
        assert!(served.is_ok());
        assert_eq!(started.elapsed(), Duration::from_secs(TASK_STOP_SECS));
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

    /// The digest `key draw` prints for the token of 32 bytes of `0x5A`.
    fn digest_text() -> String {
        Token::generate(&TokenEnv::default(), [0x5A; 32])
            .digest()
            .to_string()
    }

    #[test]
    fn a_first_key_is_stored_from_a_vault_a_label_and_a_digest() {
        let digest = digest_text();
        let cli = parse(&[
            "admin", "key", "first", "--vault", VAULT, "--label", "first", "--digest", &digest,
        ])
        .unwrap();
        let Command::Admin {
            command:
                AdminCommand::Key {
                    command: KeyCommand::First(args),
                },
        } = cli.command
        else {
            panic!("not a first-key command");
        };
        assert_eq!(args.vault.to_string(), VAULT);
        assert_eq!(args.label.as_str(), "first");
        assert_eq!(args.digest.to_string(), digest);
    }

    #[test]
    fn the_server_binary_has_no_admin_key_issue() {
        assert_eq!(
            parse(&["admin", "key", "issue"]).unwrap_err().kind(),
            ErrorKind::InvalidSubcommand
        );
        let command = Cli::command();
        let keys = command
            .find_subcommand("admin")
            .and_then(|admin| admin.find_subcommand("key"))
            .unwrap();
        assert!(keys.find_subcommand("issue").is_none());
        for kept in ["first", "list", "revoke"] {
            assert!(keys.find_subcommand(kept).is_some(), "{kept}");
        }
        // The first key takes the digest and never a token or a scope.
        let first = keys.find_subcommand("first").unwrap();
        let flags: Vec<&str> = first
            .get_arguments()
            .filter_map(|arg| arg.get_long())
            .collect();
        assert_eq!(flags, ["vault", "label", "digest"]);
    }

    #[test]
    fn a_key_command_with_a_bad_value_is_a_usage_error() {
        let digest = digest_text();
        let first = |extra: &[&str]| {
            let mut args = vec!["admin", "key", "first", "--vault", VAULT, "--label", "ci"];
            args.extend_from_slice(extra);
            parse(&args)
        };
        assert_eq!(
            first(&[]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        let wrong_scheme = digest.replace("slk_", "sk_");
        for bad in [
            "",
            "slk_live_AAAAAAAA",
            "slk_live_AAAAAAAA.abcd",
            "not-a-digest",
            wrong_scheme.as_str(),
        ] {
            assert_eq!(
                first(&["--digest", bad]).unwrap_err().kind(),
                ErrorKind::ValueValidation,
                "{bad:?}"
            );
        }
        assert_eq!(
            parse(&[
                "admin", "key", "first", "--vault", "nope", "--label", "ci", "--digest", &digest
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
    fn grant_is_a_command_of_its_own_and_takes_no_argument() {
        let cli = parse(&["grant"]).unwrap();
        assert!(matches!(cli.command, Command::Grant));
        assert_eq!(
            parse(&["grant", "extra"]).unwrap_err().kind(),
            ErrorKind::UnknownArgument
        );
        // `--help` lists it beside `migrate`.
        let help = Cli::command().render_long_help().to_string();
        for command in ["migrate", "grant"] {
            assert!(
                help.lines()
                    .any(|line| line.trim_start().starts_with(command)),
                "{command} is not listed: {help}"
            );
        }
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
    fn a_drawn_token_is_printed_with_its_own_digest_and_two_draws_differ() {
        let env = TokenEnv::new("test").unwrap();
        let token = draw_token(&env).unwrap();
        let [token_line, digest_line] = draw_lines(&token);
        let shown = token_line.strip_prefix("token ").unwrap();
        let digest: TokenDigest = digest_line
            .strip_prefix("digest ")
            .unwrap()
            .parse()
            .unwrap();
        let read = Token::parse(shown).unwrap();
        assert_eq!(read.digest(), digest, "the digest is that token's");
        assert!(shown.starts_with("slk_test_"));
        assert!(
            !digest_line.contains(shown),
            "the digest line does not hold the token"
        );
        let other = draw_token(&env).unwrap();
        assert_ne!(other.expose(), token.expose());
    }

    #[test]
    fn key_draw_takes_an_environment_label_and_nothing_else() {
        let cli = parse(&["key", "draw", "--env", "test"]).unwrap();
        let Command::Key {
            command: TokenCommand::Draw(args),
        } = cli.command
        else {
            panic!("not a draw command");
        };
        assert_eq!(args.env.unwrap().as_str(), "test");
        let plain = parse(&["key", "draw"]).unwrap();
        assert!(matches!(
            plain.command,
            Command::Key {
                command: TokenCommand::Draw(DrawArgs { env: None })
            }
        ));
        assert_eq!(
            parse(&["key", "draw", "--env", "Live"]).unwrap_err().kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            parse(&["key", "draw", "--vault", VAULT])
                .unwrap_err()
                .kind(),
            ErrorKind::UnknownArgument
        );
    }

    #[test]
    fn the_line_of_a_vault_with_a_usable_admin_key_holds_the_text_the_recipe_looks_for() {
        let vault = VaultId::from_array([2; VaultId::LEN]);
        let key = KeyId::from_uuid(Uuid::from_bytes([1; 16]));
        let line = usable_admin_line(vault, key);
        assert!(line.contains(USABLE_ADMIN_TEXT), "{line}");
        assert!(line.contains(&key.to_string()), "{line}");
        assert!(line.contains(&vault.to_string()), "{line}");
        // The recipe `first-key` matches these words in the log of the job: the
        // test `tests/first_key_recipe.rs` reads them from the Justfile.
        assert_eq!(USABLE_ADMIN_TEXT, "the vault has a usable admin key");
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
    fn the_standing_channel_gives_the_task_the_sender_and_the_router_the_function_of_one_channel() {
        let (sender, standing_of) = standing_channel();
        assert_eq!(
            standing_of(),
            TagsStanding::NotThrough,
            "nothing says the tags are current before the task has written"
        );
        for standing in [
            TagsStanding::Changing,
            TagsStanding::Current,
            TagsStanding::Changing,
        ] {
            sender.send_replace(standing);
            assert_eq!(standing_of(), standing);
        }
        // The function, given to the router's options, is the one the router reads.
        let options = ServiceOptions::new(system_clock).with_standing(standing_of);
        assert_eq!((options.standing)(), TagsStanding::Changing);
        sender.send_replace(TagsStanding::Current);
        assert_eq!((options.standing)(), TagsStanding::Current);
    }

    #[test]
    fn the_system_clock_is_a_time_after_the_year_2020() {
        assert!(system_clock() > time(1_577_836_800_000_000));
    }
}
