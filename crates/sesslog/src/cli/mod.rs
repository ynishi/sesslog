//! The parser's definition of the command and the dispatch to the commands.
//!
//! The definition below is the list of commands. `main.rs` parses, reads the
//! environment into [`Env`] and calls [`run`]; nothing under `src/cli/` reads
//! the environment or asks whether standard input is a terminal.
//!
//! # Flow
//!
//! ```text
//! Cli ──> a store command:
//!           StoreUrl::resolve(--store-url, Env)          one place decides the URL
//!           ApiKeySource::resolve(--api-key-file, Env)   one place decides the API key
//!           VaultSetting::resolve(--vault, Env)          one place decides the vault
//!             │
//!             └──> HttpStore ──> BlockingStore (a runtime of one thread, built here
//!                    │                          and only for these commands)
//!                    ├──> store::{sessions, get_entry, scan_entries, export, import}
//!                    │      (sessions and import name no vault: the key and the file do)
//!                    │
//!                    ├──> search::search: the SearchQuery built from the flags,
//!                    │      then pages of store::BlockingStore::search; after the hits
//!                    │      search::warn_tags(HttpStore::search_tags_told()): one line on
//!                    │      standard error when a search by a tag was not told the tags
//!                    │      are current (the hits and the exit code are the same)
//!                    │
//!                    ├──> tags::tags: HttpStore::tags_standing ──> one JSON line;
//!                    │      with --wait asks again every 5 seconds until current
//!                    │      (exit 0) or --timeout runs out (the last answer, exit 1)
//!                    │
//!                    ├──> keys::{issue, list, revoke}: HttpStore::{issue_key, list_keys,
//!                    │      revoke_key} ──> the token alone on standard output (issue), a JSON
//!                    │      line a key, the time of the revocation; and audit::list:
//!                    │      HttpStore::list_audit_events ──> a JSON line an event. All four need a
//!                    │      key with the scope `admin`, name no vault (the service takes it from the
//!                    │      key) and pass labels, scopes, ids and numbers on as text: the service
//!                    │      checks them
//!                    │
//!                    ├──> schema::schema: the range scan of store::BlockingStore::scan_range
//!                    │      in pages of store::ENTRY_PAGE ──> schema_report::SchemaReport
//!                    │      (the module doc of `schema` has its flow)
//!                    │
//!                    ├──> collect claude-code: collect::host_name(--host, Env.host),
//!                    │      ClaudeCodeDir::resolve(--dir, Env), the system clock,
//!                    │      Filter::new(--include.., --exclude..)
//!                    │      ──> collect::run (the module doc of `collect` has its flow)
//!                    ├──> collect antigravity-cli: the same, with
//!                    │      AntigravityDir::resolve(--dir, Env.home)
//!                    └──> collect opencode: the same, and
//!                           OpencodeConfig::resolve(--db.., Env) in place of the directory
//!
//!   a collect command with --dry-run: no store command is reached; only
//!     Filter::new, the directory (or OpencodeConfig::resolve), and
//!     collect::dry_run ──> the document on standard output
//! ```
//!
//! # Invariants
//!
//! - No secret is an argument. The API key has no flag that takes its text: it
//!   is a file (`--api-key-file`) or the variable `SESSLOG_API_KEY`.
//! - The variables are read by `main.rs` and given in [`Env`], not declared as
//!   a clap `env`, so the order of each flag and variable is decided in one
//!   function: [`StoreUrl::resolve`], [`VaultSetting::resolve`] and
//!   [`ApiKeySource::resolve`].
//! - The commands that need a store read its configuration before they read a
//!   file or reach the network. `sessions` and `import` need no vault in the
//!   configuration: the service lists the sessions of the key's vault, and a
//!   file names its own.
//! - A `collect` command is a variant of [`CollectCommand`] and a module of
//!   `collect`; the host name and the variables that say where a harness keeps
//!   its logs are read by `main.rs` and given in [`Env`], like the other
//!   variables.
//! - A `collect` command takes `--include`, `--exclude`, `--dry-run` and
//!   `--host`, the same four on each harness. With `--dry-run` the arm resolves
//!   the directory or the databases and nothing else: it reads no store
//!   configuration, API key or vault and uses no host name or clock, so a
//!   scheduled command line takes `--dry-run` as it is. A pattern that cannot be
//!   one, and a `--host` that is not a host label, are usage errors.
//! - A value of the command line that is a label, an identifier, a source, a
//!   time or a search text is checked by its domain type while the arguments are
//!   parsed, so a refusal is a usage error (exit `2`) that names the flag.
//!
//! # Errors
//!
//! [`run`] returns every failure as an [`anyhow::Error`] for `main.rs` to print.
//! The commands refuse to run off Unix. A `401` or a `403` of the service is
//! reported with where the API key was read from, never the key. A search
//! window that holds no time (`--since` not before `--until`) is refused before
//! anything is sent.

mod audit;
mod collect;
mod keys;
mod owner_file;
mod schema;
mod schema_report;
mod search;
mod store;
mod store_config;
mod tags;

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use sesslog::app::{SearchFilter, SearchQuery, SearchText, SessionScan};
use sesslog::client::{ClientError, HttpStore, IssueKeyRequest, Timeouts};
use sesslog::domain::{
    EntryId, Host, Profile, SessionId, Source, StreamId, Tag, Timestamp, VaultId,
};
use sesslog::infra::stream::{binary_from_text, time_from_text};

use collect::{
    AntigravityDir, ClaudeCodeDir, DbArg, Filter, OpencodeConfig, Pattern, parse_db_arg,
};
use owner_file::OwnerFileError;
use schema_report::KindKey;
use store::BlockingStore;
use store_config::{ApiKeySource, KeyOrigin, StoreUrl, VaultSetting};

/// The `sesslog` command.
#[derive(Debug, Parser)]
#[command(name = "sesslog", version, about)]
pub(crate) struct Cli {
    /// The URL of the service, instead of `SESSLOG_STORE_URL`.
    #[arg(long, global = true, value_name = "URL")]
    store_url: Option<String>,
    /// The vault the API key is of, as a UUID, instead of `SESSLOG_VAULT`; the
    /// operator gives it with the key.
    #[arg(long, global = true, value_name = "UUID")]
    vault: Option<String>,
    /// The file that holds the API key, instead of `SESSLOG_API_KEY_FILE` or
    /// `SESSLOG_API_KEY`.
    #[arg(long, global = true, value_name = "PATH")]
    api_key_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List the sessions of the vault of the API key, newest first, as JSON
    /// Lines.
    Sessions {
        /// Print at most this many sessions.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        limit: Option<u32>,
    },
    /// Print one entry as one JSON document.
    Get {
        /// The entry identifier, as base64url text.
        #[arg(value_name = "ENTRY", value_parser = parse_entry_id)]
        entry: EntryId,
    },
    /// Print the entries of one session as JSON Lines, in the session's order.
    Scan {
        /// The harness the session came from, by its canonical name.
        #[arg(long, value_name = "SOURCE", value_parser = parse_source)]
        source: Source,
        /// Only this stream of the session.
        #[arg(long, value_name = "STREAM", value_parser = parse_stream)]
        stream: Option<StreamId>,
        /// The session, as the harness calls it.
        #[arg(value_name = "SESSION", value_parser = parse_session)]
        session: SessionId,
    },
    /// Print the entries whose raw text holds TEXT and that have the tags
    /// asked for, newest first, as JSON Lines.
    Search {
        /// The text to find, compared without regard to ASCII letter case. Put
        /// `--` before a text that starts with `-`. It may be left out when a
        /// tag is given.
        #[arg(
            value_name = "TEXT",
            value_parser = parse_search_text,
            required_unless_present_any = ["tags", "session_tags"]
        )]
        text: Option<SearchText>,
        /// Only entries with this tag, NAME=VALUE. Give it once for each tag:
        /// two values of one name keep an entry with either, two names keep
        /// one with both.
        #[arg(long = "tag", value_name = "NAME=VALUE", value_parser = parse_tag)]
        tags: Vec<Tag>,
        /// Only entries whose session has this tag, NAME=VALUE, given as
        /// `--tag` is.
        #[arg(long = "session-tag", value_name = "NAME=VALUE", value_parser = parse_tag)]
        session_tags: Vec<Tag>,
        /// The order: `arrival` (newest stored first, the default) or `time`
        /// (newest event first: its event time, else the time it was read).
        #[arg(long, value_name = "ORDER", default_value = "arrival", value_parser = parse_order)]
        order: search::Order,
        /// Only entries of this harness, by its canonical name.
        #[arg(long, value_name = "SOURCE", value_parser = parse_source)]
        source: Option<Source>,
        /// Only entries read on this machine.
        #[arg(long, value_name = "HOST", value_parser = parse_host)]
        host: Option<Host>,
        /// Only entries read under this profile.
        #[arg(long, value_name = "PROFILE", value_parser = parse_profile)]
        profile: Option<Profile>,
        /// Only entries of this session.
        #[arg(long, value_name = "SESSION", value_parser = parse_session)]
        session: Option<SessionId>,
        /// Only entries at or after this time, `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
        #[arg(long, value_name = "TIME", value_parser = parse_time)]
        since: Option<Timestamp>,
        /// Only entries before this time, written as `--since`.
        #[arg(long, value_name = "TIME", value_parser = parse_time)]
        until: Option<Timestamp>,
        /// Print at most this many entries.
        #[arg(
            long,
            value_name = "N",
            default_value_t = 50,
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        limit: u32,
        /// Print each entry as `scan` does, in place of the cut of its raw text
        /// around the hit.
        #[arg(long)]
        full: bool,
    },
    /// Print where the service's derived tags stand, and the version of the
    /// rules of each harness its binary holds, as one JSON line.
    Tags {
        /// Ask again every few seconds until the tags are current, or the time
        /// of `--timeout` runs out (exit 1, with the last answer printed).
        #[arg(long)]
        wait: bool,
        /// With `--wait`, the seconds to wait at most, 1 to 86400.
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = tags::DEFAULT_TIMEOUT_SECS,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(tags::MAX_TIMEOUT_SECS))
        )]
        timeout: u32,
    },
    /// Issue, list and revoke the API keys of the vault of the API key, through
    /// the service. Each needs an API key with the scope `admin`.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Read the audit events of the vault of the API key, through the service.
    /// It needs an API key with the scope `admin`.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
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
    },
    /// Write every entry of the vault to a new file.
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
    /// Read a harness's log and store each entry.
    Collect {
        #[command(subcommand)]
        command: CollectCommand,
    },
}

/// What a person with an admin key does with keys. A label, a scope, an
/// environment label and a key id are text the command passes on; the service
/// checks them.
#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Issue a key in the vault of the API key. The token is printed alone on
    /// standard output, once; the key's record goes to standard error.
    Issue {
        /// What a person calls the key.
        #[arg(long, value_name = "TEXT")]
        label: String,
        /// What the key may do: ingest, read or admin. Give it once for each
        /// scope. The service refuses a key with none.
        #[arg(long = "scope", value_name = "NAME")]
        scopes: Vec<String>,
        /// When the key stops working, `YYYY-MM-DDTHH:MM:SS.ffffffZ`. It must be
        /// in the future. Without it the key does not expire.
        #[arg(long, value_name = "TIME", value_parser = parse_time)]
        expires_at: Option<Timestamp>,
        /// The environment label of the token, such as `live` (the default) or
        /// `test`.
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
    },
    /// List the keys of the vault of the API key, as JSON Lines.
    List,
    /// Revoke a key of the vault of the API key, and print the time of the
    /// revocation. Revoking twice keeps the first time.
    Revoke {
        /// The identifier of the key, as `keys list` prints it.
        #[arg(value_name = "KEY-ID")]
        key_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// List the audit events of the vault of the API key, newest first, as JSON
    /// Lines. When more follow, the `--before` to go on with is printed on
    /// standard error.
    List {
        /// List the events below this event identifier, to go on from a page.
        #[arg(long, value_name = "EVENT-ID")]
        before: Option<String>,
        /// Print at most this many events; the service's own bound applies.
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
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
        filter: FilterArgs,
        #[command(flatten)]
        host: HostArg,
    },
    /// Collect the full transcripts of Antigravity CLI, one entry for each
    /// line, with the parent of each conversation.
    AntigravityCli {
        /// The directory of the harness, instead of `.gemini/antigravity-cli`
        /// in `$HOME`.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        #[command(flatten)]
        filter: FilterArgs,
        #[command(flatten)]
        host: HostArg,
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
        filter: FilterArgs,
        #[command(flatten)]
        host: HostArg,
    },
}

/// The flag every collector takes to name the machine: the same, with the same
/// meaning, on each.
#[derive(Debug, Args)]
struct HostArg {
    /// The host every entry of the run names, in place of the system's host
    /// name: for a machine whose own name is not stable, such as a container.
    /// Not empty, no NUL character, at most 512 bytes.
    #[arg(long = "host", value_name = "HOST", value_parser = parse_host)]
    host: Option<Host>,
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
    /// store, API key or vault is read.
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

/// A session of the command line, as the harness wrote it: a text longer than a
/// label is the label the collectors gave it (the domain's `from_harness`).
fn parse_session(text: &str) -> Result<SessionId, String> {
    SessionId::from_harness(text).map_err(|error| error.to_string())
}

/// A stream of the command line, as the harness wrote it.
fn parse_stream(text: &str) -> Result<StreamId, String> {
    StreamId::from_harness(text).map_err(|error| error.to_string())
}

/// A host of the command line.
fn parse_host(text: &str) -> Result<Host, String> {
    Host::new(text).map_err(|error| error.to_string())
}

/// A profile of the command line.
fn parse_profile(text: &str) -> Result<Profile, String> {
    Profile::new(text).map_err(|error| error.to_string())
}

/// A source of the command line, by its canonical name.
fn parse_source(text: &str) -> Result<Source, String> {
    text.parse::<Source>().map_err(|error| error.to_string())
}

/// A search text of the command line: not empty after trimming, no NUL
/// character, at most 1024 bytes.
fn parse_search_text(text: &str) -> Result<SearchText, String> {
    SearchText::new(text).map_err(|error| error.to_string())
}

/// A tag of the command line, `NAME=VALUE`.
fn parse_tag(text: &str) -> Result<Tag, String> {
    text.parse::<Tag>().map_err(|error| error.to_string())
}

/// The order of a search: `arrival` or `time`.
fn parse_order(text: &str) -> Result<search::Order, String> {
    match text {
        "arrival" => Ok(search::Order::Arrival),
        "time" => Ok(search::Order::Time),
        _ => Err("`arrival` or `time`".to_owned()),
    }
}

/// A time of the command line, in the one form the stream format writes.
fn parse_time(text: &str) -> Result<Timestamp, String> {
    time_from_text(text).map_err(|error| error.to_string())
}

/// A kind key of the command line: not empty, and at most 128 bytes.
fn parse_kind_key(text: &str) -> Result<KindKey, String> {
    KindKey::new(text)
}

/// What `main.rs` read from the environment.
pub(crate) struct Env {
    /// `HOME`.
    pub(crate) home: Option<OsString>,
    /// `SESSLOG_STORE_URL`.
    pub(crate) store_url: Option<OsString>,
    /// `SESSLOG_VAULT`.
    pub(crate) vault: Option<OsString>,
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
    /// The reader of the system's host name. A collect command calls it only
    /// when no `--host` is given, and fails when it gives an error, naming the
    /// cause.
    pub(crate) host: fn() -> Result<String, whoami::Error>,
}

/// Parses the arguments; a usage error is for the caller to print and exit on.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(args)
}

/// What decides the store a command reaches: the flags and the variables, each
/// side by side with the other, until one function settles it.
struct StoreSettings {
    url_flag: Option<String>,
    url_var: Option<OsString>,
    vault_flag: Option<String>,
    vault_var: Option<OsString>,
    key_flag: Option<PathBuf>,
    key_file_var: Option<OsString>,
    key_var: Option<OsString>,
}

impl StoreSettings {
    /// The vault of the configuration.
    fn vault(&self) -> Result<VaultId, store_config::StoreConfigError> {
        VaultSetting::resolve(self.vault_flag.as_deref(), self.vault_var.as_deref())
    }

    /// Settles the store URL and the API key, and starts the store: the commands
    /// that reach a service call it before they read a file of their own. It
    /// also returns where the key was read from, to name in a refusal.
    fn open(self) -> anyhow::Result<(BlockingStore<HttpStore>, KeyOrigin)> {
        let url = StoreUrl::resolve(self.url_flag.as_deref(), self.url_var.as_deref())?;
        let source = ApiKeySource::resolve(self.key_flag, self.key_file_var, self.key_var)?;
        let origin = source.origin();
        let token = source.load()?;
        let http = HttpStore::new(url, token, Timeouts::DEFAULT)?;
        let store =
            BlockingStore::new(http).context("the runtime of the store commands did not start")?;
        Ok((store, origin))
    }
}

/// Runs the command.
///
/// # Errors
///
/// Every failure of a command, with its causes.
pub(crate) fn run(cli: Cli, env: Env) -> anyhow::Result<()> {
    if cfg!(not(unix)) {
        return Err(OwnerFileError::UnsupportedPlatform.into());
    }
    let Cli {
        store_url,
        vault,
        api_key_file,
        command,
    } = cli;
    let Env {
        home,
        store_url: store_url_var,
        vault: vault_var,
        api_key_file: api_key_file_var,
        api_key: api_key_var,
        claude_config_dir,
        opencode_db,
        xdg_data_home,
        host: system_host,
    } = env;
    let settings = StoreSettings {
        url_flag: store_url,
        url_var: store_url_var,
        vault_flag: vault,
        vault_var,
        key_flag: api_key_file,
        key_file_var: api_key_file_var,
        key_var: api_key_var,
    };
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    match command {
        Command::Sessions { limit } => {
            let (store, origin) = settings.open()?;
            store::sessions(&store, limit, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Export { output } => {
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            store::export(&store, vault, &output, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Import { file } => {
            let (store, origin) = settings.open()?;
            store::import(&store, &file, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Get { entry } => {
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            store::check_vault(&store, vault)
                .and_then(|()| store::get_entry(&store, vault, entry, &mut out))
                .map_err(|error| explain(error, &origin))
        }
        Command::Scan {
            source,
            stream,
            session,
        } => {
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            let scan = SessionScan {
                source,
                session,
                stream,
            };
            store::scan_entries(&store, vault, &scan, &mut out)
                .map(|_| ())
                .map_err(|error| explain(error, &origin))
        }
        Command::Search {
            text,
            tags,
            session_tags,
            order,
            source,
            host,
            profile,
            session,
            since,
            until,
            limit,
            full,
        } => {
            let filter = SearchFilter::new(source, host, profile, session, since, until)?;
            let query = SearchQuery::tagged(
                text,
                filter,
                tags.into_iter().collect(),
                session_tags.into_iter().collect(),
            )?;
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            let listing = search::Listing {
                limit,
                page: store::ENTRY_PAGE,
                full,
            };
            search::search(&store, vault, &query, order, listing, &mut out)
                .map_err(|error| explain(error, &origin))?;
            // After the hits: what the answers said of the derived tags, which
            // only an HttpStore knows, so it is read here and not in `search`.
            search::warn_tags(store.store().search_tags_told(), &mut err)
        }
        Command::Tags { wait, timeout } => {
            let (store, origin) = settings.open()?;
            let wait = wait.then(|| Duration::from_secs(u64::from(timeout)));
            tags::tags(&store, wait, &mut out).map_err(|error| explain(error, &origin))
        }
        Command::Keys { command } => {
            let (store, origin) = settings.open()?;
            let done = match command {
                KeysCommand::Issue {
                    label,
                    scopes,
                    expires_at,
                    env,
                } => {
                    let request = IssueKeyRequest {
                        label,
                        scopes,
                        expires_at,
                        env,
                    };
                    keys::issue(&store, &request, &mut out, &mut err)
                }
                KeysCommand::List => keys::list(&store, &mut out),
                KeysCommand::Revoke { key_id } => keys::revoke(&store, &key_id, &mut out),
            };
            done.map_err(|error| explain(error, &origin))
        }
        Command::Audit {
            command: AuditCommand::List { before, limit },
        } => {
            let (store, origin) = settings.open()?;
            audit::list(&store, before.as_deref(), limit, &mut out, &mut err)
                .map_err(|error| explain(error, &origin))
        }
        Command::Schema { kind_key } => {
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            schema::schema(&store, vault, kind_key, store::ENTRY_PAGE, &mut out)
                .map_err(|error| explain(error, &origin))
        }
        Command::Collect {
            command:
                CollectCommand::ClaudeCode {
                    dir,
                    filter,
                    host: host_arg,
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
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            let host = collect::host_name(host_arg.host, system_host)?;
            let dir = ClaudeCodeDir::resolve(dir, claude_config_dir, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                vault,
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
                    filter,
                    host: host_arg,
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
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            let host = collect::host_name(host_arg.host, system_host)?;
            let dir = AntigravityDir::resolve(dir, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                vault,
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
                    filter,
                    host: host_arg,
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
            let vault = settings.vault()?;
            let (store, origin) = settings.open()?;
            let host = collect::host_name(host_arg.host, system_host)?;
            let config = OpencodeConfig::resolve(db, opencode_db, xdg_data_home, home)?;
            let mut clock = collect::system_clock;
            let context = collect::Context {
                store: &store,
                vault,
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

    fn kind_of(args: &[&str]) -> Option<ErrorKind> {
        parse_args(args).err().map(|error| error.kind())
    }

    /// 32 bytes of zeros as the text of an entry identifier.
    fn entry_text() -> String {
        "A".repeat(43)
    }

    #[test]
    fn the_store_commands_parse() {
        let entry = entry_text();
        let cases: Vec<Vec<&str>> = vec![
            vec!["sesslog", "sessions"],
            vec!["sesslog", "sessions", "--limit", "5"],
            vec!["sesslog", "get", &entry],
            vec!["sesslog", "scan", "--source", "claude-code", "ses-1"],
            vec![
                "sesslog",
                "scan",
                "--source",
                "claude-code",
                "--stream",
                "subagent:a1",
                "ses-1",
            ],
            vec!["sesslog", "schema"],
            vec!["sesslog", "schema", "--kind-key=role"],
            vec!["sesslog", "export", "--output", "out.jsonl"],
            vec!["sesslog", "import", "in.jsonl"],
        ];
        for args in cases {
            assert!(parse_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_key_and_audit_commands_parse_and_pass_their_text_on_unchecked() {
        let issue = parse_args(&[
            "sesslog",
            "keys",
            "issue",
            "--label",
            "ci",
            "--scope",
            "ingest",
            "--scope",
            "root",
            "--expires-at",
            "2030-01-01T00:00:00.000000Z",
            "--env",
            "Test",
        ])
        .unwrap();
        let Command::Keys {
            command:
                KeysCommand::Issue {
                    label,
                    scopes,
                    expires_at,
                    env,
                },
        } = issue.command
        else {
            panic!("not an issue command");
        };
        assert_eq!(label, "ci");
        // A scope and an environment label the service would refuse are the
        // service's to refuse, not the parser's.
        assert_eq!(scopes, ["ingest", "root"]);
        assert!(expires_at.is_some());
        assert_eq!(env.as_deref(), Some("Test"));

        assert!(matches!(
            parse_args(&["sesslog", "keys", "list"]).unwrap().command,
            Command::Keys {
                command: KeysCommand::List
            }
        ));
        let Command::Keys {
            command: KeysCommand::Revoke { key_id },
        } = parse_args(&["sesslog", "keys", "revoke", "whatever"])
            .unwrap()
            .command
        else {
            panic!("not a revoke command");
        };
        assert_eq!(key_id, "whatever");
        let Command::Audit {
            command: AuditCommand::List { before, limit },
        } = parse_args(&["sesslog", "audit", "list", "--before", "9", "--limit", "5"])
            .unwrap()
            .command
        else {
            panic!("not an audit list command");
        };
        assert_eq!((before.as_deref(), limit), (Some("9"), Some(5)));
        // The store flags are global, and no command names a vault.
        assert!(parse_args(&["sesslog", "audit", "list", "--store-url=https://x.example"]).is_ok());
    }

    #[test]
    fn the_key_and_audit_commands_have_no_other_way_to_a_key_or_a_token() {
        for args in [
            vec!["sesslog", "keys"],
            vec!["sesslog", "keys", "issue"],
            vec![
                "sesslog",
                "keys",
                "issue",
                "--label",
                "ci",
                "--expires-at",
                "tomorrow",
            ],
            vec!["sesslog", "keys", "revoke"],
            vec!["sesslog", "keys", "mint"],
            vec!["sesslog", "audit", "list", "--limit", "many"],
            vec!["sesslog", "audit", "list", "--limit", "-1"],
            vec!["sesslog", "audit", "prune"],
        ] {
            assert!(parse_args(&args).is_err(), "{args:?}");
        }
    }

    /// What a `tags` command parsed to.
    fn tags_of(args: &[&str]) -> (bool, u32) {
        let Command::Tags { wait, timeout } = parse_args(args).unwrap().command else {
            panic!("not a tags command: {args:?}");
        };
        (wait, timeout)
    }

    #[test]
    fn the_tags_command_takes_a_wait_and_a_time_of_one_to_a_day() {
        assert_eq!(tags_of(&["sesslog", "tags"]), (false, 600));
        assert_eq!(tags_of(&["sesslog", "tags", "--wait"]), (true, 600));
        assert_eq!(
            tags_of(&["sesslog", "tags", "--wait", "--timeout", "1"]),
            (true, 1)
        );
        assert_eq!(
            tags_of(&["sesslog", "tags", "--wait", "--timeout=86400"]),
            (true, 86_400)
        );
        for timeout in ["0", "86401", "soon", ""] {
            assert_eq!(
                kind_of(&["sesslog", "tags", "--wait", "--timeout", timeout]),
                Some(ErrorKind::ValueValidation),
                "{timeout:?}"
            );
        }
        // The store flags are global, as for every store command.
        assert!(parse_args(&["sesslog", "tags", "--store-url=https://x.example"]).is_ok());
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_a_usage_error() {
        for args in [
            vec!["sesslog", "sessions", "--limit", "0"],
            vec!["sesslog", "sessions", "--limit", "many"],
            vec!["sesslog", "get", "not base64!"],
            vec!["sesslog", "get", "AAAA"],
            vec!["sesslog", "scan", "--source", "not-a-harness", "ses-1"],
            vec!["sesslog", "scan", "--source", "claude-code", ""],
            vec![
                "sesslog",
                "scan",
                "--source",
                "claude-code",
                "--stream",
                "",
                "ses-1",
            ],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::ValueValidation), "{args:?}");
        }
        assert_eq!(
            kind_of(&["sesslog", "scan", "ses-1"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        for command in ["export", "import", "get", "search"] {
            assert_eq!(
                kind_of(&["sesslog", command]),
                Some(ErrorKind::MissingRequiredArgument),
                "{command}"
            );
        }
        let long = "k".repeat(129);
        for kind_key in ["", long.as_str()] {
            assert_eq!(
                kind_of(&["sesslog", "schema", "--kind-key", kind_key]),
                Some(ErrorKind::ValueValidation)
            );
        }
        assert!(parse_args(&["sesslog", "schema", "extra"]).is_err());
    }

    /// What a search command parsed to, as plain values.
    struct SearchArgs {
        text: String,
        tags: Vec<String>,
        session_tags: Vec<String>,
        order: search::Order,
        source: Option<Source>,
        host: Option<String>,
        profile: Option<String>,
        session: Option<String>,
        since: Option<i64>,
        until: Option<i64>,
        limit: u32,
        full: bool,
    }

    fn search_of(args: &[&str]) -> SearchArgs {
        let cli = parse_args(args).unwrap();
        let Command::Search {
            text,
            tags,
            session_tags,
            order,
            source,
            host,
            profile,
            session,
            since,
            until,
            limit,
            full,
        } = cli.command
        else {
            panic!("not a search command: {args:?}");
        };
        SearchArgs {
            text: text.map_or_else(String::new, |text| text.as_str().to_owned()),
            tags: tags.iter().map(ToString::to_string).collect(),
            session_tags: session_tags.iter().map(ToString::to_string).collect(),
            order,
            source,
            host: host.map(|host| host.as_str().to_owned()),
            profile: profile.map(|profile| profile.as_str().to_owned()),
            session: session.map(|session| session.as_str().to_owned()),
            since: since.map(Timestamp::unix_micros),
            until: until.map(Timestamp::unix_micros),
            limit,
            full,
        }
    }

    #[test]
    fn the_search_command_takes_a_text_and_the_filters() {
        let plain = search_of(&["sesslog", "search", "cargo test"]);
        assert_eq!(plain.text, "cargo test");
        assert_eq!(plain.source, None);
        assert_eq!(plain.host, None);
        assert_eq!(plain.profile, None);
        assert_eq!(plain.session, None);
        assert_eq!((plain.since, plain.until), (None, None));
        assert_eq!((plain.limit, plain.full), (50, false));

        let all = search_of(&[
            "sesslog",
            "search",
            "  needle  ",
            "--source",
            "opencode",
            "--host",
            "host-a",
            "--profile",
            "work",
            "--session",
            "ses-1",
            "--since",
            "2023-11-14T22:13:20.000000Z",
            "--until=2023-11-14T22:13:21.000000Z",
            "--limit",
            "7",
            "--full",
        ]);
        assert_eq!(all.text, "needle", "the text is trimmed");
        assert_eq!(all.source, Some(Source::OpenCode));
        assert_eq!(all.host.as_deref(), Some("host-a"));
        assert_eq!(all.profile.as_deref(), Some("work"));
        assert_eq!(all.session.as_deref(), Some("ses-1"));
        assert_eq!(all.since, Some(1_700_000_000_000_000));
        assert_eq!(all.until, Some(1_700_000_001_000_000));
        assert_eq!((all.limit, all.full), (7, true));

        // A text that starts with a dash follows `--`.
        assert_eq!(search_of(&["sesslog", "search", "--", "-x"]).text, "-x");
        // A Japanese text is a text like any other.
        assert_eq!(search_of(&["sesslog", "search", "検索"]).text, "検索");
        assert!(plain.tags.is_empty() && plain.session_tags.is_empty());
        assert_eq!(plain.order, search::Order::Arrival);
    }

    #[test]
    fn the_search_command_takes_tags_an_order_and_no_text_with_a_tag() {
        let tagged = search_of(&[
            "sesslog",
            "search",
            "needle",
            "--tag",
            "speaker=user",
            "--tag=layer=conversation",
            "--session-tag",
            "path=/work/a b.rs",
            "--order",
            "time",
        ]);
        assert_eq!(tagged.text, "needle");
        assert_eq!(tagged.tags, ["speaker=user", "layer=conversation"]);
        assert_eq!(tagged.session_tags, ["path=/work/a b.rs"]);
        assert_eq!(tagged.order, search::Order::Time);

        let by_tag = search_of(&["sesslog", "search", "--tag", "failed=true"]);
        assert_eq!(by_tag.text, "");
        assert_eq!(by_tag.tags, ["failed=true"]);
        let by_session = search_of(&["sesslog", "search", "--session-tag", "driver=person"]);
        assert_eq!(by_session.session_tags, ["driver=person"]);

        // No text and no tag is a missing argument; a tag that is no tag and an
        // order that is none are refused values.
        assert_eq!(
            kind_of(&["sesslog", "search"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind_of(&["sesslog", "search", "--order", "time"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        for args in [
            vec!["sesslog", "search", "a", "--tag", "speaker"],
            vec!["sesslog", "search", "a", "--tag", "Speaker=user"],
            vec!["sesslog", "search", "a", "--session-tag", "=x"],
            vec!["sesslog", "search", "a", "--order", "newest"],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::ValueValidation), "{args:?}");
        }
    }

    #[test]
    fn a_search_value_of_the_wrong_kind_is_a_usage_error() {
        let long = "x".repeat(1025);
        for args in [
            vec!["sesslog", "search", ""],
            vec!["sesslog", "search", "   "],
            vec!["sesslog", "search", long.as_str()],
            vec!["sesslog", "search", "a", "--source", "not-a-harness"],
            vec!["sesslog", "search", "a", "--host", ""],
            vec!["sesslog", "search", "a", "--profile", ""],
            vec!["sesslog", "search", "a", "--session", ""],
            vec!["sesslog", "search", "a", "--since", "yesterday"],
            vec!["sesslog", "search", "a", "--until", "2023-11-14"],
            vec!["sesslog", "search", "a", "--limit", "0"],
            vec!["sesslog", "search", "a", "--limit", "many"],
        ] {
            assert_eq!(kind_of(&args), Some(ErrorKind::ValueValidation), "{args:?}");
        }
    }

    #[test]
    fn the_store_flags_are_global_and_no_flag_takes_a_token() {
        let vault = "2f0c9e1a-77b4-4c1d-9a3e-5b6d8f102c47";
        for args in [
            vec!["sesslog", "--store-url=https://x.example", "sessions"],
            vec!["sesslog", "sessions", "--store-url=https://x.example"],
            vec!["sesslog", "--api-key-file=k", "import", "f"],
            vec!["sesslog", "--vault", vault, "search", "a"],
            vec!["sesslog", "search", "a", "--vault", vault],
            vec![
                "sesslog",
                "export",
                "--output",
                "o",
                "--api-key-file",
                "k",
                "--store-url",
                "https://x.example",
                "--vault",
                vault,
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

    #[test]
    fn an_unknown_command_or_flag_is_refused() {
        for args in [
            vec!["sesslog", "no-such-command"],
            vec!["sesslog", "sessions", "--no-such-flag"],
            vec!["sesslog", "--no-such-flag=x", "sessions"],
        ] {
            assert!(parse_args(&args).is_err(), "{args:?}");
        }
    }

    /// The harnesses' collect commands, by their names.
    const COLLECTORS: [&str; 3] = ["claude-code", "antigravity-cli", "opencode"];

    #[test]
    fn the_collect_commands_parse_with_a_directory_or_databases() {
        for args in [
            vec!["sesslog", "collect", "claude-code"],
            vec!["sesslog", "collect", "claude-code", "--dir", "d"],
            vec!["sesslog", "collect", "antigravity-cli"],
            vec!["sesslog", "collect", "antigravity-cli", "--dir", "d"],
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
            ],
            vec![
                "sesslog",
                "--store-url=https://x.example",
                "collect",
                "claude-code",
                "--dir=d",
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
    }

    #[test]
    fn the_collect_command_refuses_what_it_does_not_take() {
        assert!(parse_args(&["sesslog", "collect"]).is_err());
        assert!(parse_args(&["sesslog", "collect", "no-such-harness"]).is_err());
        for collector in COLLECTORS {
            for flag in ["--no-such-flag", "--no-such-flag=x"] {
                assert_eq!(
                    kind_of(&["sesslog", "collect", collector, flag]),
                    Some(ErrorKind::UnknownArgument),
                    "{collector} {flag}"
                );
            }
        }
    }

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
    fn a_dry_run_takes_the_flags_of_a_run() {
        for collector in COLLECTORS {
            for args in [
                vec!["sesslog", "collect", collector, "--dry-run"],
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
        }
    }

    /// The `--host` a collect command parsed to.
    fn host_of(args: &[&str]) -> Option<String> {
        let cli = parse_args(args).unwrap();
        let Command::Collect { command } = cli.command else {
            panic!("not a collect command: {args:?}");
        };
        let (CollectCommand::ClaudeCode { host, .. }
        | CollectCommand::AntigravityCli { host, .. }
        | CollectCommand::Opencode { host, .. }) = command;
        host.host.map(|host| host.as_str().to_owned())
    }

    #[test]
    fn every_collector_takes_a_host_and_refuses_one_that_is_not_a_label() {
        let long = "h".repeat(513);
        for collector in COLLECTORS {
            assert_eq!(host_of(&["sesslog", "collect", collector]), None);
            assert_eq!(
                host_of(&["sesslog", "collect", collector, "--host", "box-1"]),
                Some("box-1".to_owned())
            );
            // A dry run takes it as a run does, with the other flags.
            assert_eq!(
                host_of(&[
                    "sesslog",
                    "collect",
                    collector,
                    "--include=-a",
                    "--host=box-1",
                    "--dry-run"
                ]),
                Some("box-1".to_owned())
            );
            for bad in ["", "a\0b", long.as_str()] {
                let attached = format!("--host={bad}");
                assert_eq!(
                    kind_of(&["sesslog", "collect", collector, &attached]),
                    Some(ErrorKind::ValueValidation),
                    "{collector} {bad:?}"
                );
            }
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
}
