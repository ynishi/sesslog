//! OpenCode's databases: which ones to read, how to open each without writing
//! or locking for writing, and each row of its known tables as an entry.
//!
//! OpenCode keeps its sessions in SQLite, in one or more database files, in two
//! schema generations (`schema` names the tables), updated in place. Every row of
//! a known table is one entry of the stream of its table; `row` says how its raw
//! bytes, slot, session, sequence and times are made, and the "Collect commands"
//! section of the crate doc says what an entry holds. Only this module names
//! `rusqlite`.
//!
//! # Flow
//!
//! ```text
//! OpencodeConfig::resolve(--db.., OPENCODE_DB, XDG_DATA_HOME, HOME) ──> [profile, path]
//!   │
//!   └─> for each database, in the order given:
//!         Filter::judge([profile], Group) ──> None? ──> the excludes are recorded,
//!           │                                           the database is not opened
//!         open_database ──> Sidecars (the first 100 bytes, the length, which of
//!           │                         -wal -shm -journal are there)
//!           │                  └─> open_plan (pure) ──┬─ Refuse ──> Skip
//!           │                                         ├─ -wal and -shm ──── mode=ro&readonly_shm=1
//!           │                                         ├─ no -wal, WAL ───── mode=ro&immutable=1
//!           │                                         └─ no -wal, rollback  mode=ro
//!           │                                         (-wal alone, either header: Refuse)
//!           │                  READ_ONLY | URI | NO_MUTEX, never CREATE; then
//!           │                  NO_CKPT_ON_CLOSE, the busy timeout, query_only
//!           │
//!         EntrySink::begin(Origin { group: profile })
//!           │
//!         read_database (one read transaction)
//!           │   sqlite_master ──> known_tables ──> for each table, older generation first:
//!           │     table_info ──> lacking? ──> Skip of the table
//!           │     SELECT, one row at a time ──> Row ──> (a filter is given: session ──>
//!           │          │                         │       Filter::judge([profile, session], Name)
//!           │          │                         │       not selected ──> passed over)
//!           │          │                         │     slot, session, sequence, raw bytes, times
//!           │          │                         │ a row that cannot be placed ──> Skip of the row
//!           │          └─> EntrySink::send ──────┘ TooLarge ──> Skip of the row
//!           │
//!         an immutable read: the file's facts and the absence of the -wal are checked again
//!         close (a failure is a Notice)
//! ```
//!
//! # Invariants
//!
//! - **Opened without writing.** A connection opened only with
//!   `SQLITE_OPEN_READONLY` opens the `-shm` read-write and creates it when it is
//!   missing, takes an exclusive lock on its first byte and truncates it when it
//!   is the first to attach, creates the `-wal` when the header says WAL and none
//!   is there, and recovers an invalid `-shm` under the exclusive WAL write lock.
//!   So the open is planned from the files ([`open_plan`], pure): a WAL database
//!   with no `-wal` is opened `immutable=1` (the harness is not running, since it
//!   keeps its `-wal` while it is open and removes it on its last close, so every
//!   committed row is in the file; nothing beside the file is opened and no lock
//!   is taken); one with a `-wal` and a `-shm` is opened `readonly_shm=1` (the
//!   `-shm` read-only, never created, truncated or recovered; with no writer
//!   attached the WAL is read into memory of the connection's own, with one
//!   attached a read mark the writer set is shared and none is written); a
//!   rollback-journal database with no `-wal` is opened `mode=ro` (a `-wal`
//!   beside any database is planned by the sidecars, since SQLite opens it
//!   whatever the header says; one that appears between the plan and the open
//!   of a rollback-journal database is met on the plain read-only path, which
//!   creates a `-shm`). The URI is `file:` and the absolute path, every byte
//!   but ASCII letters, digits, `/`, `-`, `.`, `_` and `~` percent-encoded, so
//!   `?`, `#`, `%` and bytes that are not UTF-8 stay in the path; the second
//!   `/` of a path that starts with two is encoded too, since SQLite reads what
//!   follows `file://` as a host. The order after the open is fixed:
//!   `NO_CKPT_ON_CLOSE` before any statement, the busy timeout, `query_only`,
//!   the read transaction and its end, the check of an immutable read, then an
//!   explicit close. The main file's descriptor is read-only, so every lock it
//!   takes is a shared one, and its close checkpoints nothing and deletes no
//!   file.
//! - **What the open leaves.** The three things the crate doc's Security section
//!   states, all of the case with a `-wal` and a `-shm`: (a) when the harness
//!   closes and removes its `-wal` between the plan and the open, SQLite creates
//!   an empty `-wal` (the open then fails on the missing `-shm`, a skip; SQLite
//!   ignores an empty `-wal`, and a later run meets the case below and skips the
//!   database until OpenCode opens it again); in a directory the user cannot
//!   write, the open fails with `SQLITE_READONLY_DIRECTORY` and nothing is
//!   created; (b) SQLite opens an existing `-wal` with a read-write descriptor,
//!   through which nothing is written, and read-only only when the file itself
//!   cannot be opened read-write; (c) when the `-shm` header is not valid, SQLite
//!   takes a shared lock on the WAL write-lock byte for an instant, and the read
//!   fails with `SQLITE_READONLY_RECOVERY`.
//! - **A `-wal` and no `-shm`, or a `-journal`, is refused.** `readonly_shm`
//!   cannot open a missing `-shm`, and any other mode would create it or miss the
//!   WAL; a rollback in progress cannot be finished by a read-only connection.
//!   The `-wal` may be an empty one an earlier run left (a); the plan cannot tell
//!   it from a harness's, and the refusal says so.
//! - **One snapshot.** All the tables of one database are read in one read
//!   transaction, so a run sees one state of the database; while it lasts the
//!   harness's checkpoints cannot pass the read mark it uses, so the `-wal` may
//!   grow until the run ends.
//! - **A row is handed over as it is read.** Each row goes to the sink while its
//!   statement is being stepped, before the next step, and no table is collected
//!   first, so memory holds one row, and an interrupt or a failure between two
//!   steps ends the read with the rows before it sent.
//! - **The filter is applied in the walk, by the name `<profile>/<session>`.**
//!   `<profile>` is the database's profile and `<session>` the value of the
//!   row's session column, whole. A database whose profile the filter judges
//!   `None` as a group is not opened (no skip, no notice, not counted) and the
//!   excludes of the verdict are recorded; any other is opened and read as
//!   without a filter, and, when a filter is given, the session column of each
//!   row is read first and the row judged by its full name: one not selected is
//!   passed over before its slot, raw bytes and entry are made, so it is not
//!   built, sent, counted or skipped (the rows are stepped in SQLite all
//!   the same), and the excludes of the verdict are recorded. A row selected is
//!   built and sent exactly as in a full run, and the includes of the verdict
//!   are recorded in `Matches` once the row has been handed to the sink, so an
//!   include matches only when a row was handed over. A row whose session cannot
//!   be read as text has no name: with an include it is passed over, since it
//!   cannot be selected; with excludes only it goes on, and its build is the
//!   skip of a full run. With no filter nothing of this runs. No field of an
//!   entry depends on the filter, so an entry has the identifier a full run
//!   gives it. The filter is decided by `Filter::judge` alone; this module only
//!   records what a verdict says.
//! - **An immutable read is checked.** The file's device, inode, size and
//!   modification time are taken before the open and compared after the read
//!   transaction ends, and the absence of the `-wal` is checked again; a change
//!   is a skip of the database that says its rows may be of two states. The rows
//!   sent stay sent, and the next run sends the right ones as new entries where
//!   they differ. A change that leaves all four as they were is not seen.
//! - **A long session or slot is labelled by its hash, in the domain.** The slot
//!   of a row is `<stream>:<key as a JSON array>`, up to 16 KiB, and a session up
//!   to 4 KiB. The session, the stream and the slot are made with
//!   `SessionId::from_harness`, `StreamId::from_harness` and
//!   `SlotId::from_harness`: a text of at most 512 bytes is its own label, and a
//!   longer one is labelled `sha256:` and the lower-case hex SHA-256 of its
//!   bytes. The rule is the domain's, not this collector's. The raw bytes are
//!   untouched.
//! - **The same bytes on every run, no state here.** Every run reads every row
//!   of every known table and hands it to the frame: an unchanged row is the same
//!   entry, which the vault holds, so the frame does not send it; a row the
//!   harness updated has other raw bytes, so it is a new entry in the same slot
//!   with its new `time_updated` in the header, and is sent. A row the harness
//!   deleted stays stored. The identifier holds no profile, so the same row
//!   under two profiles is one entry: the store keeps the first one sent, with
//!   that one's profile.
//! - **A failing database is not the run's.** A refusal, an open or a read that
//!   fails and an immutable read that changed are skips of that database, and
//!   the others are read. Only what the sink answers fatal, and the
//!   configuration, end the run.
//! - **What is counted.** `Report::read` is the databases whose read transaction
//!   ended without an error and, for an immutable read, whose file did not change,
//!   whether or not a table or a row of them was skipped and whether or not the
//!   close failed. A database refused, not opened (a filter included), with no known table, failing
//!   during its read or changed during it is not counted. `Report::unread_times`
//!   counts an entry once when a time of it was there and was not read.
//!
//! # Errors
//!
//! - **The configuration** ([`OpencodeConfigError`], the command exits `1` before
//!   anything is read): no `--db` and no default found, because neither
//!   `OPENCODE_DB`, `XDG_DATA_HOME` nor `HOME` gives a place (pass `--db`);
//!   `OPENCODE_DB` is `:memory:`, which keeps no file (pass `--db`); a database
//!   whose file name is not a profile (name one, `--db PROFILE=PATH`); two
//!   databases under one profile (give each its own). A `--db` that is not
//!   `[PROFILE=]PATH`, with a profile of 1 to 64 letters, digits, `.`, `_` and
//!   `-`, is a usage error and exits `2`.
//! - **A skip of a database** names it as `<profile> (<path>)` and says why; the
//!   exit is `1`. Refused: not a regular file; not a SQLite database; a header
//!   that names no journal mode the harness uses; a `-journal` beside it or a
//!   `-wal` with no `-shm` (start OpenCode once, then run again; when no process
//!   (OpenCode or another program) has the database open and the `-wal` is 0
//!   bytes, that `-wal` may be removed). Not
//!   opened or failing during its read: `SQLITE_BUSY` (another process holds it:
//!   run again), `SQLITE_READONLY_RECOVERY` (the harness's index needs recovery:
//!   start OpenCode once), `SQLITE_READONLY_CANTINIT` (the index holds no
//!   read mark this command may use: run again later, or after using
//!   OpenCode), `SQLITE_CANTOPEN` (check the path and mode), `SQLITE_NOTADB` and `SQLITE_CORRUPT` (not a
//!   database, or a damaged one), and any other code with its name and message
//!   (run again, and report it if it lasts). No known table: it is not an
//!   OpenCode database, or one of a schema this collector does not know. Changed
//!   during an immutable read: run again.
//! - **A skip of a table** names a column it needs that is not there, or a column
//!   name that is not UTF-8: the collector needs an update to the harness's
//!   schema; the other tables are read.
//! - **A skip of a row** names the table and the slot (or the row's position when
//!   there is no slot) and says what could not be placed (see `row`), or that no
//!   store can take it. It lasts as long as the row does. A row the filter passes
//!   over is no skip; a row whose session cannot be read is a skip only when no
//!   `--include` is given.
//! - **A filter that selects nothing** is no error of this module: a database it
//!   leaves out is not opened, so even one that could not be opened is no skip;
//!   an include no row was handed over for is left unrecorded in `Matches`, and
//!   the frame reports it (exit `1`). To check a filter, run it with `--dry-run`.
//! - **A notice** is a close that failed after the rows were read and sent.

mod row;
mod schema;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, ffi};
use sesslog::domain::{Profile, Sequence, SessionId, SlotId, StreamId};

use self::row::{Cell, Row, RowError};
use self::schema::{Generation, Table};
use super::filter::{Below, Filter, Judged, Matches};
use super::{CollectError, Collected, EntrySink, Notice, Origin, Report, SinkError, Skip};

/// How long a statement waits for a lock another process holds.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The most bytes a profile name holds.
const MAX_PROFILE: usize = 64;

/// The bytes of a database's header that are read.
const HEADER_LEN: usize = 100;

/// The start of every SQLite database file.
const HEADER_STRING: &[u8; 16] = b"SQLite format 3\0";

/// A `--db` as the command line gives it: a path, with a profile or without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct DbArg {
    profile: Option<String>,
    path: PathBuf,
}

/// Whether a text is a profile: 1 to 64 bytes of ASCII letters, digits, `.`,
/// `_` and `-`.
fn is_profile(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_PROFILE
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// A `--db` of the command line: `[PROFILE=]PATH`. When the value holds `=`,
/// the profile is what precedes the first one; a path that holds `=` is given
/// with a profile.
///
/// # Errors
///
/// The text of a usage error for a profile that is not 1 to 64 bytes of ASCII
/// letters, digits, `.`, `_` and `-`, and for an empty path.
pub(in crate::cli) fn parse_db_arg(text: &str) -> Result<DbArg, String> {
    let (profile, path) = match text.split_once('=') {
        Some((profile, path)) => {
            if !is_profile(profile) {
                return Err(format!(
                    "the profile `{profile}` is not 1 to {MAX_PROFILE} letters, digits, `.`, `_` and `-`"
                ));
            }
            (Some(profile.to_owned()), path)
        }
        None => (None, text),
    };
    if path.is_empty() {
        return Err("the path of the database is empty".to_owned());
    }
    Ok(DbArg {
        profile,
        path: PathBuf::from(path),
    })
}

/// A database to read, with the profile it is read under.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpencodeDb {
    profile: String,
    path: PathBuf,
}

/// The databases to read, in order, and how long to wait for a lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct OpencodeConfig {
    dbs: Vec<OpencodeDb>,
    busy_timeout: Duration,
}

/// Why the databases cannot be settled. The module doc says each one's fix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(in crate::cli) enum OpencodeConfigError {
    /// No `--db`, and nothing gives OpenCode's own database.
    #[error(
        "no database: pass --db [PROFILE=]PATH, or set OPENCODE_DB, XDG_DATA_HOME or HOME so that OpenCode's own database is found"
    )]
    NoDatabase,
    /// `OPENCODE_DB` names no file.
    #[error(
        "OPENCODE_DB is `:memory:`, which keeps no file to read; name a database with --db [PROFILE=]PATH"
    )]
    MemoryDatabase,
    /// The file name of a database is not a profile.
    #[error(
        "the file name of {} is not a profile (1 to 64 letters, digits, `.`, `_` and `-`); name one with --db PROFILE=PATH",
        .path.display()
    )]
    ProfileNeeded {
        /// The database.
        path: PathBuf,
    },
    /// Two databases have one profile.
    #[error(
        "the profile `{profile}` is given to two databases; give each database a profile of its own"
    )]
    DuplicateProfile {
        /// The profile.
        profile: String,
    },
}

impl OpencodeConfig {
    /// The databases to read, decided here and nowhere else: each `--db`, with
    /// the profile it names or, without one, its file's name without its
    /// extension (`opencode` for `opencode.db`); without any `--db`, the one
    /// database OpenCode itself uses: `OPENCODE_DB` when it is set and not empty
    /// (taken in the data directory when it is relative), else `opencode.db`,
    /// in `opencode` of `$XDG_DATA_HOME` when that is set and not empty, else of
    /// `.local/share` in `$HOME`.
    ///
    /// # Errors
    ///
    /// [`OpencodeConfigError`] when there is no database, when `OPENCODE_DB` is
    /// `:memory:`, when a file name is no profile, and when two databases have
    /// one profile.
    pub(in crate::cli) fn resolve(
        dbs: Vec<DbArg>,
        opencode_db: Option<OsString>,
        xdg_data_home: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<Self, OpencodeConfigError> {
        let named: Vec<DbArg> = if dbs.is_empty() {
            vec![DbArg {
                profile: None,
                path: default_database(opencode_db, xdg_data_home, home)?,
            }]
        } else {
            dbs
        };
        let mut found: Vec<OpencodeDb> = Vec::with_capacity(named.len());
        for db in named {
            let profile = match db.profile {
                Some(profile) => profile,
                None => default_profile(&db.path)?,
            };
            if found.iter().any(|known| known.profile == profile) {
                return Err(OpencodeConfigError::DuplicateProfile { profile });
            }
            found.push(OpencodeDb {
                profile,
                path: db.path,
            });
        }
        Ok(Self {
            dbs: found,
            busy_timeout: BUSY_TIMEOUT,
        })
    }
}

/// The profile of a database named without one: its file's name without its
/// extension.
fn default_profile(path: &Path) -> Result<String, OpencodeConfigError> {
    match path.file_stem().and_then(OsStr::to_str) {
        Some(stem) if is_profile(stem) => Ok(stem.to_owned()),
        _ => Err(OpencodeConfigError::ProfileNeeded {
            path: path.to_path_buf(),
        }),
    }
}

/// The database OpenCode itself uses.
fn default_database(
    opencode_db: Option<OsString>,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<PathBuf, OpencodeConfigError> {
    let name = opencode_db.filter(|name| !name.is_empty());
    if let Some(name) = &name {
        if name.as_os_str() == ":memory:" {
            return Err(OpencodeConfigError::MemoryDatabase);
        }
        if Path::new(name).is_absolute() {
            return Ok(PathBuf::from(name));
        }
    }
    let data_dir = match (
        xdg_data_home.filter(|dir| !dir.is_empty()),
        home.filter(|dir| !dir.is_empty()),
    ) {
        (Some(xdg), _) => PathBuf::from(xdg).join("opencode"),
        (None, Some(home)) => PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("opencode"),
        (None, None) => return Err(OpencodeConfigError::NoDatabase),
    };
    let file = match name {
        Some(name) => name,
        None => OsString::from("opencode.db"),
    };
    Ok(data_dir.join(file))
}

/// What is known of the files of a database, from which the open is planned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sidecars {
    /// Whether the path is a regular file, a link followed.
    regular: bool,
    /// The first 100 bytes of the file, or fewer when it is shorter.
    header: Vec<u8>,
    /// The length of the file.
    len: u64,
    /// Whether `<path>-wal` is there.
    wal: bool,
    /// Whether `<path>-shm` is there.
    shm: bool,
    /// Whether `<path>-journal` is there.
    journal: bool,
}

/// How a database is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    /// A WAL database with no `-wal`: `mode=ro&immutable=1`.
    Immutable,
    /// A WAL database with a `-wal` and a `-shm`: `mode=ro&readonly_shm=1`.
    ReadonlyShm,
    /// A rollback-journal database: `mode=ro`.
    ReadOnly,
}

impl OpenMode {
    /// The query of the URI.
    fn query(self) -> &'static str {
        match self {
            Self::Immutable => "mode=ro&immutable=1",
            Self::ReadonlyShm => "mode=ro&readonly_shm=1",
            Self::ReadOnly => "mode=ro",
        }
    }
}

/// Why a database is not opened, from what is beside it. Its text is the cause
/// of the skip.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum PlanRefusal {
    /// The path is a directory, a device or the like.
    #[error("it is not a regular file")]
    NotRegular,
    /// The file is no SQLite database.
    #[error(
        "it is not a SQLite database: it is shorter than 100 bytes or does not start with SQLite's header"
    )]
    NotDatabase,
    /// Bytes 18 and 19 name no mode the harness uses.
    #[error(
        "its header names a journal mode this collector does not read (bytes 18 and 19 are {write} and {read}, and must be both 1 or both 2)"
    )]
    UnknownMode {
        /// Byte 18.
        write: u8,
        /// Byte 19.
        read: u8,
    },
    /// A rollback is in progress.
    #[error(
        "a `-journal` is beside it, so a rollback is in progress, which a read-only connection cannot finish; start OpenCode once so that it finishes, then run again"
    )]
    Journal,
    /// A `-wal` with no `-shm`.
    #[error(
        "a `-wal` is beside it and no `-shm`, and a read-only open cannot read the WAL without one; the `-wal` may be an empty one that an earlier run of this command left when OpenCode closed at that instant; start OpenCode once, then run again, or, when no process (OpenCode or another program) has the database open and the `-wal` is 0 bytes, that `-wal` may be removed"
    )]
    WalWithoutShm,
}

/// What the plan decides.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OpenPlan {
    /// Open it this way.
    Open(OpenMode),
    /// Do not open it.
    Refuse(PlanRefusal),
}

/// The open of a database, from the first 100 bytes of its file, its length and
/// which of `-wal`, `-shm` and `-journal` are there. Pure.
fn open_plan(sidecars: &Sidecars) -> OpenPlan {
    if !sidecars.regular {
        return OpenPlan::Refuse(PlanRefusal::NotRegular);
    }
    let header = &sidecars.header;
    if sidecars.len < HEADER_LEN as u64
        || header.len() < HEADER_LEN
        || !header.starts_with(HEADER_STRING)
    {
        return OpenPlan::Refuse(PlanRefusal::NotDatabase);
    }
    let (Some(&write), Some(&read)) = (header.get(18), header.get(19)) else {
        return OpenPlan::Refuse(PlanRefusal::NotDatabase);
    };
    let wal_mode = match (write, read) {
        (1, 1) => false,
        (2, 2) => true,
        _ => return OpenPlan::Refuse(PlanRefusal::UnknownMode { write, read }),
    };
    if sidecars.journal {
        return OpenPlan::Refuse(PlanRefusal::Journal);
    }
    // SQLite opens an existing `-wal` whatever the header says, so the sidecars
    // decide before the header's mode does.
    match (sidecars.wal, sidecars.shm) {
        (true, true) => OpenPlan::Open(OpenMode::ReadonlyShm),
        (true, false) => OpenPlan::Refuse(PlanRefusal::WalWithoutShm),
        (false, _) if wal_mode => OpenPlan::Open(OpenMode::Immutable),
        (false, _) => OpenPlan::Open(OpenMode::ReadOnly),
    }
}

/// Every byte but ASCII letters, digits, `/`, `-`, `.`, `_` and `~`, as `%XX`.
///
/// The second `/` of a path that starts with two is encoded too, so that
/// SQLite does not read what follows `file://` as a host.
fn percent_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len());
    for (index, &byte) in bytes.iter().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (byte == b'/' && !(index == 1 && bytes.first() == Some(&b'/')));
        if plain {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The URI of an absolute path, opened this way: `file:`, then the path.
fn uri(path: &[u8], mode: OpenMode) -> String {
    format!("file:{}?{}", percent_encode(path), mode.query())
}

/// The bytes of a path.
#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;

    path.as_os_str().as_bytes().to_vec()
}

/// The bytes of a path. The commands refuse to run off Unix, so this only lets
/// the code build there.
#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// What identifies a file's state without reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFacts {
    device: u64,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanos: i64,
}

#[cfg(unix)]
fn facts_of(meta: &fs::Metadata) -> FileFacts {
    use std::os::unix::fs::MetadataExt;

    FileFacts {
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.size(),
        modified_seconds: meta.mtime(),
        modified_nanos: meta.mtime_nsec(),
    }
}

#[cfg(not(unix))]
fn facts_of(meta: &fs::Metadata) -> FileFacts {
    let since = match meta.modified() {
        Ok(time) => match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(since) => since,
            Err(_) => Duration::ZERO,
        },
        Err(_) => Duration::ZERO,
    };
    FileFacts {
        device: 0,
        inode: 0,
        size: meta.len(),
        modified_seconds: match i64::try_from(since.as_secs()) {
            Ok(seconds) => seconds,
            Err(_) => 0,
        },
        modified_nanos: i64::from(since.subsec_nanos()),
    }
}

/// Where a database is: its profile and path, for a report.
#[derive(Debug, Clone, Copy)]
struct DbPlace<'a> {
    profile: &'a str,
    path: &'a Path,
}

impl DbPlace<'_> {
    /// `<profile> (<path>)`.
    fn text(&self) -> String {
        format!("{} ({})", self.profile, self.path.display())
    }
}

/// The skip an immutable read earns when its file changed: `None` when the
/// facts are equal and no `-wal` appeared.
fn immutable_check(
    place: &DbPlace<'_>,
    before: &FileFacts,
    after: &FileFacts,
    wal_appeared: bool,
) -> Option<Skip> {
    let what = if wal_appeared {
        "a `-wal` appeared beside it"
    } else if before != after {
        "its file changed"
    } else {
        return None;
    };
    Some(Skip {
        place: place.text(),
        cause: format!(
            "the database changed while it was read ({what}), so the rows of this run may be of two states; the rows sent stay sent, and running the command again sends the right ones as new entries where they differ"
        ),
    })
}

/// What a database that was opened immutable is checked against.
#[derive(Debug)]
struct Immutable {
    path: PathBuf,
    before: FileFacts,
}

/// A database opened and set up, to read.
struct Opened {
    connection: Connection,
    immutable: Option<Immutable>,
}

/// Why a database was not opened.
#[derive(Debug)]
enum Refusal {
    /// The plan refused it.
    Plan(PlanRefusal),
    /// A file could not be looked at.
    Looking {
        what: &'static str,
        error: io::Error,
    },
    /// SQLite failed the open or its setup.
    Sqlite(rusqlite::Error),
}

impl Refusal {
    /// The cause of the skip.
    fn cause(&self) -> String {
        match self {
            Self::Plan(refusal) => refusal.to_string(),
            Self::Looking { what, error } => {
                format!("{what} failed: {error}; check its path and mode")
            }
            Self::Sqlite(error) => sqlite_cause(error),
        }
    }
}

fn looking(what: &'static str) -> impl FnOnce(io::Error) -> Refusal {
    move |error| Refusal::Looking { what, error }
}

/// `<path>` and a suffix, as one name.
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Whether a file is there, a link not followed.
fn is_there(path: &Path, what: &'static str) -> Result<bool, Refusal> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Refusal::Looking { what, error }),
    }
}

/// The first 100 bytes of a file.
fn read_header(path: &Path) -> Result<Vec<u8>, Refusal> {
    let file = fs::File::open(path).map_err(looking("opening the file"))?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    file.take(HEADER_LEN as u64)
        .read_to_end(&mut header)
        .map_err(looking("reading the file"))?;
    Ok(header)
}

/// Looks at the files of a database, plans the open, opens it read-only and
/// sets the connection up. It is the one function that touches the database's
/// files.
fn open_database(path: &Path, busy_timeout: Duration) -> Result<Opened, Refusal> {
    let path = fs::canonicalize(path).map_err(looking("finding the file"))?;
    let meta = fs::metadata(&path).map_err(looking("looking at the file"))?;
    let regular = meta.is_file();
    let sidecars = Sidecars {
        regular,
        header: if regular {
            read_header(&path)?
        } else {
            Vec::new()
        },
        len: meta.len(),
        wal: is_there(&sidecar(&path, "-wal"), "looking for the `-wal`")?,
        shm: is_there(&sidecar(&path, "-shm"), "looking for the `-shm`")?,
        journal: is_there(&sidecar(&path, "-journal"), "looking for the `-journal`")?,
    };
    let mode = match open_plan(&sidecars) {
        OpenPlan::Open(mode) => mode,
        OpenPlan::Refuse(refusal) => return Err(Refusal::Plan(refusal)),
    };
    let immutable = (mode == OpenMode::Immutable).then(|| Immutable {
        path: path.clone(),
        before: facts_of(&meta),
    });
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(uri(&path_bytes(&path), mode), flags)
        .map_err(Refusal::Sqlite)?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(Refusal::Sqlite)?;
    connection
        .busy_timeout(busy_timeout)
        .map_err(Refusal::Sqlite)?;
    connection
        .execute_batch("PRAGMA query_only = ON")
        .map_err(Refusal::Sqlite)?;
    Ok(Opened {
        connection,
        immutable,
    })
}

/// The skip of an immutable read that changed, or none: the file's facts and
/// the `-wal` are looked at again.
fn recheck_immutable(place: &DbPlace<'_>, immutable: &Immutable) -> Option<Skip> {
    let looked = fs::metadata(&immutable.path).map_err(looking("looking at the file again"));
    let wal = is_there(
        &sidecar(&immutable.path, "-wal"),
        "looking for the `-wal` again",
    );
    match (looked, wal) {
        (Ok(meta), Ok(wal)) => immutable_check(place, &immutable.before, &facts_of(&meta), wal),
        (Err(refusal), _) | (_, Err(refusal)) => Some(Skip {
            place: place.text(),
            cause: format!(
                "the database could not be checked after it was read: {}; its rows may be of two states",
                refusal.cause()
            ),
        }),
    }
}

/// The text of a SQLite error as the cause of a skip, with the fix when there
/// is one.
fn sqlite_cause(error: &rusqlite::Error) -> String {
    let rusqlite::Error::SqliteFailure(failure, message) = error else {
        return format!("reading failed: {error}; run again, and report it if it lasts");
    };
    let code = failure.extended_code;
    if code == ffi::SQLITE_READONLY_RECOVERY {
        return "the harness's index (the `-shm`) needs recovery, which a read-only open does not do (SQLITE_READONLY_RECOVERY); start OpenCode once, then run again".to_owned();
    }
    if code == ffi::SQLITE_READONLY_CANTINIT {
        return "the harness's index (the `-shm`) holds no read mark this command may use, so a read-only open cannot start (SQLITE_READONLY_CANTINIT); run again later, or after using OpenCode".to_owned();
    }
    match code & 0xff {
        ffi::SQLITE_BUSY => {
            "another process holds the database (SQLITE_BUSY); run again".to_owned()
        }
        ffi::SQLITE_CANTOPEN => format!(
            "the file or its directory cannot be opened (SQLITE_CANTOPEN{}); check its path and mode",
            message
                .as_ref()
                .map_or_else(String::new, |message| format!(": {message}"))
        ),
        ffi::SQLITE_NOTADB | ffi::SQLITE_CORRUPT => {
            "it is not a database, or a damaged one (SQLITE_NOTADB or SQLITE_CORRUPT)".to_owned()
        }
        _ => {
            let detail = match message {
                Some(message) => message.as_str(),
                None => ffi::code_to_str(code),
            };
            format!(
                "SQLite error {:?} ({code}): {detail}; run again, and report it if it lasts",
                failure.code
            )
        }
    }
}

/// What reading a database ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DbOutcome {
    /// The read transaction ended without an error.
    Read {
        /// The entries sent whose time was there and not read.
        unread_times: u64,
    },
    /// The database holds no known table; its skip is reported.
    Skipped,
    /// SQLite failed during the read; the caller reports the skip. The rows sent
    /// before stay sent.
    Failed {
        /// Why.
        cause: String,
        /// The entries sent whose time was there and not read.
        unread_times: u64,
    },
}

/// What ends a read in the middle: SQLite failed, or the sink ended the run.
#[derive(Debug, thiserror::Error)]
enum ReadError {
    /// SQLite failed.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    /// The sink answered fatal, or a report could not be written.
    #[error(transparent)]
    Fatal(#[from] CollectError),
}

/// A SQLite value as a value the collector owns.
fn cell_of(value: ValueRef<'_>) -> Cell {
    match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(value) => Cell::Integer(value),
        ValueRef::Real(value) => Cell::Real(value),
        ValueRef::Text(bytes) => Cell::Text(bytes.to_vec()),
        ValueRef::Blob(bytes) => Cell::Blob(bytes.to_vec()),
    }
}

/// The text of a value, if it is UTF-8 text.
fn text_of(value: ValueRef<'_>) -> Option<&str> {
    let ValueRef::Text(bytes) = value else {
        return None;
    };
    // arch-lint: allow(no-silent-result-drop) reason="a name that is not UTF-8 is none by design: no known table or column has one"
    std::str::from_utf8(bytes).ok()
}

/// The names of the tables of the database.
fn table_names(conn: &Connection) -> Result<Vec<String>, rusqlite::Error> {
    let mut statement = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = statement.query([])?;
    let mut names = Vec::new();
    while let Some(row) = rows.next()? {
        if let Some(name) = text_of(row.get_ref(0)?) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// The columns of a table.
enum ColumnNames {
    /// The names, sorted by their bytes.
    Names(Vec<String>),
    /// A name is not UTF-8.
    NotUtf8,
}

/// The columns of a table, from `PRAGMA table_info`.
fn column_names(conn: &Connection, table: &str) -> Result<ColumnNames, rusqlite::Error> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({})", schema::quote(table)))?;
    let mut rows = statement.query([])?;
    let mut names = Vec::new();
    while let Some(row) = rows.next()? {
        match text_of(row.get_ref(1)?) {
            Some(name) => names.push(name.to_owned()),
            None => return Ok(ColumnNames::NotUtf8),
        }
    }
    names.sort();
    Ok(ColumnNames::Names(names))
}

/// Reports a table that is not read.
fn skip_table(
    sink: &mut dyn EntrySink,
    place: &DbPlace<'_>,
    table: &Table,
    cause: &str,
) -> Result<(), ReadError> {
    sink.skip(Skip {
        place: format!("{}, table {}", place.text(), table.name),
        cause: format!(
            "{cause}; the table is not read, and the rest of the database is (the collector may need an update to OpenCode's schema)"
        ),
    })?;
    Ok(())
}

/// The entry of a row.
fn build(
    table: &Table,
    row: &Row,
    slot: String,
    profile: &str,
) -> Result<(Collected, bool), RowError> {
    let session = row::session(row.get(table.session_column))?;
    let seq = row::sequence(&table.sequence, row)?;
    let raw = row::raw_bytes(table.name, row, table.json_columns)?;
    let times = row::times(row);
    let entry = Collected {
        session: SessionId::from_harness(&session).map_err(|_| RowError::Identifier("session"))?,
        stream: StreamId::from_harness(table.stream).map_err(|_| RowError::Identifier("stream"))?,
        slot: SlotId::from_harness(&slot).map_err(|_| RowError::Identifier("slot"))?,
        seq: Sequence::new(seq),
        raw,
        event_time: times.event,
        parent_session: None,
        source_version: None,
        source_updated_at: times.updated,
        profile: Some(Profile::new(profile).map_err(|_| RowError::Identifier("profile"))?),
        workspace_hint: None,
    };
    Ok((entry, times.unread))
}

/// What a read counts as it goes.
#[derive(Debug, Default)]
struct Progress {
    unread_times: u64,
}

/// The filter of a read and where it records what matched.
struct Select<'a> {
    filter: &'a Filter,
    matches: &'a mut Matches,
}

/// Places a row and hands it to the sink: a row that cannot be placed, and one
/// the sink answers `TooLarge`, are skips. With a filter, a row whose name
/// `<profile>/<session>` is not selected is passed over first, and one with no
/// readable session is passed over when an include is given.
fn send_row(
    table: &Table,
    place: &DbPlace<'_>,
    position: u64,
    row: &Row,
    select: &mut Select<'_>,
    sink: &mut dyn EntrySink,
    progress: &mut Progress,
) -> Result<(), ReadError> {
    let mut includes: Vec<usize> = Vec::new();
    if !select.filter.is_empty() {
        match row::session(row.get(table.session_column)) {
            Ok(session) => {
                let verdict = select
                    .filter
                    .judge(&[place.profile, session.as_str()], Judged::Name);
                if !verdict.selected() {
                    select.matches.record_excludes(&verdict.excludes);
                    return Ok(());
                }
                includes = verdict.includes;
            }
            Err(_) if select.filter.has_include() => return Ok(()),
            Err(_) => {}
        }
    }
    let slot = row::slot(table.stream, row, table.key_columns);
    let at = match &slot {
        Ok(slot) => format!("{}, table {}, slot {slot}", place.text(), table.name),
        Err(_) => format!("{}, table {}, row {position}", place.text(), table.name),
    };
    let built = slot.and_then(|slot| build(table, row, slot, place.profile));
    let (entry, unread) = match built {
        Ok(built) => built,
        Err(error) => {
            sink.skip(Skip {
                place: at,
                cause: format!("{error}; the row is not sent"),
            })?;
            return Ok(());
        }
    };
    match sink.send(entry) {
        Ok(()) => {
            select.matches.record_includes(&includes);
            if unread {
                progress.unread_times += 1;
            }
        }
        Err(SinkError::TooLarge) => {
            select.matches.record_includes(&includes);
            sink.skip(Skip {
                place: at,
                cause: "the entry is larger than any store can take".to_owned(),
            })?;
        }
        Err(SinkError::Fatal(error)) => return Err(ReadError::Fatal(error)),
    }
    Ok(())
}

/// Reads one known table, one row at a time.
fn read_table(
    conn: &Connection,
    place: &DbPlace<'_>,
    table: &Table,
    names: &[String],
    select: &mut Select<'_>,
    sink: &mut dyn EntrySink,
    progress: &mut Progress,
) -> Result<(), ReadError> {
    let columns = match column_names(conn, table.name)? {
        ColumnNames::Names(columns) => columns,
        ColumnNames::NotUtf8 => {
            return skip_table(sink, place, table, "a column name is not UTF-8");
        }
    };
    let joined = match table
        .join
        .as_ref()
        .filter(|join| names.iter().any(|name| name == join.table))
    {
        None => None,
        Some(join) => match column_names(conn, join.table)? {
            ColumnNames::Names(joined) => Some(joined),
            ColumnNames::NotUtf8 => {
                return skip_table(
                    sink,
                    place,
                    table,
                    "a column name of the table its sequence is taken from is not UTF-8",
                );
            }
        },
    };
    if let Err(lacking) = schema::lacking(table, &columns, joined.as_deref()) {
        return skip_table(sink, place, table, &lacking.to_string());
    }
    let mut statement = conn.prepare(&schema::select_sql(table, &columns))?;
    let mut rows = statement.query([])?;
    let mut position = 0_u64;
    while let Some(current) = rows.next()? {
        position += 1;
        let mut cells = Vec::with_capacity(columns.len());
        for (index, name) in columns.iter().enumerate() {
            cells.push((name.clone(), cell_of(current.get_ref(index)?)));
        }
        let joined = if table.join.is_some() {
            cell_of(current.get_ref(columns.len())?)
        } else {
            Cell::Null
        };
        send_row(
            table,
            place,
            position,
            &Row::new(cells, joined),
            select,
            sink,
            progress,
        )?;
    }
    Ok(())
}

/// Whether the database held a known table.
enum Done {
    Read,
    NoKnownTable,
}

/// Everything between the open and the close: one read transaction, the known
/// tables of the database read in their order.
fn read_all(
    conn: &Connection,
    place: &DbPlace<'_>,
    select: &mut Select<'_>,
    sink: &mut dyn EntrySink,
    progress: &mut Progress,
) -> Result<Done, ReadError> {
    let transaction = conn.unchecked_transaction()?;
    let names = table_names(&transaction)?;
    let known = schema::known_tables(&names);
    if known.is_empty() {
        sink.skip(Skip {
            place: place.text(),
            cause: format!(
                "it holds none of the tables this collector reads (newer generation: {}; older generation: {}); it is not an OpenCode database, or one of a schema this collector does not know",
                schema::names_of(Generation::Newer).join(", "),
                schema::names_of(Generation::Older).join(", ")
            ),
        })?;
        return Ok(Done::NoKnownTable);
    }
    for table in known {
        read_table(&transaction, place, table, &names, select, sink, progress)?;
    }
    transaction.commit()?;
    Ok(Done::Read)
}

/// Reads every row of the known tables of a database, over any connection,
/// into the sink, the rows the filter selects (all of them with no filter);
/// the patterns that matched are recorded in `matches`.
///
/// A failure of SQLite is a [`DbOutcome::Failed`], never an `Err`: a failing
/// database does not end the run, and the rows sent before the failure stay
/// sent.
///
/// # Errors
///
/// What the sink ended the run with, and a report that could not be written.
fn read_database(
    conn: &Connection,
    place: &DbPlace<'_>,
    filter: &Filter,
    matches: &mut Matches,
    sink: &mut dyn EntrySink,
) -> Result<DbOutcome, CollectError> {
    let mut progress = Progress::default();
    let mut select = Select { filter, matches };
    match read_all(conn, place, &mut select, sink, &mut progress) {
        Ok(Done::Read) => Ok(DbOutcome::Read {
            unread_times: progress.unread_times,
        }),
        Ok(Done::NoKnownTable) => Ok(DbOutcome::Skipped),
        Err(ReadError::Sqlite(error)) => Ok(DbOutcome::Failed {
            cause: sqlite_cause(&error),
            unread_times: progress.unread_times,
        }),
        Err(ReadError::Fatal(error)) => Err(error),
    }
}

/// Reads every database of the configuration into the sink.
///
/// # Errors
///
/// What the sink ends the run with. A database that cannot be read is a skip;
/// one the filter leaves out is not opened.
pub(in crate::cli) fn collect(
    config: &OpencodeConfig,
    filter: &Filter,
    sink: &mut dyn EntrySink,
) -> Result<Report, CollectError> {
    let mut report = Report::default();
    for db in &config.dbs {
        let place = DbPlace {
            profile: &db.profile,
            path: &db.path,
        };
        let verdict = filter.judge(&[db.profile.as_str()], Judged::Group);
        if verdict.below == Below::None {
            report.matched.record_excludes(&verdict.excludes);
            continue;
        }
        let opened = match open_database(&db.path, config.busy_timeout) {
            Ok(opened) => opened,
            Err(refusal) => {
                sink.skip(Skip {
                    place: place.text(),
                    cause: refusal.cause(),
                })?;
                continue;
            }
        };
        let Opened {
            connection,
            immutable,
        } = opened;
        sink.begin(&Origin {
            group: Some(db.profile.as_str()),
        })?;
        let mut counted =
            match read_database(&connection, &place, filter, &mut report.matched, sink)? {
                DbOutcome::Read { unread_times } => {
                    report.unread_times += unread_times;
                    true
                }
                DbOutcome::Skipped => false,
                DbOutcome::Failed {
                    cause,
                    unread_times,
                } => {
                    report.unread_times += unread_times;
                    sink.skip(Skip {
                        place: place.text(),
                        cause: format!("{cause}; the rows sent before it stay sent"),
                    })?;
                    false
                }
            };
        let changed = if counted {
            immutable
                .as_ref()
                .and_then(|immutable| recheck_immutable(&place, immutable))
        } else {
            None
        };
        if let Some(skip) = changed {
            sink.skip(skip)?;
            counted = false;
        }
        if let Err((_, error)) = connection.close() {
            sink.notice(Notice {
                place: place.text(),
                cause: format!("closing the database failed: {error}; its rows were read and sent"),
            })?;
        }
        if counted {
            report.read += 1;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use rusqlite::InterruptHandle;

    use super::super::filter::{Pattern, Unmatched};
    use super::*;

    // The configuration.

    fn arg(profile: Option<&str>, path: &str) -> DbArg {
        DbArg {
            profile: profile.map(str::to_owned),
            path: PathBuf::from(path),
        }
    }

    fn os(text: &str) -> Option<OsString> {
        Some(OsString::from(text))
    }

    fn resolved(
        dbs: Vec<DbArg>,
        opencode_db: Option<&str>,
        xdg: Option<&str>,
        home: Option<&str>,
    ) -> Result<Vec<(String, PathBuf)>, OpencodeConfigError> {
        OpencodeConfig::resolve(
            dbs,
            opencode_db.and_then(os),
            xdg.and_then(os),
            home.and_then(os),
        )
        .map(|config| {
            config
                .dbs
                .into_iter()
                .map(|db| (db.profile, db.path))
                .collect()
        })
    }

    fn one(profile: &str, path: &str) -> Vec<(String, PathBuf)> {
        vec![(profile.to_owned(), PathBuf::from(path))]
    }

    #[test]
    fn a_db_value_with_and_without_a_profile() {
        assert_eq!(
            parse_db_arg("work=/a/b.db"),
            Ok(arg(Some("work"), "/a/b.db"))
        );
        assert_eq!(parse_db_arg("/a/b.db"), Ok(arg(None, "/a/b.db")));
        assert_eq!(parse_db_arg("rel/b.db"), Ok(arg(None, "rel/b.db")));
        assert_eq!(parse_db_arg("A.b_c-1=x"), Ok(arg(Some("A.b_c-1"), "x")));
    }

    #[test]
    fn a_path_holding_an_equals_sign_is_given_with_a_profile() {
        // The profile is what precedes the first `=`.
        assert_eq!(parse_db_arg("p=/a=b/c.db"), Ok(arg(Some("p"), "/a=b/c.db")));
        // Without a profile the same text is read as a profile and a path, so
        // `/a` is no profile.
        assert!(parse_db_arg("/a=b/c.db").is_err());
    }

    #[test]
    fn a_malformed_db_value_is_refused() {
        let long = format!("{}=x", "p".repeat(MAX_PROFILE + 1));
        for text in [
            "",
            "=x",
            "p=",
            "bad profile=x",
            "a/b=x",
            "é=x",
            "a:b=x",
            long.as_str(),
        ] {
            assert!(parse_db_arg(text).is_err(), "{text:?}");
        }
        let longest = format!("{}=x", "p".repeat(MAX_PROFILE));
        assert!(parse_db_arg(&longest).is_ok());
    }

    #[test]
    fn two_databases_of_one_profile_are_refused() {
        assert_eq!(
            resolved(
                vec![arg(Some("a"), "/x/one.db"), arg(Some("a"), "/x/two.db")],
                None,
                None,
                None
            ),
            Err(OpencodeConfigError::DuplicateProfile {
                profile: "a".to_owned()
            })
        );
        // The default profile counts: two files of one name.
        assert_eq!(
            resolved(
                vec![arg(None, "/x/opencode.db"), arg(None, "/y/opencode.db")],
                None,
                None,
                None
            ),
            Err(OpencodeConfigError::DuplicateProfile {
                profile: "opencode".to_owned()
            })
        );
    }

    #[test]
    fn the_default_profile_is_the_file_name_without_its_extension() {
        assert_eq!(
            resolved(
                vec![arg(None, "/x/opencode.db"), arg(None, "/x/opencode-dev.db")],
                None,
                None,
                None
            )
            .unwrap(),
            vec![
                ("opencode".to_owned(), PathBuf::from("/x/opencode.db")),
                (
                    "opencode-dev".to_owned(),
                    PathBuf::from("/x/opencode-dev.db")
                ),
            ]
        );
        // A name that is no profile asks for one.
        for path in ["/x/a b.db", "/x/é.db", "/"] {
            assert!(
                matches!(
                    resolved(vec![arg(None, path)], None, None, None),
                    Err(OpencodeConfigError::ProfileNeeded { .. })
                ),
                "{path}"
            );
        }
        assert_eq!(
            resolved(vec![arg(Some("mine"), "/x/a b.db")], None, None, None).unwrap(),
            one("mine", "/x/a b.db")
        );
    }

    #[test]
    fn the_databases_given_are_kept_in_their_order_and_replace_the_default() {
        let found = resolved(
            vec![arg(Some("z"), "/1.db"), arg(Some("a"), "/2.db")],
            Some("/ignored.db"),
            Some("/data"),
            Some("/user"),
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                ("z".to_owned(), PathBuf::from("/1.db")),
                ("a".to_owned(), PathBuf::from("/2.db")),
            ]
        );
    }

    #[test]
    fn the_default_database_is_in_the_data_directory() {
        assert_eq!(
            resolved(Vec::new(), None, Some("/data"), Some("/user")).unwrap(),
            one("opencode", "/data/opencode/opencode.db")
        );
        assert_eq!(
            resolved(Vec::new(), None, None, Some("/user")).unwrap(),
            one("opencode", "/user/.local/share/opencode/opencode.db")
        );
        // An empty variable is as good as none.
        assert_eq!(
            resolved(Vec::new(), Some(""), Some(""), Some("/user")).unwrap(),
            one("opencode", "/user/.local/share/opencode/opencode.db")
        );
    }

    #[test]
    fn opencode_db_is_absolute_or_taken_in_the_data_directory() {
        assert_eq!(
            resolved(
                Vec::new(),
                Some("/else/opencode-dev.db"),
                Some("/data"),
                None
            )
            .unwrap(),
            one("opencode-dev", "/else/opencode-dev.db")
        );
        // An absolute one needs no data directory.
        assert_eq!(
            resolved(Vec::new(), Some("/else/x.db"), None, None).unwrap(),
            one("x", "/else/x.db")
        );
        assert_eq!(
            resolved(Vec::new(), Some("beta.db"), Some("/data"), Some("/user")).unwrap(),
            one("beta", "/data/opencode/beta.db")
        );
        assert_eq!(
            resolved(Vec::new(), Some("beta.db"), None, Some("/user")).unwrap(),
            one("beta", "/user/.local/share/opencode/beta.db")
        );
    }

    #[test]
    fn a_memory_database_and_no_place_at_all_are_refused() {
        assert_eq!(
            resolved(Vec::new(), Some(":memory:"), Some("/data"), Some("/user")),
            Err(OpencodeConfigError::MemoryDatabase)
        );
        for (opencode_db, xdg, home) in [
            (None, None, None),
            (None, Some(""), Some("")),
            (Some("relative.db"), None, None),
        ] {
            assert_eq!(
                resolved(Vec::new(), opencode_db, xdg, home),
                Err(OpencodeConfigError::NoDatabase),
                "{opencode_db:?} {xdg:?} {home:?}"
            );
        }
    }

    // The plan of the open.

    fn header(write: u8, read: u8) -> Vec<u8> {
        let mut header = HEADER_STRING.to_vec();
        header.resize(HEADER_LEN, 0);
        header[18] = write;
        header[19] = read;
        header
    }

    fn sidecars(header: Vec<u8>, wal: bool, shm: bool, journal: bool) -> Sidecars {
        Sidecars {
            regular: true,
            len: header.len().max(4096) as u64,
            header,
            wal,
            shm,
            journal,
        }
    }

    fn plan_of(header: Vec<u8>, wal: bool, shm: bool, journal: bool) -> OpenPlan {
        open_plan(&sidecars(header, wal, shm, journal))
    }

    #[test]
    fn a_wal_database_with_no_wal_is_opened_immutable() {
        assert_eq!(
            plan_of(header(2, 2), false, false, false),
            OpenPlan::Open(OpenMode::Immutable)
        );
        // A `-shm` left alone says nothing about a writer.
        assert_eq!(
            plan_of(header(2, 2), false, true, false),
            OpenPlan::Open(OpenMode::Immutable)
        );
    }

    #[test]
    fn a_wal_database_with_a_wal_and_a_shm_is_opened_with_a_read_only_shm() {
        assert_eq!(
            plan_of(header(2, 2), true, true, false),
            OpenPlan::Open(OpenMode::ReadonlyShm)
        );
    }

    #[test]
    fn a_wal_database_with_a_wal_alone_is_refused() {
        assert_eq!(
            plan_of(header(2, 2), true, false, false),
            OpenPlan::Refuse(PlanRefusal::WalWithoutShm)
        );
    }

    #[test]
    fn a_rollback_journal_database_is_opened_read_only() {
        assert_eq!(
            plan_of(header(1, 1), false, false, false),
            OpenPlan::Open(OpenMode::ReadOnly)
        );
    }

    #[test]
    fn a_wal_beside_a_rollback_journal_header_is_planned_by_the_sidecars() {
        // SQLite opens an existing `-wal` whatever the header says.
        assert_eq!(
            plan_of(header(1, 1), true, true, false),
            OpenPlan::Open(OpenMode::ReadonlyShm)
        );
        assert_eq!(
            plan_of(header(1, 1), true, false, false),
            OpenPlan::Refuse(PlanRefusal::WalWithoutShm)
        );
    }

    #[test]
    fn a_journal_refuses_any_database() {
        for (write, read) in [(1, 1), (2, 2)] {
            for (wal, shm) in [(false, false), (true, true), (true, false)] {
                assert_eq!(
                    plan_of(header(write, read), wal, shm, true),
                    OpenPlan::Refuse(PlanRefusal::Journal),
                    "{write} {wal} {shm}"
                );
            }
        }
    }

    #[test]
    fn a_file_that_is_not_a_database_is_refused() {
        let not_database = OpenPlan::Refuse(PlanRefusal::NotDatabase);
        for header_bytes in [
            Vec::new(),
            vec![0_u8; 99],
            header(2, 2)[..99].to_vec(),
            {
                let mut wrong = header(2, 2);
                wrong[0] = b's';
                wrong
            },
            {
                let mut wrong = header(2, 2);
                wrong[15] = b' ';
                wrong
            },
        ] {
            assert_eq!(
                plan_of(header_bytes.clone(), false, false, false),
                not_database
            );
        }
        // A file of 0 bytes is one, with a `-wal` beside it or not.
        let empty = Sidecars {
            regular: true,
            header: Vec::new(),
            len: 0,
            wal: true,
            shm: false,
            journal: false,
        };
        assert_eq!(open_plan(&empty), not_database);
        // A length under 100 bytes is one whatever the header read says.
        let short = Sidecars {
            len: 99,
            ..sidecars(header(2, 2), false, false, false)
        };
        assert_eq!(open_plan(&short), not_database);
    }

    #[test]
    fn a_path_that_is_not_a_regular_file_is_refused() {
        let directory = Sidecars {
            regular: false,
            header: Vec::new(),
            len: 4096,
            wal: false,
            shm: false,
            journal: false,
        };
        assert_eq!(
            open_plan(&directory),
            OpenPlan::Refuse(PlanRefusal::NotRegular)
        );
    }

    #[test]
    fn header_bytes_that_name_no_mode_the_harness_uses_are_refused() {
        for (write, read) in [(0, 0), (1, 2), (2, 1), (3, 3), (255, 255), (2, 0)] {
            assert_eq!(
                plan_of(header(write, read), false, false, false),
                OpenPlan::Refuse(PlanRefusal::UnknownMode { write, read }),
                "{write} {read}"
            );
        }
    }

    #[test]
    fn the_refusal_of_a_wal_with_no_shm_says_what_to_do() {
        let cause = PlanRefusal::WalWithoutShm.to_string();
        assert!(cause.contains("start OpenCode once"), "{cause}");
        assert!(
            cause.contains("an earlier run of this command left"),
            "{cause}"
        );
        assert!(cause.contains("that `-wal` may be removed"), "{cause}");
    }

    // The check of an immutable read.

    fn facts() -> FileFacts {
        FileFacts {
            device: 1,
            inode: 2,
            size: 3,
            modified_seconds: 4,
            modified_nanos: 5,
        }
    }

    fn place() -> DbPlace<'static> {
        DbPlace {
            profile: "p",
            path: Path::new("db/opencode.db"),
        }
    }

    #[test]
    fn equal_facts_and_no_wal_pass() {
        assert_eq!(immutable_check(&place(), &facts(), &facts(), false), None);
    }

    #[test]
    fn a_change_of_any_fact_or_a_wal_that_appeared_is_a_skip_of_the_database() {
        let changes = [
            FileFacts {
                device: 9,
                ..facts()
            },
            FileFacts {
                inode: 9,
                ..facts()
            },
            FileFacts { size: 9, ..facts() },
            FileFacts {
                modified_seconds: 9,
                ..facts()
            },
            FileFacts {
                modified_nanos: 9,
                ..facts()
            },
        ];
        for after in changes {
            let skip = immutable_check(&place(), &facts(), &after, false).unwrap();
            assert_eq!(skip.place, "p (db/opencode.db)");
            assert!(
                skip.cause.contains("changed while it was read"),
                "{}",
                skip.cause
            );
            assert!(skip.cause.contains("two states"), "{}", skip.cause);
        }
        let skip = immutable_check(&place(), &facts(), &facts(), true).unwrap();
        assert!(skip.cause.contains("`-wal` appeared"), "{}", skip.cause);
    }

    // The URI.

    #[test]
    fn bytes_that_must_be_percent_encoded_are() {
        assert_eq!(percent_encode(b"/a b"), "/a%20b");
        assert_eq!(percent_encode(b"/a?b#c%d"), "/a%3Fb%23c%25d");
        assert_eq!(percent_encode(b"/a=b&c"), "/a%3Db%26c");
        assert_eq!(percent_encode(b"/\xff\xc3\xa9"), "/%FF%C3%A9");
        assert_eq!(percent_encode(&[0x7f, b'\n']), "%7F%0A");
    }

    #[test]
    fn bytes_that_stay_stay() {
        assert_eq!(
            percent_encode(b"/d/opencode-dev_1~.db"),
            "/d/opencode-dev_1~.db"
        );
        assert_eq!(percent_encode(b"AZaz09"), "AZaz09");
    }

    #[test]
    fn the_uri_is_file_colon_the_path_and_the_mode_of_the_plan() {
        assert_eq!(
            uri(b"/d/a b.db", OpenMode::Immutable),
            "file:/d/a%20b.db?mode=ro&immutable=1"
        );
        assert_eq!(
            uri(b"/d/x.db", OpenMode::ReadonlyShm),
            "file:/d/x.db?mode=ro&readonly_shm=1"
        );
        assert_eq!(uri(b"/d/x.db", OpenMode::ReadOnly), "file:/d/x.db?mode=ro");
        // A path that starts with two slashes is not read as a host.
        assert_eq!(
            uri(b"//a/b.db", OpenMode::ReadOnly),
            "file:/%2Fa/b.db?mode=ro"
        );
        assert_eq!(
            uri(b"/a//b.db", OpenMode::ReadOnly),
            "file:/a//b.db?mode=ro"
        );
    }

    // The causes of SQLite's errors.

    fn failure(code: i32) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(ffi::Error::new(code), None)
    }

    #[test]
    fn each_error_with_a_fix_has_its_cause() {
        let cause = |code| sqlite_cause(&failure(code));
        assert!(cause(ffi::SQLITE_BUSY).contains("run again"));
        assert!(cause(ffi::SQLITE_BUSY).contains("another process"));
        assert!(cause(ffi::SQLITE_READONLY_RECOVERY).contains("start OpenCode once"));
        assert!(cause(ffi::SQLITE_READONLY_CANTINIT).contains("no read mark"));
        assert!(cause(ffi::SQLITE_READONLY_CANTINIT).contains("after using OpenCode"));
        assert!(cause(ffi::SQLITE_CANTOPEN).contains("check its path and mode"));
        assert!(cause(ffi::SQLITE_NOTADB).contains("not a database"));
        assert!(cause(ffi::SQLITE_CORRUPT).contains("damaged"));
    }

    #[test]
    fn an_extended_code_of_a_primary_one_has_that_ones_cause() {
        // SQLITE_BUSY_RECOVERY, SQLITE_CANTOPEN_ISDIR, SQLITE_CORRUPT_VTAB.
        assert!(sqlite_cause(&failure(ffi::SQLITE_BUSY | (1 << 8))).contains("another process"));
        assert!(
            sqlite_cause(&failure(ffi::SQLITE_CANTOPEN | (2 << 8))).contains("cannot be opened")
        );
        assert!(sqlite_cause(&failure(ffi::SQLITE_CORRUPT | (1 << 8))).contains("damaged"));
    }

    #[test]
    fn a_code_with_no_cause_of_its_own_gives_its_name_code_and_message() {
        let cause = sqlite_cause(&failure(ffi::SQLITE_IOERR));
        assert!(
            cause.starts_with("SQLite error SystemIoFailure (10): "),
            "{cause}"
        );
        assert!(
            cause.ends_with("; run again, and report it if it lasts"),
            "{cause}"
        );
        let with_message = rusqlite::Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_FULL),
            Some("the disk is full".to_owned()),
        );
        assert_eq!(
            sqlite_cause(&with_message),
            "SQLite error DiskFull (13): the disk is full; run again, and report it if it lasts"
        );
    }

    #[test]
    fn an_error_that_is_not_a_failure_of_sqlite_has_a_cause_too() {
        let cause = sqlite_cause(&rusqlite::Error::InvalidColumnIndex(3));
        assert!(cause.contains("run again"), "{cause}");
    }

    // `read_database` over databases in memory.

    /// What a sink is told to do with an entry.
    #[derive(Clone, Copy)]
    enum Answer {
        TooLarge,
        Fatal,
    }

    /// A sink that records what it is given.
    #[derive(Default)]
    struct Recorder {
        sent: Vec<Collected>,
        skips: Vec<Skip>,
        notices: Vec<Notice>,
        answer: Option<(String, Answer)>,
        interrupt: Option<(String, InterruptHandle)>,
    }

    impl Recorder {
        fn slots(&self) -> Vec<&str> {
            self.sent.iter().map(|entry| entry.slot.as_str()).collect()
        }
    }

    impl EntrySink for Recorder {
        fn send(&mut self, entry: Collected) -> Result<(), SinkError> {
            let slot = entry.slot.as_str().to_owned();
            match &self.answer {
                Some((target, Answer::TooLarge)) if *target == slot => {
                    return Err(SinkError::TooLarge);
                }
                Some((target, Answer::Fatal)) if *target == slot => {
                    return Err(SinkError::Fatal(CollectError::Clock));
                }
                _ => {}
            }
            self.sent.push(entry);
            match &self.interrupt {
                Some((target, handle)) if *target == slot => handle.interrupt(),
                _ => {}
            }
            Ok(())
        }

        fn skip(&mut self, skip: Skip) -> Result<(), CollectError> {
            self.skips.push(skip);
            Ok(())
        }

        fn notice(&mut self, notice: Notice) -> Result<(), CollectError> {
            self.notices.push(notice);
            Ok(())
        }
    }

    const NEWER: &str = "
        CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, metadata TEXT,
            time_created INTEGER, time_updated INTEGER);
        CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, seq INTEGER,
            data TEXT, time_created INTEGER, time_updated INTEGER);
        CREATE TABLE session_part (message_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
            session_id TEXT, data TEXT, time_created INTEGER, time_updated INTEGER,
            PRIMARY KEY (message_id, ordinal));
        CREATE TABLE instruction_entry (session_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT,
            time_created INTEGER, time_updated INTEGER, PRIMARY KEY (session_id, key));";

    const OLDER: &str = "
        CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, revert TEXT,
            time_created INTEGER, time_updated INTEGER);
        CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT,
            time_created INTEGER, time_updated INTEGER);
        CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT,
            time_created INTEGER, time_updated INTEGER);";

    fn database(statements: &[&str]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        for statement in statements {
            conn.execute_batch(statement).unwrap();
        }
        conn
    }

    fn read(conn: &Connection, sink: &mut Recorder) -> DbOutcome {
        read_database(
            conn,
            &place(),
            &Filter::default(),
            &mut Matches::default(),
            sink,
        )
        .unwrap()
    }

    fn filter_of(include: &[&str], exclude: &[&str]) -> Filter {
        let patterns = |texts: &[&str]| {
            texts
                .iter()
                .map(|text| Pattern::parse(text).unwrap())
                .collect::<Vec<Pattern>>()
        };
        Filter::new(patterns(include), patterns(exclude))
    }

    /// Reads with a filter; the patterns that matched nothing come back with
    /// the outcome.
    fn read_filtered(
        conn: &Connection,
        filter: &Filter,
        sink: &mut Recorder,
    ) -> (DbOutcome, Unmatched) {
        let mut matches = Matches::default();
        let outcome = read_database(conn, &place(), filter, &mut matches, sink).unwrap();
        (outcome, filter.unmatched(&matches))
    }

    fn texts(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    /// The tables of both generations, with rows of the sessions `a` and `b`.
    const TWO_SESSIONS: &str = "
        INSERT INTO session VALUES ('a', '/w', NULL, 1, 2), ('b', '/w', NULL, 1, 2);
        INSERT INTO message VALUES ('m1', 'a', '{}', 1, 2), ('m2', 'b', '{}', 1, 2);
        INSERT INTO part VALUES ('p1', 'm1', 'a', '{}', 1, 2), ('p2', 'm2', 'b', '{}', 1, 2);
        INSERT INTO session_v2 VALUES ('a', '/w', NULL, 1, 2), ('b', '/w', NULL, 1, 2);
        INSERT INTO session_message VALUES ('n1', 'a', 1, '{}', 1, 2), ('n2', 'b', 1, '{}', 1, 2);
        INSERT INTO session_part VALUES ('n1', 0, 'a', '{}', 1, 2), ('n2', 0, 'b', '{}', 1, 2);
        INSERT INTO instruction_entry VALUES ('a', 'k', '1', 1, 2), ('b', 'k', '1', 1, 2);";

    // `read_database` with a filter.

    #[test]
    fn only_the_rows_of_the_selected_session_are_sent_in_every_table_of_both_generations() {
        let conn = database(&[OLDER, NEWER, TWO_SESSIONS]);
        let mut sink = Recorder::default();
        let (outcome, unmatched) = read_filtered(&conn, &filter_of(&["p/a"], &[]), &mut sink);
        assert_eq!(outcome, DbOutcome::Read { unread_times: 0 });
        assert_eq!(sink.sent.len(), 7, "{:?}", sink.slots());
        assert!(sink.sent.iter().all(|entry| entry.session.as_str() == "a"));
        let streams: Vec<&str> = sink.sent.iter().map(|e| e.stream.as_str()).collect();
        assert_eq!(
            streams,
            [
                "v1:session",
                "v1:message",
                "v1:part",
                "v2:session",
                "v2:message",
                "v2:part",
                "v2:instruction"
            ]
        );
        // The rows of `b` are passed over: no skip, no notice.
        assert!(sink.skips.is_empty(), "{:?}", sink.skips);
        assert!(sink.notices.is_empty());
        assert_eq!(unmatched, Unmatched::default());
    }

    #[test]
    fn an_entry_of_a_filtered_read_is_the_entry_of_a_full_read() {
        let conn = database(&[NEWER, TWO_SESSIONS_NEWER]);
        let mut full = Recorder::default();
        read(&conn, &mut full);
        let mut filtered = Recorder::default();
        read_filtered(&conn, &filter_of(&["p/a"], &[]), &mut filtered);
        let from_full: Vec<_> = full
            .sent
            .iter()
            .filter(|entry| entry.session.as_str() == "a")
            .collect();
        let from_filtered: Vec<_> = filtered.sent.iter().collect();
        assert_eq!(from_full, from_filtered);
    }

    /// The tables of the newer generation only, rows of `a` and `b`.
    const TWO_SESSIONS_NEWER: &str = "
        INSERT INTO session_message VALUES ('n1', 'a', 1, '{}', 1, 2), ('n2', 'b', 1, '{}', 1, 2);
        INSERT INTO session_part VALUES ('n1', 0, 'a', '{}', 1, 2), ('n2', 0, 'b', '{}', 1, 2);";

    #[test]
    fn an_include_of_the_profile_selects_every_row_and_is_recorded_through_the_rows() {
        let conn = database(&[NEWER, TWO_SESSIONS_NEWER]);
        let mut sink = Recorder::default();
        let (_, unmatched) = read_filtered(&conn, &filter_of(&["p"], &[]), &mut sink);
        assert_eq!(sink.sent.len(), 4);
        assert_eq!(unmatched, Unmatched::default());
    }

    #[test]
    fn an_include_is_recorded_for_rows_handed_over_and_not_for_rows_passed_over() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message VALUES ('n1', 'a', 1, '{}', 1, 2);",
        ]);
        let mut sink = Recorder::default();
        let (_, unmatched) = read_filtered(
            &conn,
            &filter_of(&["p/a", "p/b", "q/a", "*/zzz"], &[]),
            &mut sink,
        );
        assert_eq!(sink.slots(), [r#"v2:message:["n1"]"#]);
        assert_eq!(unmatched.include, texts(&["p/b", "q/a", "*/zzz"]));
        assert!(unmatched.exclude.is_empty());
        assert!(sink.skips.is_empty());
    }

    #[test]
    fn an_exclude_leaves_out_the_rows_of_its_names_and_is_recorded_when_it_did() {
        let conn = database(&[NEWER, TWO_SESSIONS_NEWER]);
        let mut sink = Recorder::default();
        let (_, unmatched) = read_filtered(&conn, &filter_of(&[], &["p/b", "p/c"]), &mut sink);
        assert_eq!(sink.sent.len(), 2);
        assert!(sink.sent.iter().all(|entry| entry.session.as_str() == "a"));
        assert!(sink.skips.is_empty());
        assert_eq!(unmatched.exclude, texts(&["p/c"]));
        assert!(unmatched.include.is_empty());
    }

    #[test]
    fn an_exclude_wins_over_an_include_and_the_include_stays_unmatched() {
        let conn = database(&[NEWER, TWO_SESSIONS_NEWER]);
        let mut sink = Recorder::default();
        let (_, unmatched) = read_filtered(&conn, &filter_of(&["p/a"], &["p/a"]), &mut sink);
        assert!(sink.sent.is_empty());
        assert_eq!(unmatched.include, texts(&["p/a"]));
        assert!(unmatched.exclude.is_empty());
    }

    #[test]
    fn a_row_whose_session_cannot_be_read_is_passed_over_with_no_skip_under_an_include() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES
             ('m1', NULL, 1), ('m2', 'ok', 2), ('m3', '', 3), ('m4', x'73', 4);",
        ]);
        let mut sink = Recorder::default();
        let (outcome, unmatched) =
            read_filtered(&conn, &filter_of(&["p/ok"], &["p/other"]), &mut sink);
        assert_eq!(outcome, DbOutcome::Read { unread_times: 0 });
        assert_eq!(sink.slots(), [r#"v2:message:["m2"]"#]);
        assert!(sink.skips.is_empty(), "{:?}", sink.skips);
        assert_eq!(unmatched.exclude, texts(&["p/other"]));
    }

    #[test]
    fn a_row_whose_session_cannot_be_read_is_passed_over_when_an_include_names_the_profile() {
        // An include of the profile makes the database `All`; the row with no
        // readable session still cannot be selected, so it is passed over.
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES
             ('m1', NULL, 1), ('m2', 'ok', 2);",
        ]);
        let mut sink = Recorder::default();
        let (outcome, unmatched) = read_filtered(&conn, &filter_of(&["p"], &[]), &mut sink);
        assert_eq!(outcome, DbOutcome::Read { unread_times: 0 });
        assert_eq!(sink.slots(), [r#"v2:message:["m2"]"#]);
        assert!(sink.skips.is_empty(), "{:?}", sink.skips);
        assert!(unmatched.include.is_empty());
    }

    #[test]
    fn a_row_whose_session_cannot_be_read_is_the_skip_of_a_full_run_under_excludes_only() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES
             ('m1', NULL, 1), ('m2', 'ok', 2), ('m3', 'gone', 3);",
        ]);
        let mut sink = Recorder::default();
        let (_, unmatched) = read_filtered(&conn, &filter_of(&[], &["p/gone"]), &mut sink);
        assert_eq!(sink.slots(), [r#"v2:message:["m2"]"#]);
        assert_eq!(sink.skips.len(), 1, "{:?}", sink.skips);
        assert!(sink.skips[0].place.contains(r#"slot v2:message:["m1"]"#));
        assert!(sink.skips[0].cause.contains("its session"));
        assert!(unmatched.exclude.is_empty());
    }

    #[test]
    fn a_filter_that_selects_nothing_reads_the_database_and_sends_nothing() {
        let conn = database(&[NEWER, TWO_SESSIONS_NEWER]);
        let mut sink = Recorder::default();
        let (outcome, unmatched) = read_filtered(&conn, &filter_of(&["p/zzz"], &[]), &mut sink);
        assert_eq!(outcome, DbOutcome::Read { unread_times: 0 });
        assert!(sink.sent.is_empty());
        assert!(sink.skips.is_empty());
        assert_eq!(unmatched.include, texts(&["p/zzz"]));
    }

    #[test]
    fn each_table_of_both_generations_gives_its_entries_in_order() {
        let conn = database(&[
            OLDER,
            NEWER,
            "INSERT INTO session VALUES ('s1', '/w', '{\"a\": 1}', 1000, 2000);
             INSERT INTO message VALUES ('m1', 's1', '{\"role\":\"user\"}', 5000, 6000);
             INSERT INTO part VALUES ('p1', 'm1', 's1', '{\"t\":1}', 7000, 8000);
             INSERT INTO session_v2 VALUES ('s1', '/w', NULL, 9000, 10000);
             INSERT INTO session_message VALUES ('n1', 's1', 1, '{\"x\":1}', 11000, 12000);
             INSERT INTO session_part VALUES ('n1', 0, 's1', '{\"y\":2}', 13000, 14000);
             INSERT INTO instruction_entry VALUES ('s1', 'key:a', '[1,2]', 15000, 16000);",
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert!(sink.skips.is_empty(), "{:?}", sink.skips);
        let found: Vec<(&str, &str, i64, &str)> = sink
            .sent
            .iter()
            .map(|e| {
                (
                    e.stream.as_str(),
                    e.slot.as_str(),
                    e.seq.get(),
                    e.session.as_str(),
                )
            })
            .collect();
        assert_eq!(
            found,
            vec![
                ("v1:session", r#"v1:session:["s1"]"#, 0, "s1"),
                ("v1:message", r#"v1:message:["m1"]"#, 10_000, "s1"),
                ("v1:part", r#"v1:part:["p1"]"#, 10_001, "s1"),
                ("v2:session", r#"v2:session:["s1"]"#, 0, "s1"),
                ("v2:message", r#"v2:message:["n1"]"#, 4_294_967_296, "s1"),
                ("v2:part", r#"v2:part:["n1",0]"#, 4_294_967_297, "s1"),
                (
                    "v2:instruction",
                    r#"v2:instruction:["s1","key:a"]"#,
                    0,
                    "s1"
                ),
            ]
        );
    }

    #[test]
    fn an_entry_holds_the_row_its_times_and_the_profile() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message VALUES ('n1', 's1', 2, '{\"x\": 1}', 1767323045678, 1767323046000);",
        ]);
        let mut sink = Recorder::default();
        read(&conn, &mut sink);
        let entry = sink.sent.first().unwrap();
        assert_eq!(
            String::from_utf8(entry.raw.clone()).unwrap(),
            r#"{"table":"session_message","row":{"data":{"x": 1},"id":"n1","seq":2,"session_id":"s1","time_created":1767323045678,"time_updated":1767323046000}}"#
        );
        assert_eq!(
            entry.event_time.unwrap().unix_micros(),
            1_767_323_045_678_000
        );
        assert_eq!(
            entry.source_updated_at.unwrap().unix_micros(),
            1_767_323_046_000_000
        );
        assert_eq!(entry.profile.as_ref().map(Profile::as_str), Some("p"));
        assert!(entry.parent_session.is_none());
        assert!(entry.source_version.is_none());
        assert!(entry.workspace_hint.is_none());
    }

    #[test]
    fn a_time_that_is_not_read_counts_the_entry_once() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message VALUES ('n1', 's1', 1, '{}', 'yesterday', 1.5);
             INSERT INTO session_message VALUES ('n2', 's1', 2, '{}', NULL, NULL);
             INSERT INTO session_message VALUES ('n3', 's1', 3, '{}', 1000, 2000);",
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 1 });
        assert_eq!(sink.sent.len(), 3);
        assert!(sink.sent[0].event_time.is_none());
        assert!(sink.sent[1].event_time.is_none());
    }

    #[test]
    fn a_session_value_that_is_not_a_session_skips_its_row_and_the_rows_after_it_are_sent() {
        let long = "s".repeat(4097);
        let conn = database(&[
            NEWER,
            &format!(
                "INSERT INTO session_message (id, session_id, seq) VALUES
                 ('m0', 's', 0), ('m1', NULL, 1), ('m2', '', 2), ('m3', x'73', 3),
                 ('m4', CAST(x'ff' AS TEXT), 4), ('m5', 'a' || char(0) || 'b', 5),
                 ('m6', '{long}', 6), ('m7', 'ok', 7);"
            ),
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert_eq!(
            sink.slots(),
            [r#"v2:message:["m0"]"#, r#"v2:message:["m7"]"#]
        );
        assert_eq!(sink.skips.len(), 6);
        for (skip, id) in sink.skips.iter().zip(["m1", "m2", "m3", "m4", "m5", "m6"]) {
            assert!(
                skip.place.contains(&format!(r#"slot v2:message:["{id}"]"#)),
                "{skip:?}"
            );
            assert!(
                skip.place
                    .starts_with("p (db/opencode.db), table session_message")
            );
            assert!(skip.cause.contains("its session"), "{skip:?}");
        }
    }

    #[test]
    fn a_long_session_and_a_long_slot_are_labelled_by_their_hash() {
        let long_session = "s".repeat(SessionId::MAX_LEN + 1);
        let long_key = "k".repeat(SlotId::MAX_LEN);
        let conn = database(&[
            NEWER,
            &format!(
                "INSERT INTO session_message (id, session_id, seq) VALUES
                 ('m1', '{long_session}', 1), ('{long_key}', 's', 2);"
            ),
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert!(sink.skips.is_empty(), "{:?}", sink.skips);
        assert_eq!(sink.sent.len(), 2);
        // The rows come by primary key: the key of `k`s sorts before `m1`.
        let (plain, long) = (&sink.sent[0], &sink.sent[1]);
        assert!(long.session.as_str().starts_with("sha256:"));
        assert_eq!(long.session.as_str().len(), "sha256:".len() + 64);
        assert_eq!(long.slot.as_str(), r#"v2:message:["m1"]"#);
        assert_eq!(plain.session.as_str(), "s");
        assert!(
            plain.slot.as_str().starts_with("sha256:"),
            "{:?}",
            plain.slot
        );
        assert_eq!(plain.slot.as_str().len(), "sha256:".len() + 64);
        // The raw bytes still hold the key as it is.
        assert!(plain.raw.len() > SlotId::MAX_LEN);
    }

    #[test]
    fn a_part_whose_message_is_missing_is_skipped_and_the_others_are_sent() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES ('m1', 's', 1);
             INSERT INTO session_part (message_id, ordinal, session_id) VALUES
               ('gone', 0, 's'), ('m1', 0, 's'), ('m1', 1, 's');",
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert_eq!(
            sink.slots(),
            [
                r#"v2:message:["m1"]"#,
                r#"v2:part:["m1",0]"#,
                r#"v2:part:["m1",1]"#
            ]
        );
        assert_eq!(sink.skips.len(), 1);
        assert!(sink.skips[0].place.contains(r#"slot v2:part:["gone",0]"#));
        assert!(
            sink.skips[0]
                .cause
                .contains("message is not in the database")
        );
    }

    #[test]
    fn a_key_that_cannot_be_a_slot_is_skipped_with_the_position_of_the_row() {
        let conn = database(&[
            "CREATE TABLE session_message (id BLOB, session_id TEXT, seq INTEGER);",
            "INSERT INTO session_message VALUES (x'01', 's', 1), ('ok', 's', 2);",
        ]);
        let mut sink = Recorder::default();
        read(&conn, &mut sink);
        assert_eq!(sink.slots(), [r#"v2:message:["ok"]"#]);
        assert_eq!(sink.skips.len(), 1);
        // A blob sorts after text: the second row of the table.
        assert!(
            sink.skips[0]
                .place
                .ends_with("table session_message, row 2"),
            "{:?}",
            sink.skips
        );
    }

    #[test]
    fn an_entry_the_sink_cannot_take_is_one_skip_and_the_rows_after_it_are_sent() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES
             ('m1', 's', 1), ('m2', 's', 2), ('m3', 's', 3);",
        ]);
        let mut sink = Recorder {
            answer: Some((r#"v2:message:["m2"]"#.to_owned(), Answer::TooLarge)),
            ..Recorder::default()
        };
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert_eq!(
            sink.slots(),
            [r#"v2:message:["m1"]"#, r#"v2:message:["m3"]"#]
        );
        assert_eq!(sink.skips.len(), 1);
        assert!(sink.skips[0].place.contains(r#"slot v2:message:["m2"]"#));
        assert!(sink.skips[0].cause.contains("larger than any store"));
    }

    #[test]
    fn a_table_lacking_a_needed_column_is_one_skip_and_the_rest_is_read() {
        let conn = database(&[
            "CREATE TABLE session_v2 (name TEXT);",
            "CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, seq INTEGER);",
            "INSERT INTO session_v2 VALUES ('x');
             INSERT INTO session_message VALUES ('m1', 's', 1);",
        ]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert_eq!(sink.slots(), [r#"v2:message:["m1"]"#]);
        assert_eq!(sink.skips.len(), 1);
        assert_eq!(sink.skips[0].place, "p (db/opencode.db), table session_v2");
        assert!(
            sink.skips[0].cause.contains("no column `id`"),
            "{:?}",
            sink.skips
        );
    }

    #[test]
    fn a_part_table_with_no_message_table_is_one_skip() {
        for (statements, message_table) in [
            (
                "CREATE TABLE session_part (message_id TEXT NOT NULL, ordinal INTEGER NOT NULL, session_id TEXT, PRIMARY KEY (message_id, ordinal));
                 INSERT INTO session_part VALUES ('m1', 0, 's');",
                "session_message",
            ),
            (
                "CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT);
                 INSERT INTO part VALUES ('p1', 'm1', 's');",
                "message",
            ),
        ] {
            let conn = database(&[statements]);
            let mut sink = Recorder::default();
            assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
            assert!(sink.sent.is_empty());
            assert_eq!(sink.skips.len(), 1);
            assert!(
                sink.skips[0].cause.contains(&format!("the table `{message_table}`")),
                "{:?}",
                sink.skips
            );
        }
    }

    #[test]
    fn a_part_table_whose_message_table_lacks_its_sequence_column_is_one_skip_and_the_messages_are_read()
     {
        for (statements, message_table, column) in [
            (
                "CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT);
                 CREATE TABLE session_part (message_id TEXT NOT NULL, ordinal INTEGER NOT NULL, session_id TEXT, PRIMARY KEY (message_id, ordinal));
                 INSERT INTO session_message VALUES ('m1', 's');
                 INSERT INTO session_part VALUES ('m1', 0, 's');",
                "session_message",
                "seq",
            ),
            (
                "CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT);
                 CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT);
                 INSERT INTO message VALUES ('m1', 's');
                 INSERT INTO part VALUES ('p1', 'm1', 's');",
                "message",
                "time_created",
            ),
        ] {
            let conn = database(&[statements]);
            let mut sink = Recorder::default();
            assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
            // The message table is read: its one row has no sequence to make,
            // so it is a skip of the row; the part table is one skip of the table.
            assert!(sink.sent.is_empty());
            assert_eq!(sink.skips.len(), 2, "{:?}", sink.skips);
            let slot = if message_table == "message" {
                r#"v1:message:["m1"]"#
            } else {
                r#"v2:message:["m1"]"#
            };
            let expected_place = format!("table {message_table}, slot {slot}");
            let expected_cause = format!("has no column `{column}`");
            assert!(
                sink.skips
                    .iter()
                    .any(|skip| skip.place.ends_with(&expected_place)),
                "{:?}",
                sink.skips
            );
            assert!(
                sink.skips
                    .iter()
                    .any(|skip| skip.cause.contains(&expected_cause)),
                "{:?}",
                sink.skips
            );
        }
    }

    #[test]
    fn a_database_with_no_known_table_is_one_skip() {
        let conn = database(&["CREATE TABLE project (id TEXT); CREATE TABLE todo (id TEXT);"]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Skipped);
        assert!(sink.sent.is_empty());
        assert_eq!(sink.skips.len(), 1);
        assert_eq!(sink.skips[0].place, "p (db/opencode.db)");
        assert!(
            sink.skips[0].cause.contains("none of the tables"),
            "{:?}",
            sink.skips
        );
    }

    #[test]
    fn a_read_the_sink_interrupts_fails_with_the_rows_before_it_sent() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES
             ('m1', 's', 1), ('m2', 's', 2), ('m3', 's', 3), ('m4', 's', 4);",
        ]);
        let mut sink = Recorder {
            interrupt: Some((
                r#"v2:message:["m2"]"#.to_owned(),
                conn.get_interrupt_handle(),
            )),
            ..Recorder::default()
        };
        let outcome = read(&conn, &mut sink);
        assert!(matches!(outcome, DbOutcome::Failed { .. }), "{outcome:?}");
        assert_eq!(
            sink.slots(),
            [r#"v2:message:["m1"]"#, r#"v2:message:["m2"]"#]
        );
        assert!(sink.skips.is_empty());
    }

    #[test]
    fn an_entry_answered_fatal_ends_the_read_with_that_error() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_message (id, session_id, seq) VALUES ('m1', 's', 1), ('m2', 's', 2);",
        ]);
        let mut sink = Recorder {
            answer: Some((r#"v2:message:["m1"]"#.to_owned(), Answer::Fatal)),
            ..Recorder::default()
        };
        let result = read_database(
            &conn,
            &place(),
            &Filter::default(),
            &mut Matches::default(),
            &mut sink,
        );
        assert!(matches!(result, Err(CollectError::Clock)), "{result:?}");
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn json_columns_of_a_row_are_written_as_the_json_they_hold() {
        let conn = database(&[
            NEWER,
            "INSERT INTO session_v2 VALUES ('s1', NULL, '  {\"b\":1,\"a\":2.50}  ', 1, 2);",
        ]);
        let mut sink = Recorder::default();
        read(&conn, &mut sink);
        assert_eq!(
            String::from_utf8(sink.sent[0].raw.clone()).unwrap(),
            r#"{"table":"session_v2","row":{"directory":null,"id":"s1","metadata":{"b":1,"a":2.50},"time_created":1,"time_updated":2}}"#
        );
    }

    #[test]
    fn an_empty_database_with_a_known_table_is_read_and_sends_nothing() {
        let conn = database(&[NEWER]);
        let mut sink = Recorder::default();
        assert_eq!(read(&conn, &mut sink), DbOutcome::Read { unread_times: 0 });
        assert!(sink.sent.is_empty());
        assert!(sink.skips.is_empty());
    }
}
