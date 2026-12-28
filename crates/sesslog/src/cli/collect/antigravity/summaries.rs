//! The parents of Antigravity CLI's conversations, read from its summaries
//! database.
//!
//! The harness keeps `conversation_summaries.db`, a SQLite database, in its
//! directory; its table `conversation_summaries` has a row for each conversation
//! with `conversation_id` and `parent_conversation_id`. The collector reads it
//! once, before the transcripts, to give each conversation's entries the parent
//! session of its row. The table and its columns are what third-party tools
//! describe, and were found so on an installation of version 1.6.4; the harness
//! publishes nothing that promises them.
//!
//! A read-only open alone is not a read that leaves the files beside the database
//! alone: SQLite opens the `-shm` read-write and creates it when it is missing,
//! creates a `-wal` when the header says WAL and none is there, and recovers the
//! WAL under a write lock when the `-shm` header is not valid. So the open is
//! planned from the file and from what is beside it, and a database that no
//! plan covers is not opened.
//!
//! # Flow
//!
//! ```text
//! load(path)
//!   │
//!   └─> open(path)                 the one function that touches the database's files
//!         │
//!         ├ Sidecars::gather     symlink_metadata, size, first 100 bytes, -wal -shm -journal
//!         ├ open_plan(&Sidecars) ──> a Mode, or a Refusal                  (pure)
//!         ├ uri(path bytes, Mode)                                          (pure)
//!         └ open_with_flags(READ_ONLY | URI | NO_MUTEX), then in this order:
//!             NO_CKPT_ON_CLOSE ──> busy timeout 5 s ──> PRAGMA query_only = ON
//!   │
//!   ├─> read_from(&Connection)     one SELECT ──> Parents { conversation ──> parent }
//!   ├─> the check of an immutable read (Sidecars gathered again, compared)
//!   └─> Connection::close()
//!
//!   Mode (what open_plan decides, after the refusals of the file and a -journal;
//!   what is beside it first, since SQLite opens an existing -wal whatever the
//!   header says, then bytes 18 and 19 of the header, "WAL" being 2):
//!     -wal and -shm             ──> mode=ro&readonly_shm=1
//!     -wal, no -shm             ──> Refusal
//!     no -wal, WAL              ──> mode=ro&immutable=1        (checked after the read)
//!     no -wal, rollback journal ──> mode=ro
//! ```
//!
//! # Invariants
//!
//! - **Nothing is created and nothing is written.** The database is opened with
//!   `SQLITE_OPEN_READ_ONLY` and never `SQLITE_OPEN_CREATE`, the connection is
//!   set `query_only` and made to skip the checkpoint on close, and each mode is
//!   one of the ways SQLite takes the files beside the database that creates
//!   none (below). The one statement is a `SELECT`.
//! - **The plan is pure.** [`open_plan`] reads a description of the file and of
//!   what is beside it and decides; the encoding of the URI is pure over the
//!   path's bytes. `open` is the only function that touches the files.
//! - **An immutable read is checked after it.** `immutable=1` takes no lock and
//!   reads no WAL, which is right only while nothing writes. The file's device,
//!   inode, size and modification time are taken before the open and again after
//!   the read, and the absence of the `-wal` is checked again; when any of them
//!   changed, every parent read is dropped.
//! - **The rows are of one state.** The query is one statement.
//! - **A failure is a notice, never the run's.** Whatever fails (the plan, the
//!   open, the query, a changed file) is a [`Notice`] naming the database and the
//!   cause, and the parents are empty; a failed close is a notice and the parents
//!   read stand. The transcripts are read all the same. [`SummariesError`] never
//!   reaches [`CollectError`](super::super::CollectError).
//! - **A row is judged alone.** A row whose values are not text, or whose parent
//!   is not a valid session identifier, is one notice naming the database and the
//!   conversation (or the row, when the conversation is not text), and the other
//!   rows stand. A parent that is NULL or empty text means none.
//!
//! # What remains of "opened read-only"
//!
//! All of it comes from the files beside the database changing between the plan
//! and the open, or from the mode `readonly_shm=1`, where the database has a
//! `-wal` and a `-shm`:
//!
//! - when the harness removes its `-wal` between the plan and the open, SQLite
//!   creates an empty `-wal`. The open then fails on the missing `-shm`, which is
//!   a notice, but that `-wal` stays, so every later run finds a `-wal` and no
//!   `-shm` and reads no parent until the harness opens the database again; in a
//!   directory the user cannot write the open fails with
//!   `SQLITE_READONLY_DIRECTORY`. In the same window, a `-wal` that appears beside
//!   a rollback-journal database planned as `mode=ro` (only a process that
//!   switches the file to WAL makes one) is opened on the plain read-only path,
//!   which creates or writes a `-shm` and can rebuild the WAL index under a lock;
//! - SQLite opens the existing `-wal` with a read-write descriptor, through which
//!   this connection writes nothing;
//! - when the `-shm` header is not valid, SQLite takes a shared lock on the WAL
//!   write-lock byte for an instant, and the read fails with
//!   `SQLITE_READONLY_RECOVERY`.
//!
//! Otherwise this mode takes shared locks on the database file and on bytes of
//! the `-shm`, and the other two modes open nothing beside the database.
//!
//! # Errors
//!
//! Each is a notice, and the parents are empty unless said:
//!
//! - **The file cannot be inspected or is missing** ([`SummariesError::Inspect`]):
//!   the harness has not written the database, or its mode forbids the read. Run
//!   the harness once, or fix the mode.
//! - **A refusal** ([`Refusal`]): the notice says what was found. A path that is a
//!   link or not a regular file, a file that is not a SQLite database or is
//!   shorter than its header, and header bytes 18 and 19 that are not both 1 or
//!   both 2 are not read: name the real directory with `--dir`, or leave the
//!   file. A `-journal` beside the database, and a `-wal` with no `-shm` in either
//!   format, are states a read-only connection cannot read or finish: start the
//!   harness once, so that it recovers the database, and run the command again.
//!   The `-wal` may be an empty one an earlier run left (above); when no process
//!   has the database open and it is 0 bytes, it may be removed.
//! - **The open or the query failed** ([`SummariesError::Open`],
//!   [`SummariesError::Setup`], [`SummariesError::Query`]): the cause is
//!   SQLite's own. A missing table or column means the harness changed the
//!   database; a busy database (`SQLITE_BUSY` after the 5 seconds), and
//!   `SQLITE_READONLY_CANTINIT` (the harness has set no read mark that this
//!   reader can use, until it is used again) and `SQLITE_READONLY_RECOVERY`, pass
//!   when the harness has run: run the command again.
//! - **The database changed during an immutable read**: run the command again.
//! - **The close failed** ([`SummariesError::Close`]): the parents read stand.
//! - **A row** that could not be taken: its notice says which and why.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use sesslog::domain::SessionId;

use super::super::Notice;

/// What the database is asked.
const QUERY: &str = "SELECT conversation_id, parent_conversation_id FROM conversation_summaries";

/// The bytes of the header of a SQLite database file.
const HEADER_LEN: u64 = 100;

/// The string a SQLite database starts with.
const MAGIC: &[u8] = b"SQLite format 3\0";

/// The offsets of the file format's write and read versions in the header: 1 is
/// the rollback journal, 2 is WAL.
const WRITE_VERSION: usize = 18;
const READ_VERSION: usize = 19;

/// How long a busy database is waited for.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// What a path is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Regular,
    Link,
    Other,
}

/// What identifies a file as the same one, unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: Option<SystemTime>,
}

/// A description of the database's file and of what is beside it: the input of
/// [`open_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sidecars {
    /// What the path is, read with `symlink_metadata`.
    kind: Kind,
    /// The length of the file.
    len: u64,
    /// Its first bytes, at most [`HEADER_LEN`].
    header: Vec<u8>,
    /// Whether `-wal`, `-shm` and `-journal` are beside it.
    wal: bool,
    shm: bool,
    journal: bool,
    /// What the file was when this was taken.
    stamp: Stamp,
}

/// The name of a file beside the database: its path and a suffix.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Whether something is at the path, a link included.
fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn device_and_inode(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;

    (metadata.dev(), metadata.ino())
}

/// The commands refuse to run off Unix, so this only lets the code build there.
#[cfg(not(unix))]
fn device_and_inode(_metadata: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// The first bytes of a regular file, opened without following a link and
/// without waiting on one that is not a file.
#[cfg(unix)]
fn read_header(path: &Path) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    take_header(file)
}

#[cfg(not(unix))]
fn read_header(path: &Path) -> io::Result<Vec<u8>> {
    take_header(File::open(path)?)
}

fn take_header(file: File) -> io::Result<Vec<u8>> {
    let mut header = Vec::new();
    file.take(HEADER_LEN).read_to_end(&mut header)?;
    Ok(header)
}

impl Sidecars {
    /// Describes the file at `path` and what is beside it. The one place the
    /// plan's input is read from the disk.
    fn gather(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        let file_type = metadata.file_type();
        let kind = if file_type.is_symlink() {
            Kind::Link
        } else if file_type.is_file() {
            Kind::Regular
        } else {
            Kind::Other
        };
        let header = if kind == Kind::Regular {
            read_header(path)?
        } else {
            Vec::new()
        };
        let (device, inode) = device_and_inode(&metadata);
        Ok(Self {
            kind,
            len: metadata.len(),
            header,
            wal: present(&beside(path, "-wal"))?,
            shm: present(&beside(path, "-shm"))?,
            journal: present(&beside(path, "-journal"))?,
            stamp: Stamp {
                device,
                inode,
                size: metadata.len(),
                // arch-lint: allow(no-silent-result-drop) reason="a file system with no modification time has none for both descriptions, so the comparison still holds"
                modified: metadata.modified().ok(),
            },
        })
    }
}

/// How the database is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A WAL database with no `-wal`: nothing beside it is opened.
    Immutable,
    /// A WAL database with its `-wal` and `-shm`: the `-shm` is opened read-only.
    ReadonlyShm,
    /// A rollback-journal database with no `-journal`.
    ReadOnly,
}

impl Mode {
    /// The URI parameters of the mode.
    fn parameters(self) -> &'static str {
        match self {
            Self::Immutable => "mode=ro&immutable=1",
            Self::ReadonlyShm => "mode=ro&readonly_shm=1",
            Self::ReadOnly => "mode=ro",
        }
    }
}

/// Why the database is not opened. The text says what was found.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Refusal {
    #[error("the path is a symbolic link, and a link is not followed")]
    Link,
    #[error("the path is not a regular file")]
    NotRegular,
    #[error("the file is {len} bytes, shorter than the 100 bytes of a SQLite header")]
    TooShort { len: u64 },
    #[error("the file does not start with SQLite's header string, so it is not a SQLite database")]
    NotSqlite,
    #[error(
        "bytes 18 and 19 of the header are {write} and {read}, \
         and a database has both 1 (rollback journal) or both 2 (WAL)"
    )]
    FormatBytes { write: u8, read: u8 },
    #[error(
        "a -journal file is beside the database, a rollback in progress that a read-only \
         connection cannot finish; start the harness once, so that it recovers the \
         database, and run the command again"
    )]
    Journal,
    #[error(
        "a -wal file is beside the database and no -shm file, which a read-only connection \
         can neither read nor create; the -wal may be an empty one an earlier run of this \
         command left; start the harness once and run the command again, or, when no \
         process has the database open and the -wal is 0 bytes, remove the -wal"
    )]
    WalWithoutShm,
}

/// What [`open_plan`] decides.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OpenPlan {
    Open(Mode),
    Refuse(Refusal),
}

/// Decides how the database is opened, or that it is not, from the description
/// of its file and of what is beside it. See the module doc for the cases.
fn open_plan(sidecars: &Sidecars) -> OpenPlan {
    match sidecars.kind {
        Kind::Regular => {}
        Kind::Link => return OpenPlan::Refuse(Refusal::Link),
        Kind::Other => return OpenPlan::Refuse(Refusal::NotRegular),
    }
    let too_short = Refusal::TooShort { len: sidecars.len };
    if sidecars.len < HEADER_LEN {
        return OpenPlan::Refuse(too_short);
    }
    if !sidecars.header.starts_with(MAGIC) {
        return OpenPlan::Refuse(Refusal::NotSqlite);
    }
    let (Some(&write), Some(&read)) = (
        sidecars.header.get(WRITE_VERSION),
        sidecars.header.get(READ_VERSION),
    ) else {
        return OpenPlan::Refuse(too_short);
    };
    if write != read || !matches!(write, 1 | 2) {
        return OpenPlan::Refuse(Refusal::FormatBytes { write, read });
    }
    if sidecars.journal {
        return OpenPlan::Refuse(Refusal::Journal);
    }
    // SQLite opens an existing `-wal` whatever the header says, so what is beside
    // the database decides before the header's mode does.
    match (sidecars.wal, sidecars.shm) {
        (true, true) => OpenPlan::Open(Mode::ReadonlyShm),
        (true, false) => OpenPlan::Refuse(Refusal::WalWithoutShm),
        (false, _) if write == 2 => OpenPlan::Open(Mode::Immutable),
        (false, _) => OpenPlan::Open(Mode::ReadOnly),
    }
}

/// Whether an immutable read saw the database as one state: the file is the
/// same one, of the same size and modification time, and no `-wal` has appeared.
fn unchanged(before: &Sidecars, after: &Sidecars) -> bool {
    after.kind == Kind::Regular && before.stamp == after.stamp && !after.wal
}

/// The path's bytes, as the file system has them.
#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;

    path.as_os_str().as_bytes().to_vec()
}

/// The commands refuse to run off Unix, so this only lets the code build there.
#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// The URI of the database: `file:`, the path with each byte but ASCII letters,
/// digits, `/`, `-`, `.`, `_` and `~` percent-encoded, and the mode's parameters.
///
/// The second `/` of a path that starts with two is encoded too, so that SQLite
/// does not read what follows `file://` as a host.
fn uri(path: &[u8], mode: Mode) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::from("file:");
    for (index, &byte) in path.iter().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (byte == b'/' && !(index == 1 && path.first() == Some(&b'/')));
        if plain {
            text.push(char::from(byte));
        } else {
            text.push('%');
            text.push(char::from(HEX[usize::from(byte >> 4)]));
            text.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    text.push('?');
    text.push_str(mode.parameters());
    text
}

/// Why the summaries were not read. It is turned into a notice and never reaches
/// the run's error.
#[derive(Debug, thiserror::Error)]
enum SummariesError {
    /// The database's file or what is beside it could not be inspected.
    #[error("the database's file could not be inspected")]
    Inspect(#[source] io::Error),
    /// The plan refused the database.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// SQLite could not open it.
    #[error("the database could not be opened")]
    Open(#[source] rusqlite::Error),
    /// The connection could not be set up.
    #[error("the connection could not be set up ({step})")]
    Setup {
        step: &'static str,
        #[source]
        source: rusqlite::Error,
    },
    /// The query failed.
    #[error("the summaries could not be read")]
    Query(#[source] rusqlite::Error),
    /// The connection could not be closed.
    #[error("the connection could not be closed")]
    Close(#[source] rusqlite::Error),
}

/// An open connection, with what the check after an immutable read needs.
struct Opened {
    connection: Connection,
    /// The description taken before the open, for an immutable read.
    immutable_before: Option<Sidecars>,
}

/// Opens the database as the plan says and sets the connection up. The one
/// function that touches the database's files.
fn open(path: &Path) -> Result<Opened, SummariesError> {
    let before = Sidecars::gather(path).map_err(SummariesError::Inspect)?;
    let mode = match open_plan(&before) {
        OpenPlan::Open(mode) => mode,
        OpenPlan::Refuse(refusal) => return Err(refusal.into()),
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(uri(&path_bytes(path), mode).as_str(), flags)
        .map_err(SummariesError::Open)?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(|source| SummariesError::Setup {
            step: "no checkpoint on close",
            source,
        })?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|source| SummariesError::Setup {
            step: "busy timeout",
            source,
        })?;
    connection
        .execute_batch("PRAGMA query_only = ON;")
        .map_err(|source| SummariesError::Setup {
            step: "query only",
            source,
        })?;
    Ok(Opened {
        connection,
        immutable_before: (mode == Mode::Immutable).then_some(before),
    })
}

/// A row that could not be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Problem {
    /// The row's number, from 1, in the order the query gave.
    row: u64,
    /// The conversation, when its identifier is text.
    conversation: Option<String>,
    cause: String,
}

impl Problem {
    fn notice(&self, database: &str) -> Notice {
        let place = match &self.conversation {
            Some(conversation) => format!("{database}, conversation {conversation}"),
            None => format!("{database}, row {}", self.row),
        };
        Notice {
            place,
            cause: self.cause.clone(),
        }
    }
}

/// The parent of each conversation that has one, and the rows that could not be
/// taken.
#[derive(Debug, Default)]
pub(super) struct Parents {
    by_conversation: BTreeMap<String, SessionId>,
    problems: Vec<Problem>,
}

/// A value as text: `Ok(None)` for NULL, and what it is when it is not text.
fn text_of(value: ValueRef<'_>) -> Result<Option<&str>, String> {
    match value {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "text that is not UTF-8".to_owned()),
        other => Err(format!("of the type {}", other.data_type())),
    }
}

impl Parents {
    /// The parent session of a conversation, if its row names one.
    pub(super) fn get(&self, conversation: &str) -> Option<&SessionId> {
        self.by_conversation.get(conversation)
    }

    fn problem(&mut self, row: u64, conversation: Option<&str>, cause: String) {
        self.problems.push(Problem {
            row,
            conversation: conversation.map(str::to_owned),
            cause,
        });
    }

    /// Takes one row, or records why it could not be.
    fn take(&mut self, row: u64, conversation: ValueRef<'_>, parent: ValueRef<'_>) {
        let conversation = match text_of(conversation) {
            Ok(Some(text)) => text,
            Ok(None) => {
                self.problem(row, None, "the conversation identifier is NULL".to_owned());
                return;
            }
            Err(what) => {
                let cause = format!("the conversation identifier is not text ({what})");
                self.problem(row, None, cause);
                return;
            }
        };
        let parent = match text_of(parent) {
            Ok(None | Some("")) => return,
            Ok(Some(text)) => text,
            Err(what) => {
                let cause = format!("the parent identifier is not text ({what})");
                self.problem(row, Some(conversation), cause);
                return;
            }
        };
        match SessionId::from_harness(parent) {
            Ok(id) => {
                self.by_conversation.insert(conversation.to_owned(), id);
            }
            Err(error) => {
                let cause =
                    format!("the parent identifier is not a valid session identifier: {error}");
                self.problem(row, Some(conversation), cause);
            }
        }
    }
}

/// Runs the one query and builds the parents.
fn read_from(connection: &Connection) -> Result<Parents, SummariesError> {
    let mut statement = connection.prepare(QUERY).map_err(SummariesError::Query)?;
    let mut rows = statement
        .query(rusqlite::params![])
        .map_err(SummariesError::Query)?;
    let mut parents = Parents::default();
    let mut number: u64 = 0;
    while let Some(row) = rows.next().map_err(SummariesError::Query)? {
        number += 1;
        let conversation = row.get_ref(0).map_err(SummariesError::Query)?;
        let parent = row.get_ref(1).map_err(SummariesError::Query)?;
        parents.take(number, conversation, parent);
    }
    Ok(parents)
}

/// An error and its causes, on one line.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// What reading the summaries gave: the parents (empty when it failed) and what
/// is to be reported.
pub(super) struct Loaded {
    pub(super) parents: Parents,
    pub(super) notices: Vec<Notice>,
}

/// Reads the parents from the database at `path`. See the module doc.
pub(super) fn load(path: &Path) -> Loaded {
    let place = path.display().to_string();
    let mut notices = Vec::new();
    let failed = |notices: &mut Vec<Notice>, error: &SummariesError| {
        notices.push(Notice {
            place: place.clone(),
            cause: format!("no parent session is read: {}", describe(error)),
        });
    };
    let absolute = match std::path::absolute(path) {
        Ok(absolute) => absolute,
        Err(error) => {
            notices.push(Notice {
                place: place.clone(),
                cause: format!(
                    "no parent session is read: the path could not be made absolute: {error}"
                ),
            });
            return Loaded {
                parents: Parents::default(),
                notices,
            };
        }
    };
    let Opened {
        connection,
        immutable_before,
    } = match open(&absolute) {
        Ok(opened) => opened,
        Err(error) => {
            failed(&mut notices, &error);
            return Loaded {
                parents: Parents::default(),
                notices,
            };
        }
    };
    let parents = match read_from(&connection) {
        Ok(parents) => match immutable_before {
            None => parents,
            Some(before) => match Sidecars::gather(&absolute) {
                Ok(after) if unchanged(&before, &after) => parents,
                Ok(_) => {
                    notices.push(Notice {
                        place: place.clone(),
                        cause: "no parent session is read: the database changed during the read"
                            .to_owned(),
                    });
                    Parents::default()
                }
                Err(error) => {
                    failed(&mut notices, &SummariesError::Inspect(error));
                    Parents::default()
                }
            },
        },
        Err(error) => {
            failed(&mut notices, &error);
            Parents::default()
        }
    };
    if let Err((_connection, error)) = connection.close() {
        notices.push(Notice {
            place: place.clone(),
            cause: format!(
                "closing the database failed, and the parents read stand: {}",
                describe(&SummariesError::Close(error))
            ),
        });
    }
    notices.extend(
        parents
            .problems
            .iter()
            .map(|problem| problem.notice(&place)),
    );
    Loaded { parents, notices }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header of a database of the given format bytes.
    fn header(write: u8, read: u8) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.resize(usize::try_from(HEADER_LEN).unwrap(), 0);
        bytes[WRITE_VERSION] = write;
        bytes[READ_VERSION] = read;
        bytes
    }

    /// A regular database of the given format, with nothing beside it.
    fn database(format: u8) -> Sidecars {
        Sidecars {
            kind: Kind::Regular,
            len: 4096,
            header: header(format, format),
            wal: false,
            shm: false,
            journal: false,
            stamp: Stamp {
                device: 1,
                inode: 2,
                size: 4096,
                modified: None,
            },
        }
    }

    fn planned(sidecars: &Sidecars) -> OpenPlan {
        open_plan(sidecars)
    }

    #[test]
    fn a_wal_database_with_no_wal_is_opened_immutable() {
        assert_eq!(planned(&database(2)), OpenPlan::Open(Mode::Immutable));
        // A -shm with no -wal is nothing the immutable open reads.
        let stray = Sidecars {
            shm: true,
            ..database(2)
        };
        assert_eq!(planned(&stray), OpenPlan::Open(Mode::Immutable));
    }

    // SQLite opens an existing -wal whatever the header says, so a -wal decides
    // before the header's mode, in either format.
    #[test]
    fn a_database_with_its_wal_and_shm_is_opened_with_a_read_only_shm_in_either_format() {
        for format in [1, 2] {
            let live = Sidecars {
                wal: true,
                shm: true,
                ..database(format)
            };
            assert_eq!(
                planned(&live),
                OpenPlan::Open(Mode::ReadonlyShm),
                "{format}"
            );
        }
    }

    #[test]
    fn a_database_with_a_wal_and_no_shm_is_refused_in_either_format() {
        for format in [1, 2] {
            let cut = Sidecars {
                wal: true,
                ..database(format)
            };
            assert_eq!(
                planned(&cut),
                OpenPlan::Refuse(Refusal::WalWithoutShm),
                "{format}"
            );
        }
    }

    #[test]
    fn a_rollback_journal_database_with_no_journal_and_no_wal_is_opened_read_only() {
        assert_eq!(planned(&database(1)), OpenPlan::Open(Mode::ReadOnly));
        // A -shm with no -wal is nothing the open reads.
        let stray = Sidecars {
            shm: true,
            ..database(1)
        };
        assert_eq!(planned(&stray), OpenPlan::Open(Mode::ReadOnly));
    }

    #[test]
    fn a_journal_beside_the_database_is_refused_in_either_format() {
        for format in [1, 2] {
            let rolling = Sidecars {
                journal: true,
                ..database(format)
            };
            assert_eq!(planned(&rolling), OpenPlan::Refuse(Refusal::Journal));
        }
    }

    #[test]
    fn a_path_that_is_not_a_regular_file_is_refused() {
        for (kind, refusal) in [
            (Kind::Link, Refusal::Link),
            (Kind::Other, Refusal::NotRegular),
        ] {
            let not_a_file = Sidecars {
                kind,
                ..database(2)
            };
            assert_eq!(planned(&not_a_file), OpenPlan::Refuse(refusal));
        }
    }

    #[test]
    fn a_file_shorter_than_a_header_is_refused() {
        let short = Sidecars {
            len: 99,
            header: header(2, 2)[..99].to_vec(),
            ..database(2)
        };
        assert_eq!(
            planned(&short),
            OpenPlan::Refuse(Refusal::TooShort { len: 99 })
        );
        let empty = Sidecars {
            len: 0,
            header: Vec::new(),
            ..database(2)
        };
        assert_eq!(
            planned(&empty),
            OpenPlan::Refuse(Refusal::TooShort { len: 0 })
        );
    }

    #[test]
    fn a_file_without_the_header_string_is_refused() {
        let mut bytes = header(2, 2);
        bytes[0] = b'X';
        let other = Sidecars {
            header: bytes,
            ..database(2)
        };
        assert_eq!(planned(&other), OpenPlan::Refuse(Refusal::NotSqlite));
    }

    #[test]
    fn format_bytes_that_are_not_both_one_or_both_two_are_refused() {
        for (write, read) in [(1, 2), (2, 1), (0, 0), (3, 3), (2, 3)] {
            let odd = Sidecars {
                header: header(write, read),
                ..database(2)
            };
            assert_eq!(
                planned(&odd),
                OpenPlan::Refuse(Refusal::FormatBytes { write, read }),
                "{write} {read}"
            );
        }
    }

    #[test]
    fn a_refusal_says_what_to_do_where_the_harness_can_fix_it() {
        assert!(Refusal::Journal.to_string().contains("start the harness"));
        let cut = Refusal::WalWithoutShm.to_string();
        assert!(cut.contains("start the harness"), "{cut}");
        assert!(cut.contains("an earlier run of this command"), "{cut}");
    }

    #[test]
    fn an_immutable_read_is_unchanged_only_while_the_file_and_the_absent_wal_hold() {
        let before = database(2);
        assert!(unchanged(&before, &before.clone()));
        let grown = Sidecars {
            stamp: Stamp {
                size: 8192,
                ..before.stamp.clone()
            },
            ..before.clone()
        };
        let replaced = Sidecars {
            stamp: Stamp {
                inode: 3,
                ..before.stamp.clone()
            },
            ..before.clone()
        };
        let moved_on = Sidecars {
            stamp: Stamp {
                modified: Some(SystemTime::UNIX_EPOCH),
                ..before.stamp.clone()
            },
            ..before.clone()
        };
        let walled = Sidecars {
            wal: true,
            ..before.clone()
        };
        let linked = Sidecars {
            kind: Kind::Link,
            ..before.clone()
        };
        for after in [grown, replaced, moved_on, walled, linked] {
            assert!(!unchanged(&before, &after), "{after:?}");
        }
    }

    #[test]
    fn the_uri_is_file_the_path_and_the_parameters_of_the_mode() {
        assert_eq!(
            uri(
                b"/srv/h/.gemini/antigravity-cli/summaries.db",
                Mode::ReadOnly
            ),
            "file:/srv/h/.gemini/antigravity-cli/summaries.db?mode=ro"
        );
        assert_eq!(
            uri(b"/a/b.db", Mode::Immutable),
            "file:/a/b.db?mode=ro&immutable=1"
        );
        assert_eq!(
            uri(b"/a/b.db", Mode::ReadonlyShm),
            "file:/a/b.db?mode=ro&readonly_shm=1"
        );
    }

    #[test]
    fn a_byte_that_is_not_plain_is_percent_encoded() {
        assert_eq!(
            uri(b"/a?b#c%d e", Mode::ReadOnly),
            "file:/a%3Fb%23c%25d%20e?mode=ro"
        );
        assert_eq!(
            uri(b"/a&b=c;d+e", Mode::ReadOnly),
            "file:/a%26b%3Dc%3Bd%2Be?mode=ro"
        );
        // Bytes that are not UTF-8, and a UTF-8 character, are encoded byte by
        // byte.
        assert_eq!(
            uri(b"/a\xffb\xc3\xa9", Mode::ReadOnly),
            "file:/a%FFb%C3%A9?mode=ro"
        );
        assert_eq!(
            uri(b"/a-b.c_d~e/F9", Mode::ReadOnly),
            "file:/a-b.c_d~e/F9?mode=ro"
        );
    }

    #[test]
    fn a_path_that_starts_with_two_slashes_has_no_host() {
        assert_eq!(uri(b"//a/b", Mode::ReadOnly), "file:/%2Fa/b?mode=ro");
        assert_eq!(uri(b"/a//b", Mode::ReadOnly), "file:/a//b?mode=ro");
    }

    #[cfg(unix)]
    #[test]
    fn the_bytes_of_a_path_that_is_not_utf8_are_kept() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"/d/\xffx.db"));
        assert_eq!(path_bytes(path), b"/d/\xffx.db");
    }

    /// An in-memory database with the table, and these rows of
    /// `(conversation_id, parent_conversation_id)` as SQL literals. The columns
    /// have no type, so a value keeps the type it is written with.
    fn table(rows: &[(&str, &str)]) -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE conversation_summaries (conversation_id PRIMARY KEY, \
                 parent_conversation_id, title)",
            )
            .unwrap();
        for (conversation, parent) in rows {
            connection
                .execute_batch(&format!(
                    "INSERT INTO conversation_summaries VALUES ({conversation}, {parent}, 'ignored')"
                ))
                .unwrap();
        }
        connection
    }

    fn parent_of<'a>(parents: &'a Parents, conversation: &str) -> Option<&'a str> {
        parents.get(conversation).map(SessionId::as_str)
    }

    #[test]
    fn a_parent_is_kept_for_its_conversation() {
        let connection = table(&[("'c-child'", "'c-root'"), ("'c-root'", "''")]);
        let parents = read_from(&connection).unwrap();
        assert_eq!(parent_of(&parents, "c-child"), Some("c-root"));
        assert_eq!(parent_of(&parents, "c-root"), None);
        assert_eq!(parent_of(&parents, "c-unknown"), None);
        assert!(parents.problems.is_empty());
    }

    #[test]
    fn an_empty_parent_and_a_null_parent_mean_none_and_are_no_problem() {
        let connection = table(&[("'a'", "''"), ("'b'", "NULL"), ("'c'", "'a'")]);
        let parents = read_from(&connection).unwrap();
        assert_eq!(parent_of(&parents, "a"), None);
        assert_eq!(parent_of(&parents, "b"), None);
        assert_eq!(parent_of(&parents, "c"), Some("a"));
        assert!(parents.problems.is_empty());
    }

    #[test]
    fn a_parent_that_is_not_a_valid_identifier_is_a_problem_of_its_row_only() {
        let connection = table(&[("'bad'", "'x' || char(0) || 'y'"), ("'good'", "'p'")]);
        let parents = read_from(&connection).unwrap();
        assert_eq!(parent_of(&parents, "bad"), None);
        assert_eq!(parent_of(&parents, "good"), Some("p"));
        assert_eq!(parents.problems.len(), 1);
        let notice = parents.problems[0].notice("db");
        assert_eq!(notice.place, "db, conversation bad");
        assert!(
            notice.cause.contains("not a valid session identifier"),
            "{}",
            notice.cause
        );
    }

    #[test]
    fn a_value_that_is_not_text_is_a_problem_of_its_row_only() {
        let connection = table(&[
            ("'int-parent'", "7"),
            ("'blob-parent'", "x'0102'"),
            ("'real-parent'", "1.5"),
            ("5", "'p'"),
            ("x'00'", "'p'"),
            ("'fine'", "'p'"),
        ]);
        let parents = read_from(&connection).unwrap();
        assert_eq!(parent_of(&parents, "fine"), Some("p"));
        assert_eq!(parents.by_conversation.len(), 1);
        let places: Vec<String> = parents
            .problems
            .iter()
            .map(|problem| problem.notice("db").place)
            .collect();
        assert_eq!(
            places,
            [
                "db, conversation int-parent",
                "db, conversation blob-parent",
                "db, conversation real-parent",
                "db, row 4",
                "db, row 5",
            ]
        );
        assert!(
            parents.problems[0].cause.contains("Integer"),
            "{:?}",
            parents.problems[0]
        );
        assert!(parents.problems[1].cause.contains("Blob"));
    }

    #[test]
    fn a_null_conversation_is_a_problem_of_its_row() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE conversation_summaries (conversation_id, parent_conversation_id); \
                 INSERT INTO conversation_summaries VALUES (NULL, 'p')",
            )
            .unwrap();
        let parents = read_from(&connection).unwrap();
        assert_eq!(parents.problems.len(), 1);
        assert_eq!(parents.problems[0].notice("db").place, "db, row 1");
    }

    #[test]
    fn a_missing_table_is_an_error_naming_sqlite_s_cause() {
        let connection = Connection::open_in_memory().unwrap();
        let error = read_from(&connection).unwrap_err();
        assert!(matches!(error, SummariesError::Query(_)));
        let text = describe(&error);
        assert!(text.contains("conversation_summaries"), "{text}");
    }

    #[test]
    fn a_missing_column_is_an_error() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("CREATE TABLE conversation_summaries (conversation_id)")
            .unwrap();
        assert!(matches!(
            read_from(&connection),
            Err(SummariesError::Query(_))
        ));
    }
}
