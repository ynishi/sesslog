//! Antigravity CLI's full transcripts: where they are, what each one's session
//! and stream are, the placing of a line by its step, and the parent of each
//! conversation.
//!
//! The harness publishes no description of its files. The paths and the fields
//! used here (`brain/<conversation>/.system_generated/logs/transcript_full.jsonl`,
//! `step_index`, `created_at`, and the database `conversation_summaries.db` with
//! its table and columns) are what third-party tools that read them describe. They
//! were found so on an installation of version 1.6.4, checked by hand and by no
//! test, and nothing published promises them for another version. When one changes
//! the failure is of the kind the "Errors" section names, and never a silent loss.
//!
//! # Flow
//!
//! ```text
//! AntigravityDir::resolve(--dir, HOME)
//!   │
//!   ├─> walk (the only part of the transcripts that touches the disk)
//!   │     <dir>/brain/<conversation>   judged as the name [conversation] before its kind is asked
//!   │         not selected ──> not entered, its excludes recorded
//!   │         selected     ──> its includes kept with it
//!   │     <dir>/brain/<conversation>/.system_generated/logs/transcript_full.jsonl
//!   │         ──> session `<conversation>`, stream `transcript_full`
//!   │     a conversation with no full transcript ──> Notice
//!   │     a symbolic link ──> Notice      a name or a directory that fails ──> Skip
//!   │
//!   ├─> summaries::load(<dir>/conversation_summaries.db)   once, before the transcripts
//!   │     ──> the parent of each conversation, and Notices
//!   │
//!   └─> ordered by path ──> open (O_NOFOLLOW) ──> EntrySink::begin(Origin { group: None })
//!                              │                   ──> the conversation's includes recorded in Matches
//!                              └──> read_transcript(reader, session, parent, cap, sink)
//!                              │
//!                              └ CompleteLines ──> for each whole line n:
//!                                  place_line ──> step_index, created_at
//!                                    │
//!                                    ├ no step index ──> Skip, and the lines after it go on
//!                                    └ step s ──> (s, SHA-256 of the line) seen before? passed over
//!                                                 else Collected { raw = the line, slot `step:s`, seq s,
//!                                                   event time = its `created_at`, if read,
//!                                                   parent = the conversation's }
//!                                                  ──> EntrySink::send
//!                                                        └ TooLarge ──> Skip, and the lines after it go on
//! ```
//!
//! # Invariants
//!
//! - **No line is judged or changed.** The raw bytes of an entry are the line as
//!   it is, without its `\n`. A line that does not parse is not sent, since it
//!   cannot be placed, and it is a skip: that is the one judgement, and it is
//!   about where the line goes.
//! - **A name places a file, a step places a line.** The fields of an entry, the
//!   order of the conversations, the symbolic links and the skips are stated in
//!   full in the "Collect commands" section of the crate doc, and are not restated
//!   here. What this module adds is that the names are decided by pure functions
//!   over listed names (`conversation_identity`, `ordered`, `descend`, `holds`),
//!   so they are tested without a file system, and the placing of a line by a pure
//!   function (`place_line`).
//! - **The set of what was sent lives with one transcript.** The step and the
//!   SHA-256 of each line sent are kept while its transcript is read and dropped
//!   with it, so one batch never names one entry identifier twice.
//! - **The probe reads two fields.** The line is read with `serde_json` into a
//!   value of its top-level `step_index` and `created_at` and nothing else of it
//!   is used; the status, the type and the content are not read. Only a line that
//!   starts with `{` is read, because the reader of a struct would accept an
//!   array. A `created_at` that is there and not read, `null` included, is counted
//!   in `Report::unread_times`.
//! - **Complete lines only**, under the same number once a line is whole
//!   ([`CompleteLines`]).
//! - **The walk never follows a link.** A directory listing does not follow one,
//!   and a transcript is opened with `O_NOFOLLOW`, so a link that replaced a file
//!   since it was listed is a notice too.
//! - **One failure is not the run's.** A file or a directory that cannot be read
//!   is a skip, the lines sent before a read failure stay sent, and the run goes on
//!   to the next conversation. The summaries database failing is a notice and
//!   never stops a transcript. Only `brain` failing ends the run.
//! - **Judged by name before kind.** A conversation's selection name is
//!   `<conversation>`, its directory's name, one part. `children` takes a
//!   test of the name and asks the kind (`DirEntry::file_type`) only of the
//!   children it keeps, so a conversation the filter leaves out is passed over with
//!   no notice and no skip, whatever it is: a link, a directory that cannot be
//!   listed, a name that is not an identifier. What is below a conversation is not
//!   divided by the filter.
//! - **What is not selected is not entered.**
//! - **The collector only records.** Which patterns matched is decided by
//!   `Filter::judge`; the walk records a verdict's excludes when it leaves a
//!   conversation out, and its includes are recorded once the transcript is
//!   opened, so an include that selected a conversation with no full transcript,
//!   a link, or a file that cannot be opened matches nothing. The matches are in
//!   `Report::matched`.
//! - **A name that cannot be a session** (not UTF-8, or empty) cannot be selected:
//!   it is passed over when an include is given, and is the existing skip
//!   otherwise, since an exclude cannot match it either.
//! - **The summaries database is not divided by a filter.** It is read once and
//!   whole, as in a run with no filter, only the parents of the conversations read
//!   are used, and its notices are written as then.
//! - **No identity is changed.** What is read from a selected transcript is read
//!   as without a filter; no field of an entry depends on it.
//!
//! # Errors
//!
//! - **The filter leaves nothing** for an include: the run's summary and last line
//!   say it and the run exits `1`, which is for the frame; check the names with
//!   `--dry-run`. An exclude that left out nothing is a notice of the frame.
//! - **The harness's directory** has no `brain` directory, or it cannot be listed
//!   ([`CollectError::Dir`]): name the right directory with `--dir`. With no
//!   `--dir` and no `HOME` there is no default ([`CollectError::NoDir`]).
//! - **A skip** is something found and not sent; its place and cause are on
//!   standard error, and the run exits `1`. A conversation directory whose name is
//!   not UTF-8: rename or remove it. A directory or a file that cannot be read:
//!   fix its mode. A line over the cap the collector holds ([`MAX_LINE`]), or one
//!   no store can take: it cannot be sent, and the skip lasts, so every run exits
//!   `1` while the file holds the line. A line with no step index that is an
//!   integer an `i64` holds: the harness may have renamed the field, and every
//!   line is then a skip, so report it; or the line is not a step, and the skip
//!   lasts while the file holds it.
//! - **A notice** does not change the exit. A symbolic link is not followed; a
//!   transcript behind it is collected by naming its real directory with `--dir`.
//!   A conversation with no full transcript names what it has instead. The
//!   summaries database that is missing, refused or failed, and each row that
//!   could not be taken, are notices of [`summaries`], whose module doc says each
//!   cause and its fix.

mod summaries;

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use ring::digest;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use sesslog::domain::{Sequence, SessionId, SlotId, StreamId, Timestamp};

use super::filter::{Filter, Judged, Matches};
use super::lines::{CompleteLines, Line, MAX_LINE};
use super::time::rfc3339;
use super::{CollectError, Collected, EntrySink, Notice, Origin, Report, SinkError, Skip};

/// The directory of a harness that holds a directory for each conversation.
const BRAIN_DIR: &str = "brain";

/// The directory of a conversation that holds the harness's generated files.
const SYSTEM_DIR: &str = ".system_generated";

/// The directory of those that holds the transcripts.
const LOGS_DIR: &str = "logs";

/// The name of the full transcript.
const FULL_TRANSCRIPT: &str = "transcript_full.jsonl";

/// The name of the truncated copy of the full transcript, which is not read.
const TRUNCATED_TRANSCRIPT: &str = "transcript.jsonl";

/// The stream of a conversation's full transcript.
const STREAM: &str = "transcript_full";

/// The summaries database, in the harness's directory.
const SUMMARIES_DB: &str = "conversation_summaries.db";

/// The directory of the harness, in the home directory.
const HOME_RELATIVE: [&str; 2] = [".gemini", "antigravity-cli"];

/// The bytes a file is read in.
const READ_BUFFER: usize = 64 * 1024;

/// The directory of the harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct AntigravityDir(PathBuf);

impl AntigravityDir {
    /// The directory, decided here and nowhere else: `--dir`; else
    /// `.gemini/antigravity-cli` in `$HOME`. The harness reads no variable to
    /// move it, so neither does the collector.
    ///
    /// # Errors
    ///
    /// [`CollectError::NoDir`] when neither is there.
    pub(in crate::cli) fn resolve(
        flag: Option<PathBuf>,
        home: Option<OsString>,
    ) -> Result<Self, CollectError> {
        if let Some(dir) = flag {
            return Ok(Self(dir));
        }
        if let Some(home) = home.filter(|home| !home.is_empty()) {
            let mut dir = PathBuf::from(home);
            dir.extend(HOME_RELATIVE);
            return Ok(Self(dir));
        }
        Err(CollectError::NoDir)
    }

    /// The directory the conversations' directories are in.
    fn brain(&self) -> PathBuf {
        self.0.join(BRAIN_DIR)
    }

    /// The summaries database.
    fn summaries(&self) -> PathBuf {
        self.0.join(SUMMARIES_DB)
    }
}

/// Why a conversation's name cannot be an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum NameError {
    /// The name is not UTF-8.
    #[error("the name is not UTF-8, so it cannot be an identifier")]
    NotUtf8,
    /// The name makes an empty identifier.
    #[error("the name makes an empty identifier")]
    Empty,
}

/// The session and the stream a conversation's name says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    session: SessionId,
    stream: StreamId,
}

/// The identity of the transcript of the conversation a directory is named for:
/// the session is the name, the stream is `transcript_full`.
fn conversation_identity(directory_name: &OsStr) -> Result<Identity, NameError> {
    let session = directory_name.to_str().ok_or(NameError::NotUtf8)?;
    Ok(Identity {
        session: SessionId::from_harness(session).map_err(|_| NameError::Empty)?,
        stream: StreamId::from_harness(STREAM).map_err(|_| NameError::Empty)?,
    })
}

/// A conversation whose full transcript is to be read.
#[derive(Debug)]
struct Conversation {
    /// The conversation's directory, which orders the conversations.
    path: PathBuf,
    /// The full transcript.
    transcript: PathBuf,
    identity: Identity,
    /// The positions of the includes that selected it, recorded once its
    /// transcript is opened.
    includes: Vec<usize>,
}

/// The conversations in the order they are read: by the path of their directory,
/// a component at a time.
fn ordered(mut found: Vec<Conversation>) -> Vec<Conversation> {
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// What a directory's child is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

/// A child of a directory.
#[derive(Debug, PartialEq, Eq)]
struct Child {
    name: OsString,
    path: PathBuf,
    kind: Kind,
}

/// The children of a directory whose name `keep` selects, each with what `keep`
/// answered, in the order of their names.
///
/// The name is judged before the kind is looked at: `file_type` is asked only of
/// the children kept, so one that is dropped is passed over whatever it is. An
/// error reading the next name of the listing still fails it.
fn children<T>(
    dir: &Path,
    mut keep: impl FnMut(&OsStr) -> Option<T>,
) -> io::Result<Vec<(Child, T)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(selected) = keep(&name) else {
            continue;
        };
        let file_type = entry.file_type()?;
        let kind = if file_type.is_symlink() {
            Kind::Symlink
        } else if file_type.is_dir() {
            Kind::Dir
        } else if file_type.is_file() {
            Kind::File
        } else {
            Kind::Other
        };
        found.push((
            Child {
                name,
                path: entry.path(),
                kind,
            },
            selected,
        ));
    }
    found.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    Ok(found)
}

/// Every child of a directory: what is below a conversation is not divided by
/// the filter.
fn all_children(dir: &Path) -> io::Result<Vec<Child>> {
    Ok(children(dir, |_| Some(()))?
        .into_iter()
        .map(|(child, ())| child)
        .collect())
}

/// The includes that selected a child of `brain` as a conversation, or none when
/// it is not selected.
///
/// Its name is judged as `[conversation]`; one not selected records its
/// excludes. A name that cannot be a session (not UTF-8, or empty) cannot be
/// selected by an include: it is passed over when one is given, and kept for the
/// existing skip otherwise.
fn conversation_selection(
    filter: &Filter,
    matches: &mut Matches,
    name: &OsStr,
) -> Option<Vec<usize>> {
    let Some(text) = name.to_str().filter(|text| !text.is_empty()) else {
        return (!filter.has_include()).then(Vec::new);
    };
    let verdict = filter.judge(&[text], Judged::Name);
    if verdict.selected() {
        Some(verdict.includes)
    } else {
        matches.record_excludes(&verdict.excludes);
        None
    }
}

/// What a listing has under a name where a directory is looked for.
#[derive(Debug, PartialEq, Eq)]
enum Descent<'a> {
    /// A directory.
    Dir(&'a Child),
    /// A symbolic link, which is not followed.
    Link(&'a Child),
    /// Nothing, or something that is not a directory.
    Absent,
}

/// The child of a listing named `name`, as a directory to go into.
fn descend<'a>(listing: &'a [Child], name: &str) -> Descent<'a> {
    match listing.iter().find(|child| child.name == name) {
        Some(child) => match child.kind {
            Kind::Dir => Descent::Dir(child),
            Kind::Symlink => Descent::Link(child),
            Kind::File | Kind::Other => Descent::Absent,
        },
        None => Descent::Absent,
    }
}

/// What the `logs` directory of a conversation holds.
#[derive(Debug, PartialEq, Eq)]
enum Holds<'a> {
    /// The full transcript, a regular file.
    Full(&'a Child),
    /// The full transcript is a symbolic link, which is not followed.
    Link(&'a Child),
    /// A truncated transcript and no full one.
    TruncatedOnly,
    /// Neither.
    Nothing,
}

/// What a listing of the `logs` directory holds.
fn holds(listing: &[Child]) -> Holds<'_> {
    let full = listing.iter().find(|child| child.name == FULL_TRANSCRIPT);
    match full.map(|child| (child, child.kind)) {
        Some((child, Kind::File)) => Holds::Full(child),
        Some((child, Kind::Symlink)) => Holds::Link(child),
        Some((_, Kind::Dir | Kind::Other)) | None => {
            if listing
                .iter()
                .any(|child| child.name == TRUNCATED_TRANSCRIPT)
            {
                Holds::TruncatedOnly
            } else {
                Holds::Nothing
            }
        }
    }
}

/// Reports a symbolic link that was not followed.
fn not_followed(sink: &mut dyn EntrySink, path: &Path) -> Result<(), CollectError> {
    sink.notice(Notice {
        place: path.display().to_string(),
        cause: "a symbolic link is not followed, so what it leads to is not read".to_owned(),
    })
}

/// Reports something that could not be read, as a skip.
fn unreadable(
    sink: &mut dyn EntrySink,
    path: &Path,
    what: &str,
    error: &io::Error,
) -> Result<(), CollectError> {
    sink.skip(Skip {
        place: path.display().to_string(),
        cause: format!("the {what} could not be read: {error}"),
    })
}

/// Reports a name that cannot be an identifier, as a skip.
fn refused(sink: &mut dyn EntrySink, path: &Path, error: NameError) -> Result<(), CollectError> {
    sink.skip(Skip {
        place: path.display().to_string(),
        cause: error.to_string(),
    })
}

/// Reports a conversation with no full transcript, as a notice.
fn no_full_transcript(
    sink: &mut dyn EntrySink,
    path: &Path,
    truncated_only: bool,
) -> Result<(), CollectError> {
    let instead = if truncated_only {
        "only the truncated transcript is there, which is not read"
    } else {
        "no transcript is there"
    };
    sink.notice(Notice {
        place: path.display().to_string(),
        cause: format!(
            "the conversation has no full transcript ({SYSTEM_DIR}/{LOGS_DIR}/{FULL_TRANSCRIPT}): \
             {instead}, so nothing of it is read"
        ),
    })
}

/// What going into a directory of a conversation found.
enum Inside {
    /// The directory's children.
    Listing(Vec<Child>),
    /// There is no such directory.
    Missing,
    /// It is a link or cannot be listed, and that is reported.
    Reported,
}

/// Goes into the directory of a listing named `name`.
fn enter(listing: &[Child], name: &str, sink: &mut dyn EntrySink) -> Result<Inside, CollectError> {
    match descend(listing, name) {
        Descent::Absent => Ok(Inside::Missing),
        Descent::Link(child) => {
            not_followed(sink, &child.path)?;
            Ok(Inside::Reported)
        }
        Descent::Dir(child) => match all_children(&child.path) {
            Ok(inner) => Ok(Inside::Listing(inner)),
            Err(error) => {
                unreadable(sink, &child.path, "directory", &error)?;
                Ok(Inside::Reported)
            }
        },
    }
}

/// Finds the full transcripts below `brain`.
///
/// A missing or unlistable `brain` fails; whatever else cannot be read is a skip,
/// a symbolic link a notice, and a conversation with no full transcript a notice.
///
/// A conversation whose name the filter does not select is not entered, and
/// nothing is said of it, whatever it is.
fn walk(
    brain: &Path,
    filter: &Filter,
    matches: &mut Matches,
    sink: &mut dyn EntrySink,
) -> Result<Vec<Conversation>, CollectError> {
    let listing =
        children(brain, |name| conversation_selection(filter, matches, name)).map_err(|cause| {
            CollectError::Dir {
                path: brain.to_path_buf(),
                cause,
            }
        })?;
    let mut found = Vec::new();
    for (child, includes) in listing {
        match child.kind {
            Kind::Symlink => not_followed(sink, &child.path)?,
            Kind::Dir => walk_conversation(&child, includes, sink, &mut found)?,
            Kind::File | Kind::Other => {}
        }
    }
    Ok(found)
}

/// The full transcript of a conversation's directory, if it has one.
fn walk_conversation(
    conversation: &Child,
    includes: Vec<usize>,
    sink: &mut dyn EntrySink,
    found: &mut Vec<Conversation>,
) -> Result<(), CollectError> {
    let identity = match conversation_identity(&conversation.name) {
        Ok(identity) => identity,
        Err(error) => return refused(sink, &conversation.path, error),
    };
    let top = match all_children(&conversation.path) {
        Ok(top) => top,
        Err(error) => return unreadable(sink, &conversation.path, "directory", &error),
    };
    let logs = match enter(&top, SYSTEM_DIR, sink)? {
        Inside::Listing(system) => enter(&system, LOGS_DIR, sink)?,
        missing_or_reported => missing_or_reported,
    };
    let listing = match logs {
        Inside::Listing(listing) => listing,
        Inside::Missing => Vec::new(),
        Inside::Reported => return Ok(()),
    };
    match holds(&listing) {
        Holds::Full(file) => found.push(Conversation {
            path: conversation.path.clone(),
            transcript: file.path.clone(),
            identity,
            includes,
        }),
        Holds::Link(file) => not_followed(sink, &file.path)?,
        Holds::TruncatedOnly => no_full_transcript(sink, &conversation.path, true)?,
        Holds::Nothing => no_full_transcript(sink, &conversation.path, false)?,
    }
    Ok(())
}

/// Opens a transcript without following a link, so one that replaced the file
/// since it was listed is not read.
#[cfg(unix)]
fn open_transcript(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Opens a transcript. The commands refuse to run off Unix, so this only lets
/// the code build there.
#[cfg(not(unix))]
fn open_transcript(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Whether the open of a transcript failed because the name is a link:
/// `ELOOP` on Linux and macOS, `EMLINK` on FreeBSD.
#[cfg(unix)]
fn is_link(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(code) if code == libc::ELOOP || code == libc::EMLINK)
}

#[cfg(not(unix))]
fn is_link(_error: &io::Error) -> bool {
    false
}

/// Reads the parents, then every full transcript of the conversations the
/// filter selects, below the directory, into the sink.
///
/// The summaries database is read once and whole, as in a run with no filter, and
/// its notices are written as then: they are about the database, which a filter
/// does not divide. The report holds the patterns that matched: the excludes when
/// the walk left a conversation out, the includes of a conversation once its
/// transcript is opened.
///
/// # Errors
///
/// [`CollectError::Dir`] when `brain` cannot be listed, and whatever the sink
/// ends the run with.
pub(in crate::cli) fn collect(
    dir: &AntigravityDir,
    filter: &Filter,
    sink: &mut dyn EntrySink,
) -> Result<Report, CollectError> {
    let mut matches = Matches::default();
    let conversations = ordered(walk(&dir.brain(), filter, &mut matches, sink)?);
    let summaries::Loaded { parents, notices } = summaries::load(&dir.summaries());
    for notice in notices {
        sink.notice(notice)?;
    }
    let mut report = Report::default();
    for conversation in conversations {
        let file = match open_transcript(&conversation.transcript) {
            Ok(file) => file,
            Err(error) if is_link(&error) => {
                // A link took the place of the file since it was listed.
                not_followed(sink, &conversation.transcript)?;
                continue;
            }
            Err(error) => {
                unreadable(sink, &conversation.transcript, "file", &error)?;
                continue;
            }
        };
        sink.begin(&Origin { group: None })?;
        matches.record_includes(&conversation.includes);
        let identity = &conversation.identity;
        let read = read_transcript(
            BufReader::with_capacity(READ_BUFFER, file),
            &identity.session,
            parents.get(identity.session.as_str()),
            MAX_LINE,
            sink,
        )?;
        report.read += 1;
        report.unread_times += read.unread_times;
    }
    report.matched = matches;
    Ok(report)
}

/// What reading one file found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FileReport {
    /// The lines sent whose `created_at` was there and not read.
    unread_times: u64,
}

/// The `created_at` of a line, as far as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventTime {
    /// The line has no top-level `created_at`.
    Absent,
    /// The `created_at` is a string that is a time.
    Read(Timestamp),
    /// The `created_at` is there and was not read.
    Unread,
}

/// Where a line goes: its step, and its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placement {
    /// The line's `step_index`, which is its slot and its sequence.
    step: i64,
    event_time: EventTime,
}

/// A line read for its `step_index` alone, whatever the value is; every other
/// field, `created_at` too, is passed over.
#[derive(Deserialize)]
struct StepProbe {
    #[serde(default, deserialize_with = "present")]
    step_index: Option<Value>,
}

/// A line read for its `created_at` alone, whatever the value is.
#[derive(Deserialize)]
struct TimeProbe {
    #[serde(default, deserialize_with = "present")]
    created_at: Option<Value>,
}

/// A value that is there, `null` too: a plain `Option` would read `null` as
/// absent.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// Where a line goes, or none when it cannot be placed: it is not a JSON object,
/// or has no top-level `step_index`, or that is not an integer an `i64` holds (a
/// string, a number written with a fraction or an exponent, `-0`, which
/// `serde_json` reads as a float, a number past the `i64`); a fraction is never
/// rounded to a step. Only a JSON object is read at all, since the format of a
/// struct would accept an array.
///
/// A line that is not UTF-8 is not JSON, and is checked as a whole first:
/// `serde_json` reading bytes checks the UTF-8 only of the values it keeps, so
/// without the check such a byte would place the line or not by which field holds
/// it. The step and the time are read in two passes for the same reason: a string
/// that `serde_json` passes over unchecked (an escaped lone surrogate) fails it
/// when it keeps the value, so `created_at` is passed over while the line is
/// placed, and read alone after; when that read fails, the time is unread and the
/// line stays placed. A `step_index` named twice is refused by `serde_json`, so
/// the line is not placed; a `created_at` named twice is a time not read.
fn place_line(line: &[u8]) -> Option<Placement> {
    if line.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(_) => return None,
    };
    let probe: StepProbe = match serde_json::from_str(text) {
        Ok(probe) => probe,
        Err(_) => return None,
    };
    let step = match probe.step_index? {
        Value::Number(number) => number.as_i64()?,
        _ => return None,
    };
    let event_time = match serde_json::from_str::<TimeProbe>(text) {
        Ok(TimeProbe { created_at: None }) => EventTime::Absent,
        Ok(TimeProbe {
            created_at: Some(Value::String(time)),
        }) => match rfc3339(&time) {
            Some(time) => EventTime::Read(time),
            None => EventTime::Unread,
        },
        Ok(TimeProbe {
            created_at: Some(_),
        })
        | Err(_) => EventTime::Unread,
    };
    Some(Placement { step, event_time })
}

/// Where a line is, as a place for a report.
fn line_place(session: &SessionId, stream: &StreamId, number: i64) -> String {
    format!(
        "session {}, stream {}, line {number} (counted from 0)",
        session.as_str(),
        stream.as_str()
    )
}

/// The SHA-256 of a line.
fn fingerprint(line: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, line).as_ref().to_vec()
}

/// Reads the complete lines of one transcript into the sink, each as an entry of
/// the conversation's session in its step's slot, holding at most `cap` bytes of
/// a line.
///
/// A line with no step index, a line that is too long to hold, and a line the sink
/// answers [`SinkError::TooLarge`] to, are skips; the lines after it go on. A line
/// with the same step and the same bytes as one already sent is not sent again. A
/// read failure is a skip too, and ends this file only.
///
/// # Errors
///
/// What ends the run: a fatal answer of the sink, and a report that could not be
/// written.
fn read_transcript<R: BufRead>(
    reader: R,
    session: &SessionId,
    parent: Option<&SessionId>,
    cap: usize,
    sink: &mut dyn EntrySink,
) -> Result<FileReport, CollectError> {
    let stream = StreamId::from_harness(STREAM).map_err(CollectError::Entry)?;
    let mut report = FileReport::default();
    let mut sent: HashSet<(i64, Vec<u8>)> = HashSet::new();
    for item in CompleteLines::new(reader, cap) {
        match item {
            Ok(Line::Whole { number, bytes }) => {
                let Some(placement) = place_line(&bytes) else {
                    sink.skip(Skip {
                        place: line_place(session, &stream, number),
                        cause: "the line has no step_index that is an integer an i64 holds, so \
                                it cannot be placed in a slot"
                            .to_owned(),
                    })?;
                    continue;
                };
                let key = (placement.step, fingerprint(&bytes));
                if sent.contains(&key) {
                    continue;
                }
                let (event_time, unread) = match placement.event_time {
                    EventTime::Absent => (None, false),
                    EventTime::Read(time) => (Some(time), false),
                    EventTime::Unread => (None, true),
                };
                let slot = format!("step:{}", placement.step);
                let entry = Collected {
                    session: session.clone(),
                    stream: stream.clone(),
                    slot: SlotId::from_harness(&slot).map_err(CollectError::Entry)?,
                    seq: Sequence::new(placement.step),
                    raw: bytes,
                    event_time,
                    parent_session: parent.cloned(),
                    source_version: None,
                    source_updated_at: None,
                    profile: None,
                    workspace_hint: None,
                };
                match sink.send(entry) {
                    Ok(()) => {
                        sent.insert(key);
                        if unread {
                            report.unread_times += 1;
                        }
                    }
                    Err(SinkError::TooLarge) => sink.skip(Skip {
                        place: format!(
                            "session {}, stream {}, slot {slot}",
                            session.as_str(),
                            stream.as_str()
                        ),
                        cause: "the entry is larger than any store can take".to_owned(),
                    })?,
                    Err(SinkError::Fatal(error)) => return Err(error),
                }
            }
            Ok(Line::TooLong { number }) => sink.skip(Skip {
                place: line_place(session, &stream, number),
                cause: format!("the line is longer than the {cap} bytes the collector holds"),
            })?,
            Err(error) => {
                sink.skip(Skip {
                    place: format!("session {}, stream {}", session.as_str(), stream.as_str()),
                    cause: format!(
                        "reading the file failed: {error}; the lines before it were sent"
                    ),
                })?;
                break;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::super::fixtures::Fixture;
    use super::*;

    fn dir_of(flag: Option<&str>, home: Option<&str>) -> Result<PathBuf, CollectError> {
        AntigravityDir::resolve(flag.map(PathBuf::from), home.map(OsString::from)).map(|dir| dir.0)
    }

    #[test]
    fn the_directory_is_the_flag_then_the_harness_s_place_in_the_home() {
        assert_eq!(
            dir_of(Some("flag-dir"), Some("home-dir")).unwrap(),
            PathBuf::from("flag-dir")
        );
        assert_eq!(
            dir_of(None, Some("home-dir")).unwrap(),
            Path::new("home-dir")
                .join(".gemini")
                .join("antigravity-cli")
        );
        for home in [None, Some("")] {
            assert!(
                matches!(dir_of(None, home), Err(CollectError::NoDir)),
                "{home:?}"
            );
        }
    }

    #[test]
    fn the_brain_and_the_database_are_in_the_directory() {
        let dir = AntigravityDir(PathBuf::from("d"));
        assert_eq!(dir.brain(), Path::new("d").join("brain"));
        assert_eq!(
            dir.summaries(),
            Path::new("d").join("conversation_summaries.db")
        );
    }

    fn conversation(path: &str) -> Conversation {
        Conversation {
            path: PathBuf::from(path),
            transcript: PathBuf::from(path).join("t.jsonl"),
            identity: conversation_identity(OsStr::new("any")).unwrap(),
            includes: Vec::new(),
        }
    }

    #[test]
    fn the_conversations_are_taken_in_the_order_of_their_paths() {
        let found = vec![
            conversation("brain/c-2"),
            conversation("brain/b"),
            conversation("brain/c"),
            conversation("brain/a"),
        ];
        let paths: Vec<PathBuf> = ordered(found).into_iter().map(|c| c.path).collect();
        // A component at a time, so `c` is before `c-2`.
        assert_eq!(
            paths,
            ["brain/a", "brain/b", "brain/c", "brain/c-2"].map(PathBuf::from)
        );
    }

    #[test]
    fn a_conversation_is_the_session_of_its_directory_s_name() {
        let id = conversation_identity(OsStr::new("0f8fad5b-d9cb-469f-a165-70867728950e")).unwrap();
        assert_eq!(id.session.as_str(), "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert_eq!(id.stream.as_str(), "transcript_full");
    }

    #[test]
    fn a_name_that_makes_an_empty_identifier_is_refused() {
        assert_eq!(conversation_identity(OsStr::new("")), Err(NameError::Empty));
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(b"conv-\xff".to_vec());
        assert_eq!(conversation_identity(&bad), Err(NameError::NotUtf8));
    }

    fn child(name: &str, kind: Kind) -> Child {
        Child {
            name: OsString::from(name),
            path: Path::new("brain/c/.system_generated/logs").join(name),
            kind,
        }
    }

    #[test]
    fn a_listing_with_the_full_transcript_holds_it() {
        let listing = [
            child("chunk_0.jsonl", Kind::File),
            child("transcript.jsonl", Kind::File),
            child("transcript_full.jsonl", Kind::File),
        ];
        assert_eq!(holds(&listing), Holds::Full(&listing[2]));
        let alone = [child("transcript_full.jsonl", Kind::File)];
        assert_eq!(holds(&alone), Holds::Full(&alone[0]));
    }

    #[test]
    fn a_listing_with_only_the_truncated_transcript_says_so() {
        let listing = [
            child("chunk_0.jsonl", Kind::File),
            child("transcript.jsonl", Kind::File),
        ];
        assert_eq!(holds(&listing), Holds::TruncatedOnly);
    }

    #[test]
    fn a_listing_with_no_transcript_holds_nothing() {
        assert_eq!(holds(&[]), Holds::Nothing);
        let listing = [child("chunk_0.jsonl", Kind::File), child("x", Kind::Dir)];
        assert_eq!(holds(&listing), Holds::Nothing);
    }

    #[test]
    fn a_full_transcript_that_is_a_link_is_not_followed_and_one_that_is_not_a_file_is_none() {
        let linked = [
            child("transcript.jsonl", Kind::File),
            child("transcript_full.jsonl", Kind::Symlink),
        ];
        assert_eq!(holds(&linked), Holds::Link(&linked[1]));
        let dir = [child("transcript_full.jsonl", Kind::Dir)];
        assert_eq!(holds(&dir), Holds::Nothing);
        let dir_beside = [
            child("transcript.jsonl", Kind::File),
            child("transcript_full.jsonl", Kind::Other),
        ];
        assert_eq!(holds(&dir_beside), Holds::TruncatedOnly);
    }

    #[test]
    fn a_directory_is_entered_by_name_and_a_link_or_a_file_is_not() {
        let listing = [
            child(".system_generated", Kind::Dir),
            child("linked", Kind::Symlink),
            child("plain", Kind::File),
        ];
        assert_eq!(
            descend(&listing, ".system_generated"),
            Descent::Dir(&listing[0])
        );
        assert_eq!(descend(&listing, "linked"), Descent::Link(&listing[1]));
        assert_eq!(descend(&listing, "plain"), Descent::Absent);
        assert_eq!(descend(&listing, "absent"), Descent::Absent);
    }

    fn placed(line: &str) -> Option<i64> {
        place_line(line.as_bytes()).map(|placement| placement.step)
    }

    #[test]
    fn a_line_is_placed_by_its_top_level_step_index() {
        assert_eq!(placed(r#"{"step_index":0,"status":"DONE"}"#), Some(0));
        assert_eq!(placed(r#"{"status":"RUNNING","step_index":17}"#), Some(17));
        assert_eq!(placed(r#"{"step_index":-3}"#), Some(-3));
        assert_eq!(
            placed(r#"{"step_index":9223372036854775807}"#),
            Some(i64::MAX)
        );
        assert_eq!(placed("  \t{\"step_index\":4}"), Some(4));
        assert_eq!(placed(r#"{"step_index":5,"other":1,"other":2}"#), Some(5));
        // An escaped lone surrogate in a field passed over does not unplace it.
        assert_eq!(placed(r#"{"step_index":6,"content":"\ud800"}"#), Some(6));
    }

    #[test]
    fn a_line_with_no_step_index_that_is_an_integer_cannot_be_placed() {
        for line in [
            r#"{"type":"user"}"#,
            "{}",
            r#"{"step_index":"7"}"#,
            r#"{"step_index":1.5}"#,
            r#"{"step_index":2.0}"#,
            r#"{"step_index":1e0}"#,
            r#"{"step_index":1E2}"#,
            // `serde_json` reads `-0` as a float.
            r#"{"step_index":-0}"#,
            r#"{"step_index":1,"step_index":1}"#,
            r#"{"step_index":9223372036854775808}"#,
            r#"{"step_index":-9223372036854775809}"#,
            r#"{"step_index":null}"#,
            r#"{"step_index":true}"#,
            r#"{"step_index":[1]}"#,
            r#"{"step_index":{"a":1}}"#,
            r#"{"step":{"step_index":3}}"#,
            r#"{"step_index":"#,
            r#"{"step_index":3} trailing"#,
            "[]",
            "[3]",
            "3",
            r#""step_index""#,
            "not json at all",
            "",
        ] {
            assert_eq!(placed(line), None, "{line:?}");
        }
        // Bytes that are not UTF-8 are not JSON, wherever they are.
        assert_eq!(place_line(b"{\"step_index\":1,\"a\":\"\xff\"}"), None);
        assert_eq!(
            place_line(b"{\"step_index\":1,\"created_at\":\"\xff\"}"),
            None
        );
        assert_eq!(place_line(b"{\"step_index\":1}\xff"), None);
    }

    fn time_of(line: &str) -> EventTime {
        place_line(line.as_bytes()).unwrap().event_time
    }

    fn at(micros: i64) -> EventTime {
        EventTime::Read(Timestamp::from_unix_micros(micros).unwrap())
    }

    #[test]
    fn the_time_of_a_line_is_its_top_level_created_at() {
        assert_eq!(
            time_of(r#"{"step_index":1,"created_at":"2026-01-02T03:04:05Z"}"#),
            at(1_767_323_045_000_000)
        );
        assert_eq!(
            time_of(r#"{"created_at":"2026-01-02T03:04:05.678Z","step_index":1}"#),
            at(1_767_323_045_678_000)
        );
    }

    #[test]
    fn a_line_with_no_created_at_has_no_time_and_is_not_unread() {
        assert_eq!(time_of(r#"{"step_index":1}"#), EventTime::Absent);
        assert_eq!(
            time_of(r#"{"step_index":1,"step":{"created_at":"2026-01-02T03:04:05Z"}}"#),
            EventTime::Absent
        );
    }

    #[test]
    fn a_created_at_that_is_there_and_not_read_is_unread() {
        for value in ["123", "null", "true", "\"\"", "\"yesterday\"", "[]", "{}"] {
            let line = format!(r#"{{"step_index":1,"created_at":{value}}}"#);
            assert_eq!(time_of(&line), EventTime::Unread, "{line}");
        }
        // A `created_at` that fails its own read leaves the line placed.
        for line in [
            r#"{"step_index":1,"created_at":"\ud800"}"#,
            r#"{"step_index":1,"created_at":"2026-01-02T03:04:05Z","created_at":"2026-01-02T03:04:05Z"}"#,
        ] {
            assert_eq!(time_of(line), EventTime::Unread, "{line}");
        }
    }

    /// A sink that records what it is given and answers `TooLarge` to the
    /// entries of some steps.
    #[derive(Default)]
    struct Recorder {
        too_large: Vec<i64>,
        sent: Vec<Collected>,
        skips: Vec<Skip>,
        notices: Vec<Notice>,
    }

    impl EntrySink for Recorder {
        fn send(&mut self, entry: Collected) -> Result<(), SinkError> {
            if self.too_large.contains(&entry.seq.get()) {
                return Err(SinkError::TooLarge);
            }
            self.sent.push(entry);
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

    fn session() -> SessionId {
        SessionId::new("conv-1").unwrap()
    }

    fn parent() -> SessionId {
        SessionId::new("conv-0").unwrap()
    }

    fn read_into(
        recorder: &mut Recorder,
        parent: Option<&SessionId>,
        input: &[u8],
        cap: usize,
    ) -> FileReport {
        read_transcript(input, &session(), parent, cap, recorder).unwrap()
    }

    const RUNNING: &str =
        r#"{"step_index":2,"created_at":"2026-01-02T03:04:05Z","status":"RUNNING"}"#;
    const DONE: &str = r#"{"step_index":2,"created_at":"2026-01-02T03:04:05Z","status":"DONE"}"#;

    #[test]
    fn a_step_running_then_done_is_two_entries_in_one_slot_in_file_order() {
        let mut recorder = Recorder::default();
        let input = format!("{{\"step_index\":1}}\n{RUNNING}\n{{\"step_index\":3}}\n{DONE}\n");
        let report = read_into(&mut recorder, None, input.as_bytes(), 1_000);
        assert_eq!(report, FileReport::default());
        assert!(recorder.skips.is_empty() && recorder.notices.is_empty());
        let sent: Vec<_> = recorder
            .sent
            .iter()
            .map(|entry| {
                (
                    entry.session.as_str(),
                    entry.stream.as_str(),
                    entry.slot.as_str(),
                    entry.seq.get(),
                    entry.raw.as_slice(),
                    entry.event_time.map(Timestamp::unix_micros),
                )
            })
            .collect();
        assert_eq!(
            sent,
            vec![
                (
                    "conv-1",
                    "transcript_full",
                    "step:1",
                    1,
                    &b"{\"step_index\":1}"[..],
                    None
                ),
                (
                    "conv-1",
                    "transcript_full",
                    "step:2",
                    2,
                    RUNNING.as_bytes(),
                    Some(1_767_323_045_000_000)
                ),
                (
                    "conv-1",
                    "transcript_full",
                    "step:3",
                    3,
                    &b"{\"step_index\":3}"[..],
                    None
                ),
                (
                    "conv-1",
                    "transcript_full",
                    "step:2",
                    2,
                    DONE.as_bytes(),
                    Some(1_767_323_045_000_000)
                ),
            ]
        );
        let other = &recorder.sent[0];
        assert!(other.source_version.is_none() && other.source_updated_at.is_none());
        assert!(other.profile.is_none() && other.workspace_hint.is_none());
    }

    #[test]
    fn a_second_line_with_the_same_step_and_bytes_is_not_sent() {
        let mut recorder = Recorder::default();
        let input = format!("{RUNNING}\n{RUNNING}\n{DONE}\n{DONE}\n{RUNNING}\n");
        let report = read_into(&mut recorder, None, input.as_bytes(), 1_000);
        assert_eq!(report, FileReport::default());
        let raws: Vec<&[u8]> = recorder.sent.iter().map(|e| e.raw.as_slice()).collect();
        // Each state once, in the order it first appeared; the older state
        // written again after the newer is the entry already sent.
        assert_eq!(raws, [RUNNING.as_bytes(), DONE.as_bytes()]);
        assert!(recorder.skips.is_empty());
    }

    #[test]
    fn the_same_bytes_in_two_steps_are_two_entries() {
        let mut recorder = Recorder::default();
        let one = r#"{"step_index":1,"type":"x"}"#;
        let two = r#"{"step_index":2,"type":"x"}"#;
        read_into(
            &mut recorder,
            None,
            format!("{one}\n{two}\n").as_bytes(),
            1_000,
        );
        assert_eq!(recorder.sent.len(), 2);
    }

    #[test]
    fn a_line_with_no_step_index_is_a_skip_and_the_next_line_is_sent() {
        let mut recorder = Recorder::default();
        let input = b"{\"step_index\":0}\n{\"type\":\"x\"}\nnot json\n{\"step_index\":3}\n";
        read_into(&mut recorder, None, input, 1_000);
        let steps: Vec<i64> = recorder.sent.iter().map(|e| e.seq.get()).collect();
        assert_eq!(steps, [0, 3]);
        assert_eq!(recorder.skips.len(), 2);
        assert!(
            recorder.skips[0].place.contains("conv-1")
                && recorder.skips[0].place.contains("line 1 "),
            "{:?}",
            recorder.skips[0]
        );
        assert!(recorder.skips[1].place.contains("line 2 "));
    }

    #[test]
    fn the_parent_is_on_every_entry_and_none_is_none() {
        let input = b"{\"step_index\":0}\n{\"step_index\":1}\n";
        let mut with = Recorder::default();
        read_into(&mut with, Some(&parent()), input, 1_000);
        assert_eq!(with.sent.len(), 2);
        assert!(with.sent.iter().all(|e| e.parent_session == Some(parent())));
        let mut without = Recorder::default();
        read_into(&mut without, None, input, 1_000);
        assert!(without.sent.iter().all(|e| e.parent_session.is_none()));
    }

    #[test]
    fn the_lines_whose_time_was_there_and_not_read_are_counted_once_sent() {
        let mut recorder = Recorder::default();
        let input: &[u8] = b"{\"step_index\":0,\"created_at\":1}\n\
            {\"step_index\":1,\"created_at\":\"2026-01-02T03:04:05Z\"}\n\
            {\"step_index\":2}\n\
            {\"step_index\":3,\"created_at\":null}\n\
            {\"step_index\":3,\"created_at\":null}\n\
            {\"created_at\":7}\n";
        let report = read_into(&mut recorder, None, input, 1_000);
        // The repeat is not sent and so not counted; the line with no step is
        // a skip and not counted.
        assert_eq!(recorder.sent.len(), 4);
        assert_eq!(report.unread_times, 2);
        assert!(recorder.sent[0].event_time.is_none());
        assert!(recorder.sent[1].event_time.is_some());
    }

    #[test]
    fn a_line_no_store_can_take_is_a_skip_and_the_lines_after_it_are_sent() {
        let mut recorder = Recorder {
            too_large: vec![1],
            ..Recorder::default()
        };
        let input = b"{\"step_index\":0}\n{\"step_index\":1}\n{\"step_index\":2}\n";
        read_into(&mut recorder, None, input, 1_000);
        let steps: Vec<i64> = recorder.sent.iter().map(|e| e.seq.get()).collect();
        assert_eq!(steps, [0, 2]);
        assert_eq!(recorder.skips.len(), 1);
        assert!(recorder.skips[0].place.contains("step:1"));
    }

    #[test]
    fn a_line_over_the_cap_is_a_skip_and_the_next_number_is_unchanged() {
        let mut recorder = Recorder::default();
        read_into(
            &mut recorder,
            None,
            b"{\"step_index\":0}\n{\"step_index\":1,\"pad\":\"abcdefghijklmnop\"}\n{\"step_index\":2}\n",
            20,
        );
        let steps: Vec<i64> = recorder.sent.iter().map(|e| e.seq.get()).collect();
        assert_eq!(steps, [0, 2]);
        assert_eq!(recorder.skips.len(), 1);
        assert!(recorder.skips[0].place.contains("line 1 "));
    }

    /// A reader that gives its bytes, then fails.
    struct Failing(io::Cursor<Vec<u8>>);

    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(io::Error::other("the disk went away")),
                n => Ok(n),
            }
        }
    }

    #[test]
    fn a_read_failure_is_a_skip_and_the_lines_before_it_stay_sent() {
        let mut recorder = Recorder::default();
        let bytes = b"{\"step_index\":0}\n{\"step_index\":1}\nhal".to_vec();
        let reader = BufReader::new(Failing(io::Cursor::new(bytes)));
        read_transcript(reader, &session(), None, 1_000, &mut recorder).unwrap();
        assert_eq!(recorder.sent.len(), 2);
        assert_eq!(recorder.skips.len(), 1);
    }

    #[test]
    fn a_transcript_with_repeats_never_names_one_entry_twice_to_the_store() {
        let input = format!("{RUNNING}\n{RUNNING}\n{DONE}\n{DONE}\n");
        let fixture = Fixture::new();
        let (report, counts, _) = fixture.with_sender(|sink| {
            read_transcript(input.as_bytes(), &session(), Some(&parent()), 1_000, sink)
        });
        assert_eq!(report, FileReport::default());
        // Two entries sent, both stored: no `RepeatedInBatch` to count.
        assert_eq!(
            (
                counts.entries,
                counts.stored,
                counts.already_stored,
                counts.skipped
            ),
            (2, 2, 0, 0)
        );
        assert_eq!(fixture.held(), 2);
    }
}
