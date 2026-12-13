//! Claude Code's transcripts: where they are, what each file's session and
//! stream are, and each line of one as an entry.
//!
//! The collector reads the layout the harness's public documentation gives: in
//! the log directory, a directory for each project, and in it one file
//! `<session>.jsonl` for the main transcript of a session and, for the
//! subagents of that session, one file `<session>/subagents/agent-<id>.jsonl`
//! each. Each line of a file is one entry.
//!
//! A session's selection name is `<project>/<session>`: the project
//! directory's name, then the session the transcript's names give, which the
//! subagents' transcripts of `<session>/subagents/` share with their directory.
//! The collector takes a [`Filter`] of `--include` and `--exclude` patterns and
//! only reads what its verdicts select.
//!
//! # Flow
//!
//! ```text
//! ClaudeCodeDir::resolve(--dir, CLAUDE_CONFIG_DIR, HOME)
//!   │
//!   └─> walk (the only part that touches the disk)
//!         <dir>/<project>
//!           judged as the group [project] by its name, before its kind is asked
//!             verdict None ──> not listed, its excludes recorded
//!             not UTF-8    ──> passed over with an include, walked as every other without
//!         <dir>/<project>/<session>.jsonl                      ──> session, stream `main`
//!         <dir>/<project>/<session>/subagents/agent-<id>.jsonl ──> session, stream `subagent:<id>`
//!           the name without `.jsonl` (a session directory: the name) judged as
//!           [project, session], before its kind is asked
//!             not selected ──> not opened, not entered, its excludes recorded
//!             selected     ──> its includes kept with each transcript of the session
//!         a symbolic link ──> Notice      a name or a directory that fails ──> Skip
//!   │
//!   └─> ordered by path ──> File::open ──> EntrySink::begin(Origin { group: the project's text })
//!                              │            ──> the transcript's includes recorded in Matches
//!                              └──> read_transcript(reader, session, stream, cap, sink)
//!                              │
//!                              └ CompleteLines ──> for each whole line n:
//!                                  Collected { raw = the line, slot `line:n`, seq n,
//!                                              event time = its `timestamp`, if read }
//!                                  ──> EntrySink::send
//!                                        └ TooLarge ──> Skip, and the lines after it go on
//! ```
//!
//! # Invariants
//!
//! - **No line is judged or changed.** The raw bytes of an entry are the line as
//!   it is, without its `\n`. A line that does not parse is sent.
//! - **A name places a line, a line does not.** The fields of an entry, the
//!   directory's order, the symbolic links and the skips are stated in full in
//!   the "Collect commands" section of the crate doc, and are not restated here.
//!   What this module adds is that the names are decided by pure functions
//!   (`main_file`, `subagent_file`), so a name is tested without a file system.
//! - **The probe reads one field.** The line is read with `serde_json` into a
//!   value of its top-level `timestamp` and nothing else of it is used: the
//!   source version, the working directory and the session identifier a line may
//!   hold are not taken, since the format is the harness's own. Only a line that
//!   starts with `{` is read, because the reader of a struct would accept an
//!   array. A `timestamp` that is there and not read, `null` included, is counted
//!   in `Report::unread_times`, so a change in the harness's form shows in the
//!   summary and not as lines with no time; the raw bytes keep the value for a
//!   reader.
//! - **Complete lines only**, under the same number once a line is whole
//!   ([`CompleteLines`]).
//! - **The walk never follows a link.** A directory listing does not follow one,
//!   and a transcript is opened with `O_NOFOLLOW`, so a link that replaced a
//!   file since it was listed is a notice too.
//! - **One failure is not the run's.** A file or a directory that cannot be read
//!   is a skip, the lines sent before a read failure stay sent, and the run goes
//!   on to the next file. Only the log directory failing ends the run.
//! - **Another layout is read by the same names.** A file `<project>/agent-<id>.jsonl`
//!   is, by the rule for a main transcript, the stream `main` of a session named
//!   `agent-<id>`.
//! - **Judged by name before kind.** `children` takes a test of the name and asks
//!   the kind (`DirEntry::file_type`) only of the children it keeps, so a child the
//!   filter leaves out is passed over with no notice and no skip, whatever it is: a
//!   link, a directory that cannot be listed, a name that is not an identifier. An
//!   error reading the next name of a listing still fails it.
//! - **What is not selected is not opened.** A project whose verdict is `None` is
//!   not listed, a transcript not selected is not opened, a session directory not
//!   selected is not entered.
//! - **The collector only records.** Which patterns matched is decided by
//!   `Filter::judge`; the walk records a verdict's excludes when it leaves the
//!   group or name out, and a transcript's includes once it is opened, so an
//!   include that selected only a link or a file that cannot be opened matches
//!   nothing. The matches are in `Report::matched`.
//! - **A name that cannot be a session** (not UTF-8, or empty) cannot be selected:
//!   it is passed over when an include is given, and is the existing skip
//!   otherwise, since an exclude cannot match it either. A project directory that
//!   is not UTF-8 has a group no pattern matches, so with no include it is walked
//!   and its sessions are not judged, and with an include it is passed over; its
//!   group in [`Origin`] is [`part_text`] of the name.
//! - **No identity is changed.** What is read from a selected transcript is read
//!   as without a filter; no field of an entry depends on it.
//!
//! # Errors
//!
//! - **The filter leaves nothing** for an include: the run's summary and last
//!   line say it and the run exits `1`, which is for the frame; check the names
//!   with `--dry-run`. An exclude that left out nothing is a notice of the frame.
//! - **The log directory** does not exist or cannot be listed
//!   ([`CollectError::Dir`]): name the right one with `--dir`, or set
//!   `CLAUDE_CONFIG_DIR`. With neither and no `HOME` there is no default
//!   ([`CollectError::NoDir`]).
//! - **A skip** is something found and not sent; its place and cause are on
//!   standard error, and the run exits `1`. A name that is not UTF-8, or that
//!   makes an empty identifier (`agent-.jsonl`): rename or remove the file. A
//!   project directory, a session directory or a file that cannot be read: fix
//!   its mode. A line over the cap the collector holds ([`MAX_LINE`]), or one no
//!   store can take: it cannot be sent, and the skip lasts, so every run exits
//!   `1` while the file holds the line.
//! - **A notice** is a symbolic link not followed. A transcript behind it is
//!   collected by naming its real directory with `--dir`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};
use serde_json::Value;
use sesslog::crypto::{RawSessionId, RawStreamId, SlotId};
use sesslog::domain::{Sequence, Timestamp};

use super::filter::{Filter, Judged, Matches, part_text};
use super::lines::{CompleteLines, Line, MAX_LINE};
use super::time::rfc3339;
use super::{CollectError, Collected, EntrySink, Notice, Origin, Report, SinkError, Skip};

/// The stream of a session's main transcript.
const MAIN_STREAM: &str = "main";

/// The start of the stream of a subagent's transcript, then the agent's
/// identifier.
const SUBAGENT_STREAM: &str = "subagent:";

/// The start of the name of a subagent's file, then the agent's identifier.
const AGENT_PREFIX: &str = "agent-";

/// The directory of a session that holds its subagents' files.
const SUBAGENTS_DIR: &str = "subagents";

/// The extension of a transcript.
const EXTENSION: &str = "jsonl";

/// The bytes a file is read in.
const READ_BUFFER: usize = 64 * 1024;

/// The directory the project directories are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct ClaudeCodeDir(PathBuf);

impl ClaudeCodeDir {
    /// The directory, decided here and nowhere else: `--dir`; else
    /// `$CLAUDE_CONFIG_DIR/projects` when the variable is set and not empty;
    /// else `projects` in the directory `.claude` of `$HOME`. It is the
    /// harness's own default and the variable that moves it.
    ///
    /// # Errors
    ///
    /// [`CollectError::NoDir`] when none of them is there.
    pub(in crate::cli) fn resolve(
        flag: Option<PathBuf>,
        claude_config_dir: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<Self, CollectError> {
        if let Some(dir) = flag {
            return Ok(Self(dir));
        }
        if let Some(var) = claude_config_dir.filter(|var| !var.is_empty()) {
            return Ok(Self(PathBuf::from(var).join("projects")));
        }
        if let Some(home) = home.filter(|home| !home.is_empty()) {
            return Ok(Self(PathBuf::from(home).join(".claude").join("projects")));
        }
        Err(CollectError::NoDir)
    }

    /// The directory.
    fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Why a file's or a directory's name cannot be an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum NameError {
    /// The name is not UTF-8.
    #[error("the name is not UTF-8, so it cannot be an identifier")]
    NotUtf8,
    /// The name makes an empty identifier.
    #[error("the name makes an empty identifier")]
    Empty,
}

/// The session and the stream a file's names say.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    session: RawSessionId,
    stream: RawStreamId,
}

impl Identity {
    fn new(session: &str, stream: &str) -> Result<Self, NameError> {
        Ok(Self {
            session: RawSessionId::new(session.to_owned()).map_err(|_| NameError::Empty)?,
            stream: RawStreamId::new(stream.to_owned()).map_err(|_| NameError::Empty)?,
        })
    }
}

/// The name of a file without its `.jsonl`, or none when it is not a
/// transcript's name.
fn stem_of(file_name: &OsStr) -> Option<&OsStr> {
    let path = Path::new(file_name);
    if path.extension() == Some(OsStr::new(EXTENSION)) {
        path.file_stem()
    } else {
        None
    }
}

/// A name as text.
fn text_of(name: &OsStr) -> Result<&str, NameError> {
    name.to_str().ok_or(NameError::NotUtf8)
}

/// What a file of a project directory is: none when its name is not a
/// transcript's, else the session of that name and the stream `main`.
fn main_file(file_name: &OsStr) -> Option<Result<Identity, NameError>> {
    let stem = stem_of(file_name)?;
    Some(text_of(stem).and_then(|session| Identity::new(session, MAIN_STREAM)))
}

/// What a file of the `subagents` directory of `session_dir` is: none when its
/// name is not `agent-<id>.jsonl`, else the session `session_dir` names and the
/// stream `subagent:<id>`.
fn subagent_file(session_dir: &OsStr, file_name: &OsStr) -> Option<Result<Identity, NameError>> {
    let stem = stem_of(file_name)?;
    // The prefix is looked for in the bytes, so that a name that is not text is
    // still told from one that is not an agent's file.
    if !stem.as_encoded_bytes().starts_with(AGENT_PREFIX.as_bytes()) {
        return None;
    }
    Some(text_of(stem).and_then(|stem| {
        let agent = stem.strip_prefix(AGENT_PREFIX).ok_or(NameError::Empty)?;
        if agent.is_empty() {
            return Err(NameError::Empty);
        }
        let session = text_of(session_dir)?;
        Identity::new(session, &format!("{SUBAGENT_STREAM}{agent}"))
    }))
}

/// A file to read, with the session and stream its names say.
#[derive(Debug)]
struct Transcript {
    path: PathBuf,
    identity: Identity,
    /// The positions of the includes that selected its session, recorded once
    /// the file is opened.
    includes: Vec<usize>,
    /// The text of its project directory's name, for [`Origin`].
    group: String,
}

/// The transcripts in the order they are read: by path, a component at a time.
fn ordered(mut found: Vec<Transcript>) -> Vec<Transcript> {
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

/// Whether a project directory is listed. It is judged as a group of one part;
/// one the filter leaves out records the excludes that did it. A name that is
/// not UTF-8 has a group no pattern matches: it is walked when no include is
/// given and passed over otherwise.
fn project_selected(filter: &Filter, matches: &mut Matches, name: &OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return !filter.has_include();
    };
    let verdict = filter.judge(&[text], Judged::Group);
    if verdict.selected() {
        true
    } else {
        matches.record_excludes(&verdict.excludes);
        false
    }
}

/// The includes that selected a child of a project directory as a session, or
/// none when it is not selected.
///
/// The candidate is the name without `.jsonl` when it ends so, else the name
/// itself (a session directory), judged as `[project, session]`; one not
/// selected records its excludes. A name that cannot be a session (not UTF-8, or
/// empty), and any name below a project that is not UTF-8, cannot be selected by
/// an include: it is passed over when one is given, and kept for the existing
/// skip otherwise.
fn session_selection(
    filter: &Filter,
    matches: &mut Matches,
    project: Option<&str>,
    name: &OsStr,
) -> Option<Vec<usize>> {
    let candidate = name
        .to_str()
        .map(|text| text.strip_suffix(".jsonl").unwrap_or(text))
        .filter(|candidate| !candidate.is_empty());
    let (Some(project), Some(session)) = (project, candidate) else {
        return (!filter.has_include()).then(Vec::new);
    };
    let verdict = filter.judge(&[project, session], Judged::Name);
    if verdict.selected() {
        Some(verdict.includes)
    } else {
        matches.record_excludes(&verdict.excludes);
        None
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

/// Finds the transcripts below the log directory.
///
/// A missing or unlistable log directory fails; whatever else cannot be read
/// is a skip, and a symbolic link a notice.
fn walk(
    root: &Path,
    filter: &Filter,
    matches: &mut Matches,
    sink: &mut dyn EntrySink,
) -> Result<Vec<Transcript>, CollectError> {
    let projects = children(root, |name| {
        project_selected(filter, matches, name).then_some(())
    })
    .map_err(|cause| CollectError::Dir {
        path: root.to_path_buf(),
        cause,
    })?;
    let mut found = Vec::new();
    for (project, ()) in projects {
        match project.kind {
            Kind::Symlink => not_followed(sink, &project.path)?,
            Kind::Dir => walk_project(&project, filter, matches, sink, &mut found)?,
            Kind::File | Kind::Other => {}
        }
    }
    Ok(found)
}

/// The main transcripts of a project directory, and the sessions' directories.
fn walk_project(
    project: &Child,
    filter: &Filter,
    matches: &mut Matches,
    sink: &mut dyn EntrySink,
    found: &mut Vec<Transcript>,
) -> Result<(), CollectError> {
    let project_name = project.name.to_str();
    let group = part_text(&project.name);
    let entries = match children(&project.path, |name| {
        session_selection(filter, matches, project_name, name)
    }) {
        Ok(entries) => entries,
        Err(error) => return unreadable(sink, &project.path, "directory", &error),
    };
    for (entry, includes) in entries {
        match entry.kind {
            Kind::Symlink => not_followed(sink, &entry.path)?,
            Kind::File => match main_file(&entry.name) {
                Some(Ok(identity)) => found.push(Transcript {
                    path: entry.path,
                    identity,
                    includes,
                    group: group.clone(),
                }),
                Some(Err(error)) => refused(sink, &entry.path, error)?,
                None => {}
            },
            Kind::Dir => walk_session(&entry, &group, &includes, sink, found)?,
            Kind::Other => {}
        }
    }
    Ok(())
}

/// The `subagents` directory of a session's directory, if it has one.
fn walk_session(
    session: &Child,
    group: &str,
    includes: &[usize],
    sink: &mut dyn EntrySink,
    found: &mut Vec<Transcript>,
) -> Result<(), CollectError> {
    let inner = match children(&session.path, |name| {
        (name == OsStr::new(SUBAGENTS_DIR)).then_some(())
    }) {
        Ok(inner) => inner,
        Err(error) => return unreadable(sink, &session.path, "directory", &error),
    };
    for (child, ()) in inner {
        match child.kind {
            Kind::Dir => walk_subagents(session, &child, group, includes, sink, found)?,
            Kind::Symlink => not_followed(sink, &child.path)?,
            Kind::File | Kind::Other => {}
        }
    }
    Ok(())
}

/// The subagents' transcripts of a session, which are selected with it.
fn walk_subagents(
    session: &Child,
    subagents: &Child,
    group: &str,
    includes: &[usize],
    sink: &mut dyn EntrySink,
    found: &mut Vec<Transcript>,
) -> Result<(), CollectError> {
    let files = match children(&subagents.path, |_| Some(())) {
        Ok(files) => files,
        Err(error) => return unreadable(sink, &subagents.path, "directory", &error),
    };
    for (file, ()) in files {
        let named = subagent_file(&session.name, &file.name);
        match (file.kind, named) {
            (Kind::Symlink, Some(_)) => not_followed(sink, &file.path)?,
            (Kind::File, Some(Ok(identity))) => found.push(Transcript {
                path: file.path,
                identity,
                includes: includes.to_vec(),
                group: group.to_owned(),
            }),
            (Kind::File, Some(Err(error))) => refused(sink, &file.path, error)?,
            _ => {}
        }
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

/// Reads every transcript of the sessions the filter selects, below the
/// directory, into the sink.
///
/// The report holds the patterns that matched: the excludes when the walk left
/// something out, the includes of each transcript once it is opened.
///
/// # Errors
///
/// [`CollectError::Dir`] when the log directory cannot be listed, and whatever
/// the sink ends the run with.
pub(in crate::cli) fn collect(
    dir: &ClaudeCodeDir,
    filter: &Filter,
    sink: &mut dyn EntrySink,
) -> Result<Report, CollectError> {
    let mut matches = Matches::default();
    let transcripts = ordered(walk(dir.as_path(), filter, &mut matches, sink)?);
    let mut report = Report::default();
    for transcript in transcripts {
        let file = match open_transcript(&transcript.path) {
            Ok(file) => file,
            Err(error) if is_link(&error) => {
                // A link took the place of the file since it was listed.
                not_followed(sink, &transcript.path)?;
                continue;
            }
            Err(error) => {
                unreadable(sink, &transcript.path, "file", &error)?;
                continue;
            }
        };
        sink.begin(&Origin {
            group: Some(&transcript.group),
        })?;
        matches.record_includes(&transcript.includes);
        let read = read_transcript(
            BufReader::with_capacity(READ_BUFFER, file),
            &transcript.identity.session,
            &transcript.identity.stream,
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
    /// The lines sent whose `timestamp` was there and not read.
    unread_times: u64,
}

/// The `timestamp` of a line, as far as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventTime {
    /// The line is not a JSON object, or has no top-level `timestamp`.
    Absent,
    /// The `timestamp` is a string that is a time.
    Read(Timestamp),
    /// The `timestamp` is there and was not read.
    Unread,
}

/// A line read for its `timestamp` alone, whatever the value is.
#[derive(Deserialize)]
struct Probe {
    #[serde(default, deserialize_with = "present")]
    timestamp: Option<Value>,
}

/// A value that is there, `null` too: a plain `Option` would read `null` as
/// absent.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// The event time of a line. Only a JSON object has one: a line that starts
/// with anything else is not read at all, since the format of a struct would
/// accept an array.
fn read_event_time(line: &[u8]) -> EventTime {
    if line.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return EventTime::Absent;
    }
    let probe: Probe = match serde_json::from_slice(line) {
        Ok(probe) => probe,
        Err(_) => return EventTime::Absent,
    };
    match probe.timestamp {
        None => EventTime::Absent,
        Some(Value::String(text)) => match rfc3339(&text) {
            Some(time) => EventTime::Read(time),
            None => EventTime::Unread,
        },
        Some(_) => EventTime::Unread,
    }
}

/// Where a line is, as a place for a report.
fn place(session: &RawSessionId, stream: &RawStreamId, number: i64) -> String {
    format!(
        "session {}, stream {}, slot line:{number}",
        session.as_str(),
        stream.as_str()
    )
}

/// Reads the complete lines of one file into the sink, each as an entry of the
/// session and stream, holding at most `cap` bytes of a line.
///
/// A line that is too long to hold, and a line the sink answers
/// [`SinkError::TooLarge`] to, are skips; the lines after it go on. A read
/// failure is a skip too, and ends this file only.
///
/// # Errors
///
/// What ends the run: a fatal answer of the sink, and a report that could not be
/// written.
fn read_transcript<R: BufRead>(
    reader: R,
    session: &RawSessionId,
    stream: &RawStreamId,
    cap: usize,
    sink: &mut dyn EntrySink,
) -> Result<FileReport, CollectError> {
    let mut report = FileReport::default();
    for item in CompleteLines::new(reader, cap) {
        match item {
            Ok(Line::Whole { number, bytes }) => {
                let (event_time, unread) = match read_event_time(&bytes) {
                    EventTime::Absent => (None, false),
                    EventTime::Read(time) => (Some(time), false),
                    EventTime::Unread => (None, true),
                };
                let entry = Collected {
                    session: session.clone(),
                    stream: stream.clone(),
                    slot: SlotId::new(format!("line:{number}")).map_err(CollectError::Seal)?,
                    seq: Sequence::new(number),
                    raw: bytes,
                    event_time,
                    parent_session: None,
                    source_version: None,
                    source_updated_at: None,
                    profile: None,
                    workspace_hint: None,
                };
                match sink.send(entry) {
                    Ok(()) => {
                        if unread {
                            report.unread_times += 1;
                        }
                    }
                    Err(SinkError::TooLarge) => sink.skip(Skip {
                        place: place(session, stream, number),
                        cause: "the entry is larger than any store can take".to_owned(),
                    })?,
                    Err(SinkError::Fatal(error)) => return Err(error),
                }
            }
            Ok(Line::TooLong { number }) => sink.skip(Skip {
                place: place(session, stream, number),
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

    fn pair(identity: &Identity) -> (&str, &str) {
        (identity.session.as_str(), identity.stream.as_str())
    }

    fn dir_of(
        flag: Option<&str>,
        var: Option<&str>,
        home: Option<&str>,
    ) -> Result<PathBuf, CollectError> {
        ClaudeCodeDir::resolve(
            flag.map(PathBuf::from),
            var.map(OsString::from),
            home.map(OsString::from),
        )
        .map(|dir| dir.as_path().to_path_buf())
    }

    #[test]
    fn the_directory_is_the_flag_then_the_variable_then_the_home() {
        assert_eq!(
            dir_of(Some("flag-dir"), Some("config-dir"), Some("home-dir")).unwrap(),
            PathBuf::from("flag-dir")
        );
        assert_eq!(
            dir_of(None, Some("config-dir"), Some("home-dir")).unwrap(),
            Path::new("config-dir").join("projects")
        );
        assert_eq!(
            dir_of(None, None, Some("home-dir")).unwrap(),
            Path::new("home-dir").join(".claude").join("projects")
        );
        // An empty variable is as good as none.
        assert_eq!(
            dir_of(None, Some(""), Some("home-dir")).unwrap(),
            Path::new("home-dir").join(".claude").join("projects")
        );
        for (var, home) in [
            (None, None),
            (Some(""), None),
            (None, Some("")),
            (Some(""), Some("")),
        ] {
            assert!(
                matches!(dir_of(None, var, home), Err(CollectError::NoDir)),
                "{var:?} {home:?}"
            );
        }
    }

    fn transcript(path: &str) -> Transcript {
        Transcript {
            path: PathBuf::from(path),
            identity: main_file(OsStr::new("any.jsonl")).unwrap().unwrap(),
            includes: Vec::new(),
            group: String::new(),
        }
    }

    #[test]
    fn the_sources_are_taken_in_the_order_of_their_paths() {
        let found = vec![
            transcript("projects/p2/b.jsonl"),
            transcript("projects/p1/b.jsonl"),
            transcript("projects/p1/a/subagents/agent-1.jsonl"),
            transcript("projects/p1/a.jsonl"),
            transcript("projects/p1/a/subagents/agent-0.jsonl"),
        ];
        let paths: Vec<PathBuf> = ordered(found).into_iter().map(|t| t.path).collect();
        // A component at a time: `a` is before `a.jsonl`, so a session's
        // subagents come before its main transcript.
        assert_eq!(
            paths,
            [
                "projects/p1/a/subagents/agent-0.jsonl",
                "projects/p1/a/subagents/agent-1.jsonl",
                "projects/p1/a.jsonl",
                "projects/p1/b.jsonl",
                "projects/p2/b.jsonl",
            ]
            .map(PathBuf::from)
        );
    }

    #[test]
    fn a_main_file_is_the_stream_main_of_the_session_of_its_name() {
        let id = main_file(OsStr::new("0f8fad5b.jsonl")).unwrap().unwrap();
        assert_eq!(pair(&id), ("0f8fad5b", "main"));
        let id = main_file(OsStr::new("a.b.jsonl")).unwrap().unwrap();
        assert_eq!(pair(&id), ("a.b", "main"));
    }

    #[test]
    fn a_flat_agent_file_is_read_as_a_main_file() {
        let id = main_file(OsStr::new("agent-7.jsonl")).unwrap().unwrap();
        assert_eq!(pair(&id), ("agent-7", "main"));
    }

    #[test]
    fn a_subagent_file_is_a_stream_of_the_session_of_its_directory() {
        let id = subagent_file(OsStr::new("0f8fad5b"), OsStr::new("agent-a1b2.jsonl"))
            .unwrap()
            .unwrap();
        assert_eq!(pair(&id), ("0f8fad5b", "subagent:a1b2"));
    }

    #[test]
    fn a_name_that_is_not_a_transcripts_is_not_read() {
        for name in ["notes.txt", "a.jsonl.bak", "jsonl", ".jsonl", "a.JSONL", ""] {
            assert!(main_file(OsStr::new(name)).is_none(), "{name:?}");
        }
        for name in ["other.jsonl", "agent-a.txt", "agent-a", "xagent-a.jsonl"] {
            assert!(
                subagent_file(OsStr::new("s"), OsStr::new(name)).is_none(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn a_name_that_makes_an_empty_identifier_is_refused() {
        let named = subagent_file(OsStr::new("s"), OsStr::new("agent-.jsonl")).unwrap();
        assert_eq!(named, Err(NameError::Empty));
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(b"bad-\xff.jsonl".to_vec());
        assert_eq!(main_file(&bad), Some(Err(NameError::NotUtf8)));
        let bad_agent = OsString::from_vec(b"agent-\xff.jsonl".to_vec());
        assert_eq!(
            subagent_file(OsStr::new("s"), &bad_agent),
            Some(Err(NameError::NotUtf8))
        );
        let bad_session = OsString::from_vec(b"s\xff".to_vec());
        assert_eq!(
            subagent_file(&bad_session, OsStr::new("agent-a.jsonl")),
            Some(Err(NameError::NotUtf8))
        );
        // A name that is not text and not a transcript's is not read, and not
        // refused either.
        let other = OsString::from_vec(b"bad-\xff.txt".to_vec());
        assert_eq!(main_file(&other), None);
    }

    fn time_micros(line: &str) -> EventTime {
        read_event_time(line.as_bytes())
    }

    fn at(micros: i64) -> EventTime {
        EventTime::Read(Timestamp::from_unix_micros(micros).unwrap())
    }

    #[test]
    fn the_time_of_a_line_is_its_top_level_timestamp() {
        assert_eq!(
            time_micros(r#"{"type":"user","timestamp":"2026-01-02T03:04:05.678Z","n":1}"#),
            at(1_767_323_045_678_000)
        );
        assert_eq!(
            time_micros(r#"{"timestamp":"2026-01-02T12:04:05+09:00"}"#),
            at(1_767_323_045_000_000)
        );
        assert_eq!(
            time_micros("  \t{\"timestamp\":\"2026-01-02T03:04:05Z\"}"),
            at(1_767_323_045_000_000)
        );
    }

    #[test]
    fn a_line_with_no_timestamp_or_no_object_has_none_and_is_not_unread() {
        for line in [
            r#"{"type":"summary","n":1}"#,
            "{}",
            "",
            "[]",
            "not json at all",
            r#"["2026-01-02T03:04:05Z"]"#,
            r#""2026-01-02T03:04:05Z""#,
            r#"{"timestamp":"#,
            r#"{"timestamp":"2026-01-02T03:04:05Z"} trailing"#,
            r#"{"message":{"timestamp":"2026-01-02T03:04:05Z"}}"#,
        ] {
            assert_eq!(time_micros(line), EventTime::Absent, "{line:?}");
        }
        assert_eq!(read_event_time(b"{\"a\":\"\xff\"}"), EventTime::Absent);
    }

    #[test]
    fn a_timestamp_that_is_there_and_not_read_is_unread() {
        for line in [
            r#"{"timestamp":123}"#,
            r#"{"timestamp":null}"#,
            r#"{"timestamp":true}"#,
            r#"{"timestamp":{"a":1}}"#,
            r#"{"timestamp":["2026-01-02T03:04:05Z"]}"#,
            r#"{"timestamp":""}"#,
            r#"{"timestamp":"yesterday"}"#,
            r#"{"timestamp":"2026-01-02"}"#,
            r#"{"n":1,"timestamp":1767323045}"#,
        ] {
            assert_eq!(time_micros(line), EventTime::Unread, "{line:?}");
        }
    }

    /// A sink that records what it is given and answers `TooLarge` to the
    /// entries of some numbers.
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

    fn ids() -> (RawSessionId, RawStreamId) {
        (
            RawSessionId::new("s1".to_owned()).unwrap(),
            RawStreamId::new("subagent:a1".to_owned()).unwrap(),
        )
    }

    fn read_into(recorder: &mut Recorder, input: &[u8], cap: usize) -> FileReport {
        let (session, stream) = ids();
        read_transcript(input, &session, &stream, cap, recorder).unwrap()
    }

    #[test]
    fn each_whole_line_is_an_entry_placed_by_its_number() {
        let mut recorder = Recorder::default();
        let input =
            b"{\"n\":0}\n\n{\"timestamp\":\"2026-01-02T03:04:05.678Z\"}\r\nlast, with no break";
        let report = read_into(&mut recorder, input, 1_000);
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
                ("s1", "subagent:a1", "line:0", 0, &b"{\"n\":0}"[..], None),
                ("s1", "subagent:a1", "line:1", 1, &b""[..], None),
                (
                    "s1",
                    "subagent:a1",
                    "line:2",
                    2,
                    &b"{\"timestamp\":\"2026-01-02T03:04:05.678Z\"}\r"[..],
                    // The `\r` is part of the line, and the line is still
                    // JSON, so its time is read.
                    Some(1_767_323_045_678_000)
                ),
            ]
        );
        let other = &recorder.sent[0];
        assert!(other.parent_session.is_none());
        assert!(other.source_version.is_none() && other.source_updated_at.is_none());
        assert!(other.profile.is_none() && other.workspace_hint.is_none());
    }

    #[test]
    fn a_line_no_store_can_take_is_a_skip_and_the_lines_after_it_are_sent() {
        let mut recorder = Recorder {
            too_large: vec![1],
            ..Recorder::default()
        };
        let report = read_into(&mut recorder, b"{\"n\":0}\n{\"n\":1}\n{\"n\":2}\n", 1_000);
        assert_eq!(report.unread_times, 0);
        let numbers: Vec<i64> = recorder.sent.iter().map(|e| e.seq.get()).collect();
        assert_eq!(numbers, [0, 2]);
        assert_eq!(recorder.skips.len(), 1);
        assert!(
            recorder.skips[0].place.contains("line:1"),
            "{:?}",
            recorder.skips[0]
        );
    }

    #[test]
    fn a_line_over_the_cap_is_a_skip_and_the_next_number_is_unchanged() {
        let mut recorder = Recorder::default();
        read_into(&mut recorder, b"ab\nabcdefghij\ncd\n", 5);
        let numbers: Vec<i64> = recorder.sent.iter().map(|e| e.seq.get()).collect();
        assert_eq!(numbers, [0, 2]);
        assert_eq!(recorder.skips.len(), 1);
        assert!(recorder.skips[0].place.contains("line:1"));
    }

    #[test]
    fn the_lines_whose_time_was_there_and_not_read_are_counted() {
        let mut recorder = Recorder::default();
        let input: &[u8] =
            b"{\"timestamp\":1}\n{\"timestamp\":\"2026-01-02T03:04:05Z\"}\n{\"x\":1}\n\
                             not json\n{\"timestamp\":null}\n";
        let report = read_into(&mut recorder, input, 1_000);
        assert_eq!(recorder.sent.len(), 5);
        assert_eq!(report.unread_times, 2);
        // Their entries are sent as they are, with no time.
        assert!(recorder.sent[0].event_time.is_none());
        assert!(recorder.sent[1].event_time.is_some());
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
        let (session, stream) = ids();
        let bytes = b"{\"n\":0}\n{\"n\":1}\nhal".to_vec();
        let reader = BufReader::new(Failing(io::Cursor::new(bytes)));
        read_transcript(reader, &session, &stream, 1_000, &mut recorder).unwrap();
        assert_eq!(recorder.sent.len(), 2);
        assert_eq!(recorder.skips.len(), 1);
    }

    /// Bytes from a fixed generator (xorshift64) that do not compress, with no
    /// line feed in them.
    fn incompressible(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut bytes = Vec::with_capacity(len + 8);
        while bytes.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            for byte in state.to_le_bytes() {
                bytes.push(if byte == b'\n' { 0x0B } else { byte });
            }
        }
        bytes.truncate(len);
        bytes
    }

    #[test]
    fn a_line_over_the_size_of_a_batch_is_a_batch_of_its_own() {
        // Over the 8 MiB of a batch, once sealed and written in text.
        let mut input = b"{\"n\":0}\n".to_vec();
        input.extend_from_slice(&incompressible(9 * 1024 * 1024));
        input.extend_from_slice(b"\n{\"n\":2}\n");
        let (session, stream) = ids();
        let fixture = Fixture::new();
        let (report, counts, _) = fixture.with_sender(|sink| {
            read_transcript(input.as_slice(), &session, &stream, MAX_LINE, sink)
        });
        assert_eq!(report, FileReport::default());
        assert_eq!(fixture.store.store().batch_sizes(), vec![1, 1, 1]);
        assert_eq!((counts.entries, counts.stored, counts.skipped), (3, 3, 0));
        assert_eq!(fixture.held(), 3);
    }
}
