//! The dry run of a collect command: the collector runs into a [`Tally`] in
//! place of a [`Sender`](super::Sender), which counts by selection name and
//! sends nothing.
//!
//! A dry run is how a filter is checked before it is used: it reads what a run
//! would read, applies the filter in the same walk, and prints one JSON document
//! of the names selected, with the entries and the bytes of each. What the
//! document holds, its exits and what it cannot foresee is written once, in the
//! crate doc's collecting section.
//!
//! # Flow
//!
//! ```text
//! cli::run ──> the directory, or OpencodeConfig::resolve        (nothing else is read)
//!    │
//!    └──> dry_run(source, filter, collect, out, diag)
//!
//!   collect(&mut Tally) ──> Report { read, unread_times, matched }
//!        │
//!        │  begin(Origin)   ───> the group the next entries are named under
//!        │  send(Collected) ───> entries + raw bytes under <group>/<session>; never TooLarge
//!        │  skip(Skip)      ───> counted, a line on `diag` at once, as a run writes it
//!        └  notice(Notice)  ───> a line on `diag` at once
//!
//!   Filter::unmatched ──> a notice for each exclude that left nothing out
//!   one JSON document on `out` ──> exit 0, or 1 (closing_line, "everything else was counted")
//! ```
//!
//! # Invariants
//!
//! - **Nothing is sent, sealed or read from a secret.** [`Tally`] holds counts and
//!   names. The module reaches no store, client, keyring, passphrase, host name
//!   or clock, and a rule of `arch-lint.toml` holds the file to the crypto,
//!   client and command modules that would.
//! - **The collector is the same.** A dry run goes through the collector a run
//!   goes through, with the same filter, so what it lists is what a run reads, and
//!   every skip a collector finds is the line a run writes and is counted, so the
//!   exit is the run's.
//! - **Bytes are the entries' raw bytes**, those a run would seal, not the size of
//!   a file: a line break and an incomplete last line are not in them.
//! - **A name is `<group>/<session>`** from [`Origin::group`](super::Origin) and the
//!   entry's own session, or the session alone when the origin has no group. A
//!   session with no entry is not listed. Names are in byte order.
//!
//! # Errors
//!
//! A [`CollectError`](super::CollectError) of the walk ends the dry run as it ends
//! a run, with nothing printed on `out`; the fix is the one the module doc of
//! [`collect`](super) gives for it. The dry run itself fails on `out` (the
//! document could not be written) and, after the document is printed, with the
//! [`closing_line`] when something would be skipped (`1` on a line above each) or
//! an include matched nothing: the same exit a run would have, so a scheduled
//! command line can be checked with `--dry-run` added.

use std::collections::BTreeMap;
use std::io::Write;

use anyhow::anyhow;
use serde::Serialize;
use sesslog::domain::Source;

use super::filter::{Filter, FilterView, Unmatched, closing_line};
use super::{
    CollectError, Collected, EntrySink, Notice, Origin, Report, SinkError, Skip,
    notify_unmatched_excludes, write_report,
};

/// What one session of a dry run holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Stat {
    entries: u64,
    bytes: u64,
}

/// The sink of a dry run: counts by name, and writes what a run would write on
/// standard error. See the module doc.
pub(super) struct Tally<'a> {
    diag: &'a mut dyn Write,
    /// The group the entries that follow come from, as [`EntrySink::begin`] set it.
    group: Option<String>,
    entries: u64,
    bytes: u64,
    skipped: u64,
    /// The sessions of each group, each with its counts.
    names: BTreeMap<Option<String>, BTreeMap<String, Stat>>,
}

impl<'a> Tally<'a> {
    /// A tally that writes its skips and notices to `diag`.
    pub(super) fn new(diag: &'a mut dyn Write) -> Self {
        Self {
            diag,
            group: None,
            entries: 0,
            bytes: 0,
            skipped: 0,
            names: BTreeMap::new(),
        }
    }

    /// The names counted as the document holds them.
    fn nodes(&self) -> Vec<Node> {
        let mut nodes = Vec::new();
        for (group, sessions) in &self.names {
            match group {
                Some(group) => {
                    let names: Vec<Leaf> = sessions
                        .iter()
                        .map(|(session, stat)| Leaf::new(format!("{group}/{session}"), *stat))
                        .collect();
                    nodes.push(Node::Group(GroupNode {
                        name: group.clone(),
                        sessions: count(sessions.len()),
                        entries: names.iter().map(|leaf| leaf.entries).sum(),
                        bytes: names.iter().map(|leaf| leaf.bytes).sum(),
                        names,
                    }));
                }
                None => {
                    for (session, stat) in sessions {
                        nodes.push(Node::Session(Leaf::new(session.clone(), *stat)));
                    }
                }
            }
        }
        nodes
    }
}

impl EntrySink for Tally<'_> {
    fn begin(&mut self, origin: &Origin<'_>) -> Result<(), CollectError> {
        self.group = origin.group.map(str::to_owned);
        Ok(())
    }

    fn send(&mut self, entry: Collected) -> Result<(), SinkError> {
        let bytes = count(entry.raw.len());
        let stat = self
            .names
            .entry(self.group.clone())
            .or_default()
            .entry(entry.session.as_str().to_owned())
            .or_default();
        stat.entries += 1;
        stat.bytes += bytes;
        self.entries += 1;
        self.bytes += bytes;
        Ok(())
    }

    fn skip(&mut self, skip: Skip) -> Result<(), CollectError> {
        self.skipped += 1;
        write_report(&mut *self.diag, "skipped", &skip.place, &skip.cause)
    }

    fn notice(&mut self, notice: Notice) -> Result<(), CollectError> {
        write_report(&mut *self.diag, "notice", &notice.place, &notice.cause)
    }
}

/// A length as the document counts it.
fn count(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// One session, or one name of a group.
#[derive(Debug, Serialize)]
struct Leaf {
    name: String,
    entries: u64,
    bytes: u64,
}

impl Leaf {
    fn new(name: String, stat: Stat) -> Self {
        Self {
            name,
            entries: stat.entries,
            bytes: stat.bytes,
        }
    }
}

/// A group with the names of its sessions.
#[derive(Debug, Serialize)]
struct GroupNode {
    name: String,
    sessions: u64,
    entries: u64,
    bytes: u64,
    names: Vec<Leaf>,
}

/// An element of `names`: a group, or a session of a collector with no group.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Node {
    Group(GroupNode),
    Session(Leaf),
}

/// What a dry run prints on standard output.
#[derive(Debug, Serialize)]
struct Document<'a> {
    source: &'static str,
    dry_run: bool,
    read: u64,
    entries: u64,
    bytes: u64,
    skipped: u64,
    unread_times: u64,
    filter: FilterView<'a>,
    unmatched: &'a Unmatched,
    names: Vec<Node>,
}

/// The body of a dry-run command: a collector, run into a [`Tally`], then the
/// document on `out`. It fails when something would be skipped or an include
/// matched nothing, after the document is printed, so that the last line of
/// standard error says so.
///
/// # Errors
///
/// A [`CollectError`] that ends the walk, a failure to write `out`, or what made
/// the run exit `1`.
pub(in crate::cli) fn dry_run(
    source: Source,
    filter: &Filter,
    collect: impl FnOnce(&mut dyn EntrySink) -> Result<Report, CollectError>,
    out: &mut dyn Write,
    diag: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut tally = Tally::new(diag);
    let report = collect(&mut tally)?;
    let unmatched = filter.unmatched(&report.matched);
    notify_unmatched_excludes(&mut tally, &unmatched)?;
    let document = Document {
        source: source.as_str(),
        dry_run: true,
        read: report.read,
        entries: tally.entries,
        bytes: tally.bytes,
        skipped: tally.skipped,
        unread_times: report.unread_times,
        filter: filter.view(),
        unmatched: &unmatched,
        names: tally.nodes(),
    };
    serde_json::to_writer(&mut *out, &document)?;
    out.write_all(b"\n")?;
    out.flush()?;
    match closing_line(tally.skipped, &unmatched, true) {
        Some(line) => Err(anyhow!(line)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::filter::{Matches, Pattern};
    use super::super::fixtures::collected;
    use super::*;

    /// What a dry run gave: its result, the document and what it wrote to `diag`.
    struct Outcome {
        result: anyhow::Result<()>,
        out: String,
        diag: String,
    }

    fn dry(
        source: Source,
        filter: &Filter,
        collect: impl FnOnce(&mut dyn EntrySink) -> Result<Report, CollectError>,
    ) -> Outcome {
        let mut out: Vec<u8> = Vec::new();
        let mut diag: Vec<u8> = Vec::new();
        let result = dry_run(source, filter, collect, &mut out, &mut diag);
        Outcome {
            result,
            out: String::from_utf8(out).unwrap(),
            diag: String::from_utf8(diag).unwrap(),
        }
    }

    fn report(read: u64) -> Report {
        Report {
            read,
            ..Report::default()
        }
    }

    fn send(sink: &mut dyn EntrySink, session: &str, number: i64, raw: &[u8]) {
        sink.send(collected(session, "main", number, raw)).unwrap();
    }

    fn begin(sink: &mut dyn EntrySink, group: Option<&str>) {
        sink.begin(&Origin { group }).unwrap();
    }

    fn filter(include: &[&str], exclude: &[&str]) -> Filter {
        let patterns = |texts: &[&str]| -> Vec<Pattern> {
            texts.iter().map(|t| Pattern::parse(t).unwrap()).collect()
        };
        Filter::new(patterns(include), patterns(exclude))
    }

    #[test]
    fn entries_and_raw_bytes_are_counted_under_the_group_and_the_session() {
        let outcome = dry(Source::ClaudeCode, &Filter::default(), |sink| {
            begin(sink, Some("-home-a-proj"));
            send(sink, "s1", 0, br#"{"n":1}"#);
            send(sink, "s1", 1, br#"{"n":22}"#);
            send(sink, "s2", 0, b"{}");
            begin(sink, Some("-home-a-other"));
            send(sink, "s9", 0, b"x");
            Ok(report(3))
        });
        outcome.result.unwrap();
        assert_eq!(outcome.diag, "");
        // Groups and sessions in byte order, whatever the order they came in.
        assert_eq!(
            outcome.out,
            concat!(
                r#"{"source":"claude-code","dry_run":true,"read":3,"entries":4,"bytes":18,"#,
                r#""skipped":0,"unread_times":0,"filter":{"include":[],"exclude":[]},"#,
                r#""unmatched":{"include":[],"exclude":[]},"names":["#,
                r#"{"name":"-home-a-other","sessions":1,"entries":1,"bytes":1,"names":["#,
                r#"{"name":"-home-a-other/s9","entries":1,"bytes":1}]},"#,
                r#"{"name":"-home-a-proj","sessions":2,"entries":3,"bytes":17,"names":["#,
                r#"{"name":"-home-a-proj/s1","entries":2,"bytes":15},"#,
                r#"{"name":"-home-a-proj/s2","entries":1,"bytes":2}]}]}"#,
                "\n"
            )
        );
    }

    #[test]
    fn with_no_group_the_session_alone_is_the_name() {
        let outcome = dry(Source::AntigravityCli, &Filter::default(), |sink| {
            begin(sink, None);
            send(sink, "c2", 0, b"ab");
            send(sink, "c1", 0, b"abc");
            send(sink, "c1", 1, b"d");
            Ok(report(2))
        });
        outcome.result.unwrap();
        assert_eq!(
            outcome.out,
            concat!(
                r#"{"source":"antigravity-cli","dry_run":true,"read":2,"entries":3,"bytes":6,"#,
                r#""skipped":0,"unread_times":0,"filter":{"include":[],"exclude":[]},"#,
                r#""unmatched":{"include":[],"exclude":[]},"names":["#,
                r#"{"name":"c1","entries":2,"bytes":4},"#,
                r#"{"name":"c2","entries":1,"bytes":2}]}"#,
                "\n"
            )
        );
    }

    #[test]
    fn the_same_session_of_two_groups_is_two_names_and_a_session_with_no_entry_none() {
        let outcome = dry(Source::OpenCode, &Filter::default(), |sink| {
            begin(sink, Some("work"));
            send(sink, "s1", 0, b"a");
            begin(sink, Some("home"));
            send(sink, "s1", 0, b"bb");
            // A source opened and with no entry is no name.
            begin(sink, Some("empty"));
            Ok(report(3))
        });
        outcome.result.unwrap();
        let names = concat!(
            r#""names":[{"name":"home","sessions":1,"entries":1,"bytes":2,"names":["#,
            r#"{"name":"home/s1","entries":1,"bytes":2}]},"#,
            r#"{"name":"work","sessions":1,"entries":1,"bytes":1,"names":["#,
            r#"{"name":"work/s1","entries":1,"bytes":1}]}]}"#,
            "\n"
        );
        assert!(outcome.out.ends_with(names), "{}", outcome.out);
        assert!(!outcome.out.contains("empty"));
    }

    #[test]
    fn nothing_selected_is_an_empty_list() {
        let outcome = dry(Source::ClaudeCode, &Filter::default(), |_| Ok(report(0)));
        outcome.result.unwrap();
        assert!(outcome.out.ends_with("\"names\":[]}\n"), "{}", outcome.out);
    }

    #[test]
    fn a_skip_is_counted_and_written_as_a_run_writes_it_and_a_notice_only_written() {
        let outcome = dry(Source::ClaudeCode, &Filter::default(), |sink| {
            begin(sink, Some("-a"));
            sink.skip(Skip {
                place: "a place\nof two lines".to_owned(),
                cause: "a cause".to_owned(),
            })?;
            sink.notice(Notice {
                place: "another place".to_owned(),
                cause: "another cause".to_owned(),
            })?;
            Ok(report(1))
        });
        assert_eq!(
            outcome.diag,
            "sesslog: skipped: a place?of two lines: a cause\nsesslog: notice: another place: another cause\n"
        );
        assert!(outcome.out.contains(r#""skipped":1"#), "{}", outcome.out);
        assert_eq!(
            outcome.result.unwrap_err().to_string(),
            "1 skipped, each on a line above; everything else was counted"
        );
    }

    #[test]
    fn an_entry_is_never_too_large_for_a_tally() {
        let outcome = dry(Source::ClaudeCode, &Filter::default(), |sink| {
            begin(sink, Some("-a"));
            let big = vec![b'x'; 2 * 1024 * 1024];
            sink.send(collected("s1", "main", 0, &big)).unwrap();
            Ok(report(1))
        });
        outcome.result.unwrap();
        assert!(
            outcome.out.contains(r#""bytes":2097152"#),
            "{}",
            outcome.out
        );
    }

    #[test]
    fn an_include_that_matched_nothing_fails_after_the_document_is_printed() {
        let f = filter(&["-a", "-b"], &[]);
        let outcome = dry(Source::ClaudeCode, &f, |_| {
            let mut report = report(0);
            report.matched.record_includes(&[0]);
            Ok(report)
        });
        assert!(
            outcome
                .out
                .contains(r#""filter":{"include":["-a","-b"],"exclude":[]},"unmatched":{"include":["-b"],"exclude":[]}"#),
            "{}",
            outcome.out
        );
        assert_eq!(
            outcome.result.unwrap_err().to_string(),
            "the filter matched nothing for --include -b; everything else was counted"
        );
    }

    #[test]
    fn an_exclude_that_matched_nothing_is_a_notice_and_no_failure() {
        let f = filter(&[], &["-x", "-y"]);
        let outcome = dry(Source::ClaudeCode, &f, |_| {
            let mut report = report(0);
            report.matched.record_excludes(&[1]);
            Ok(report)
        });
        outcome.result.unwrap();
        assert_eq!(
            outcome.diag,
            "sesslog: notice: --exclude -x: left out nothing in this run\n"
        );
        assert!(
            outcome
                .out
                .contains(r#""unmatched":{"include":[],"exclude":["-x"]}"#)
        );
    }

    #[test]
    fn a_failure_of_the_walk_prints_no_document() {
        let outcome = dry(Source::ClaudeCode, &Filter::default(), |_| {
            Err(CollectError::NoDir)
        });
        assert!(outcome.result.is_err());
        assert_eq!(outcome.out, "");
    }

    #[test]
    fn matches_are_the_collectors_to_record() {
        // The tally records nothing of its own: what was matched is the report's.
        let f = filter(&["-a"], &[]);
        let outcome = dry(Source::ClaudeCode, &f, |sink| {
            begin(sink, Some("-a"));
            send(sink, "s1", 0, b"x");
            let mut matched = Matches::default();
            matched.record_includes(&[0]);
            Ok(Report {
                read: 1,
                matched,
                ..Report::default()
            })
        });
        outcome.result.unwrap();
        assert!(
            outcome
                .out
                .contains(r#""unmatched":{"include":[],"exclude":[]}"#)
        );
    }
}
