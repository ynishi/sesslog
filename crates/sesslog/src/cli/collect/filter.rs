//! The filter of the collect commands: the patterns of `--include` and
//! `--exclude`, and the one decision of what a run selects.
//!
//! Each session a collector reads has a selection name of `/`-separated parts,
//! the last of them the session: `<project>/<session>` for Claude Code,
//! `<conversation>` for Antigravity CLI, `<profile>/<session>` for OpenCode. A
//! [`Pattern`] is an anchored list of parts, and a [`Filter`] holds the includes
//! and the excludes of a run. What the names are, what the flags mean and what a
//! run does when a pattern matches nothing is written once, in the crate doc's
//! collecting section; this module is where the decision is made.
//!
//! The module is pure. It takes the parts of a name as values, reads no file,
//! variable or stream, and holds no store, client or key, and a rule of
//! `arch-lint.toml` holds the file to that. A collector decides nothing with a
//! pattern but what a [`Verdict`] says, and only records which patterns matched,
//! in [`Matches`].
//!
//! # Flow
//!
//! ```text
//! --include / --exclude ──> Pattern::parse ──(usage error)──> exit 2
//!        │
//!        └──> Filter::new ───────────────────────────────┐
//!                                                        │
//!   collector walks:   judge(parts of a group, Group) ───┤
//!                      judge(the full name, Name)  ──────┤──> Verdict { below, includes, excludes }
//!                                                        │
//!        below = None  ──> not opened, excludes ──> Matches::record_excludes
//!        below = Some  ──> opened, each name judged again
//!        below = All   ──> read; includes kept with the source,
//!                          recorded in Matches once it is opened or its row handed over
//!
//!   end of the run:  Filter::unmatched(&Matches) ──> Unmatched
//!                      │
//!                      ├ view of the summary: filter, unmatched
//!                      └ closing_line ──> the last line of standard error, when the exit is 1
//! ```
//!
//! # Invariants
//!
//! - **Anchored, by whole parts.** A pattern of k parts matches a name of k or
//!   more parts whose first k parts it matches, and no name of fewer. A part of
//!   a pattern matches a part of a name as a whole.
//! - **A part is a glob of two characters.** `*` matches any run of characters,
//!   none included, and `?` exactly one character, both counted by `char`;
//!   neither matches a `/`, and every other character is itself. Matching is
//!   exact and case-sensitive.
//! - **Exclude wins, in any order.** A name is selected when no include is given
//!   or one matches, and no exclude matches. The order of the patterns decides
//!   nothing but the positions they are recorded under.
//! - **One decision.** [`Filter::judge`] is the only function that compares a
//!   pattern with a name. A [`Verdict`] names the includes and excludes that
//!   matched by position, so that a collector records them when, and only when,
//!   what they selected or left out is met.
//! - **A pattern given twice counts once**, at the position of its first
//!   appearance; the lists printed and the positions agree.
//! - **A name with a `/` in its session is one part.** No pattern part holds a
//!   `/`, so none matches it: its group's pattern selects it, or a run with no
//!   include.
//!
//! # Errors
//!
//! [`Pattern::parse`] is the flags' value parser, and its message is a usage
//! error (exit 2). It refuses an empty pattern, an empty part (a leading,
//! trailing or doubled `/`), a zero byte, and a value that starts with `--`,
//! which is most likely a flag that lost its value. Write the pattern again as
//! anchored names of `/`-separated parts, with `?` in place of a leading `--`;
//! `--dry-run` lists the names a run would use. Nothing else here fails.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;

use serde::Serialize;

/// What the message of a refused pattern says besides the reason.
const USAGE: &str =
    "a pattern is an anchored name of /-separated parts, and --dry-run lists the names";

/// A pattern of `--include` or `--exclude`: one or more parts, each a glob of
/// `*` and `?`, matched from the first part of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct Pattern {
    text: String,
    parts: Vec<String>,
}

impl Pattern {
    /// The value parser of the flags.
    ///
    /// # Errors
    ///
    /// The usage message, when the text is empty, has an empty part (a leading,
    /// trailing or doubled `/`), holds a zero byte, or starts with `--`.
    pub(in crate::cli) fn parse(text: &str) -> Result<Self, String> {
        let refuse = |reason: &str| Err(format!("{reason}; {USAGE}"));
        if text.is_empty() {
            return refuse("the pattern is empty");
        }
        if text.contains('\0') {
            return refuse("the pattern holds a zero byte");
        }
        if text.starts_with("--") {
            return refuse("the pattern starts with --, which reads as a flag");
        }
        let parts: Vec<String> = text.split('/').map(str::to_owned).collect();
        if parts.iter().any(String::is_empty) {
            return refuse("the pattern has an empty part (a leading, trailing or doubled /)");
        }
        Ok(Self {
            text: text.to_owned(),
            parts,
        })
    }

    /// The pattern as it was given.
    pub(in crate::cli) fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the pattern has no more parts than `parts` and matches the first
    /// of them, one part for one part.
    fn covers(&self, parts: &[&str]) -> bool {
        self.parts.len() <= parts.len()
            && self
                .parts
                .iter()
                .zip(parts)
                .all(|(pattern, part)| glob(pattern, part))
    }

    /// Whether the pattern has more parts than `parts` and its first parts match
    /// them: it can match a name below the group `parts` names.
    fn leads_below(&self, parts: &[&str]) -> bool {
        self.parts.len() > parts.len()
            && self
                .parts
                .iter()
                .zip(parts)
                .all(|(pattern, part)| glob(pattern, part))
    }
}

/// Whether `pattern`, a part, matches `text`, a part, whole.
fn glob(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    // Where the last `*` stood, and the first character of the text it has not
    // yet taken.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some((p, t));
            p += 1;
            continue;
        }
        let matched = match pattern.get(p) {
            Some('?') => text[t] != '/',
            Some(&literal) => literal == text[t],
            None => false,
        };
        if matched {
            p += 1;
            t += 1;
        } else if let Some((at, taken)) = star {
            // The star takes one more character, and never a `/`.
            if text[taken] == '/' {
                return false;
            }
            star = Some((at, taken + 1));
            p = at + 1;
            t = taken + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// Whether the names below a group, or a full name, are selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum Below {
    /// Every name is selected.
    All,
    /// Some may be: each name is judged on its own.
    Some,
    /// No name is.
    None,
}

/// What [`Filter::judge`] is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum Judged {
    /// The parts of a group the walk meets before a session.
    Group,
    /// A full name, whose last part is the session whole.
    Name,
}

/// What the filter decides of a group or a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct Verdict {
    /// Whether what is below is selected.
    pub(in crate::cli) below: Below,
    /// The positions, among the includes, of those that matched these parts.
    pub(in crate::cli) includes: Vec<usize>,
    /// The positions, among the excludes, of those that matched these parts.
    pub(in crate::cli) excludes: Vec<usize>,
}

impl Verdict {
    /// Whether something below is, or may be, selected.
    pub(in crate::cli) fn selected(&self) -> bool {
        self.below != Below::None
    }
}

/// The includes and excludes of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::cli) struct Filter {
    include: Vec<Pattern>,
    exclude: Vec<Pattern>,
}

impl Filter {
    /// A filter of the patterns given; one given twice counts once, at its
    /// first position.
    pub(in crate::cli) fn new(include: Vec<Pattern>, exclude: Vec<Pattern>) -> Self {
        Self {
            include: once(include),
            exclude: once(exclude),
        }
    }

    /// Whether at least one include is given.
    pub(in crate::cli) fn has_include(&self) -> bool {
        !self.include.is_empty()
    }

    /// Whether no pattern is given: a run selects everything.
    pub(in crate::cli) fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// The decision of the filter on the parts of a group the walk meets before
    /// a session, or on a full name.
    ///
    /// For a group of k parts, `below` is [`Below::None`] when an exclude of k
    /// or fewer parts matches it, or includes are given and none could match a
    /// name below it; else [`Below::All`] when no include is given or one of k
    /// or fewer parts matches it, and no exclude of more parts could match a
    /// name below it; else [`Below::Some`]. For a full name it is
    /// [`Below::All`] when the name is selected and [`Below::None`] when not.
    pub(in crate::cli) fn judge(&self, parts: &[&str], judged: Judged) -> Verdict {
        let includes = positions(&self.include, |pattern| pattern.covers(parts));
        let excludes = positions(&self.exclude, |pattern| pattern.covers(parts));
        let included = !self.has_include() || !includes.is_empty();
        let below = match judged {
            Judged::Name => {
                if included && excludes.is_empty() {
                    Below::All
                } else {
                    Below::None
                }
            }
            Judged::Group => {
                let could = self
                    .include
                    .iter()
                    .any(|pattern| pattern.leads_below(parts));
                let exclude_below = self
                    .exclude
                    .iter()
                    .any(|pattern| pattern.leads_below(parts));
                if !excludes.is_empty() || (self.has_include() && includes.is_empty() && !could) {
                    Below::None
                } else if included && !exclude_below {
                    Below::All
                } else {
                    Below::Some
                }
            }
        };
        Verdict {
            below,
            includes,
            excludes,
        }
    }

    /// The patterns that matched nothing, each list in the order given.
    pub(in crate::cli) fn unmatched(&self, matches: &Matches) -> Unmatched {
        let left = |patterns: &[Pattern], matched: &BTreeSet<usize>| {
            patterns
                .iter()
                .enumerate()
                .filter(|(position, _)| !matched.contains(position))
                .map(|(_, pattern)| pattern.as_str().to_owned())
                .collect()
        };
        Unmatched {
            include: left(&self.include, &matches.include),
            exclude: left(&self.exclude, &matches.exclude),
        }
    }

    /// The patterns as the summary prints them.
    pub(in crate::cli) fn view(&self) -> FilterView<'_> {
        FilterView {
            include: self.include.iter().map(Pattern::as_str).collect(),
            exclude: self.exclude.iter().map(Pattern::as_str).collect(),
        }
    }
}

/// The patterns with a repeated text dropped, the first kept.
fn once(patterns: Vec<Pattern>) -> Vec<Pattern> {
    let mut kept: Vec<Pattern> = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        if !kept.iter().any(|seen| seen.text == pattern.text) {
            kept.push(pattern);
        }
    }
    kept
}

/// The positions of the patterns `test` holds for.
fn positions(patterns: &[Pattern], test: impl Fn(&Pattern) -> bool) -> Vec<usize> {
    patterns
        .iter()
        .enumerate()
        .filter(|(_, pattern)| test(pattern))
        .map(|(position, _)| position)
        .collect()
}

/// The patterns recorded as matched, by position.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::cli) struct Matches {
    include: BTreeSet<usize>,
    exclude: BTreeSet<usize>,
}

impl Matches {
    /// Records the includes at these positions as matched.
    pub(in crate::cli) fn record_includes(&mut self, positions: &[usize]) {
        self.include.extend(positions);
    }

    /// Records the excludes at these positions as matched.
    pub(in crate::cli) fn record_excludes(&mut self, positions: &[usize]) {
        self.exclude.extend(positions);
    }
}

/// The patterns that matched nothing, in the order given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(in crate::cli) struct Unmatched {
    /// The includes.
    pub(in crate::cli) include: Vec<String>,
    /// The excludes.
    pub(in crate::cli) exclude: Vec<String>,
}

/// The patterns of a filter as the summary prints them, in the order given.
#[derive(Debug, Serialize)]
pub(in crate::cli) struct FilterView<'a> {
    include: Vec<&'a str>,
    exclude: Vec<&'a str>,
}

/// The text of a part of a name, for [`Origin`](super::Origin) and the dry run.
///
/// A name that is UTF-8 is as it is. One that is not has each byte that is not
/// part of valid UTF-8 written as `\xNN` (two lower-case hexadecimal digits)
/// and each backslash as `\\`, so that two such names never show as one text.
pub(in crate::cli) fn part_text(name: &OsStr) -> String {
    if let Some(text) = name.to_str() {
        return text.to_owned();
    }
    let bytes = raw_bytes(name);
    let mut text = String::new();
    let mut rest: &[u8] = &bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                push_escaped(&mut text, valid);
                return text;
            }
            Err(error) => {
                let (valid, bad) = rest.split_at(error.valid_up_to());
                // `valid` is UTF-8 up to the error, so nothing is replaced here.
                push_escaped(&mut text, &String::from_utf8_lossy(valid));
                let width = error.error_len().unwrap_or(bad.len());
                for byte in &bad[..width] {
                    // Writing to a String does not fail.
                    let _ = write!(text, "\\x{byte:02x}");
                }
                rest = &bad[width..];
            }
        }
    }
}

/// `text` with each backslash doubled.
fn push_escaped(into: &mut String, text: &str) {
    for c in text.chars() {
        if c == '\\' {
            into.push('\\');
        }
        into.push(c);
    }
}

#[cfg(unix)]
fn raw_bytes(name: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    name.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn raw_bytes(name: &OsStr) -> Vec<u8> {
    name.to_string_lossy().into_owned().into_bytes()
}

/// The last line of standard error of a run that exits `1`, or none when
/// nothing makes it exit so.
///
/// It names, in this order and joined by `; `, the skips (`<n> skipped, each on
/// a line above`) and the includes that matched nothing, and ends with
/// `everything else was sent` (`was counted` for a dry run). An exclude that
/// matched nothing changes no exit and is not in it.
pub(in crate::cli) fn closing_line(
    skipped: u64,
    unmatched: &Unmatched,
    dry_run: bool,
) -> Option<String> {
    let mut causes: Vec<String> = Vec::new();
    if skipped > 0 {
        causes.push(format!("{skipped} skipped, each on a line above"));
    }
    if !unmatched.include.is_empty() {
        let named: Vec<String> = unmatched
            .include
            .iter()
            .map(|pattern| format!("--include {pattern}"))
            .collect();
        causes.push(format!(
            "the filter matched nothing for {}",
            named.join(", ")
        ));
    }
    if causes.is_empty() {
        return None;
    }
    let rest = if dry_run { "counted" } else { "sent" };
    Some(format!("{}; everything else was {rest}", causes.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pat(text: &str) -> Pattern {
        Pattern::parse(text).unwrap()
    }

    fn pats(texts: &[&str]) -> Vec<Pattern> {
        texts.iter().map(|text| pat(text)).collect()
    }

    fn filter(include: &[&str], exclude: &[&str]) -> Filter {
        Filter::new(pats(include), pats(exclude))
    }

    /// Whether the pattern matches the name given as its parts.
    fn matches(pattern: &str, name: &[&str]) -> bool {
        pat(pattern).covers(name)
    }

    fn name_below(filter: &Filter, name: &[&str]) -> Below {
        filter.judge(name, Judged::Name).below
    }

    fn group_below(filter: &Filter, group: &[&str]) -> Below {
        filter.judge(group, Judged::Group).below
    }

    #[test]
    fn a_pattern_of_one_or_two_parts_is_taken() {
        for text in ["a", "-home-a-proj", "-a/-b", "*/s", "a?/b*", "?-x"] {
            let pattern = pat(text);
            assert_eq!(pattern.as_str(), text);
        }
        assert_eq!(pat("-a/b").parts, vec!["-a", "b"]);
    }

    #[test]
    fn a_malformed_pattern_is_refused_with_the_message_that_says_how_to_write_one() {
        for text in [
            "",
            "/",
            "/a",
            "a/",
            "a//b",
            "a\0b",
            "--dry-run",
            "--",
            "--a/b",
        ] {
            let message = Pattern::parse(text).unwrap_err();
            assert!(message.contains("anchored"), "{text:?}: {message}");
            assert!(message.contains("/-separated parts"), "{text:?}: {message}");
            assert!(message.contains("--dry-run"), "{text:?}: {message}");
        }
        // One dash is a part.
        assert!(Pattern::parse("-a").is_ok());
    }

    #[test]
    fn star_takes_a_run_of_characters_and_none_of_a_slash() {
        assert!(matches("*", &["abc"]));
        assert!(matches("*", &["a"]));
        assert!(matches("a*", &["a"]));
        assert!(matches("a*", &["abc"]));
        assert!(matches("*c", &["abc"]));
        assert!(matches("a*c", &["ac"]));
        assert!(matches("a*c", &["abbc"]));
        assert!(matches("a*b*c", &["axxbyyc"]));
        assert!(!matches("a*c", &["abd"]));
        assert!(!matches("a*b", &["ab-c"]));
        // A part with a slash in it (a session identifier) is no part's match.
        assert!(!matches("*", &["a/b"]));
        assert!(!matches("a*", &["a/b"]));
        assert!(!matches("a?b", &["a/b"]));
        // A star of one part leaves the next part to its own pattern.
        assert!(matches("a*/b", &["abc", "b"]));
        assert!(!matches("a*/b", &["abc", "c"]));
    }

    #[test]
    fn a_question_mark_takes_exactly_one_character() {
        assert!(matches("?", &["a"]));
        assert!(!matches("?", &[""]));
        assert!(!matches("?", &["ab"]));
        assert!(matches("a?c", &["abc"]));
        assert!(!matches("a?c", &["ac"]));
        // A character outside ASCII is one character.
        assert!(matches("-?-x", &["-é-x"]));
        assert!(matches("?", &["日"]));
        assert!(!matches("??", &["日"]));
    }

    #[test]
    fn every_other_character_is_itself_and_case_is_kept() {
        assert!(matches("-home-a", &["-home-a"]));
        assert!(!matches("-home-A", &["-home-a"]));
        assert!(matches("a.b", &["a.b"]));
        assert!(!matches("a.b", &["axb"]));
        assert!(matches("a[1]", &["a[1]"]));
        assert!(matches("a{b}", &["a{b}"]));
        assert!(matches("a\\b", &["a\\b"]));
    }

    #[test]
    fn a_pattern_is_anchored_and_matches_by_whole_parts() {
        // One part: every name of that first part, and no name whose later part it is.
        assert!(matches("-home-a-proj", &["-home-a-proj", "s1"]));
        assert!(matches("-home-a-proj", &["-home-a-proj"]));
        assert!(!matches("s1", &["-home-a-proj", "s1"]));
        // A part is never cut.
        assert!(!matches("-home-a", &["-home-a-proj", "s1"]));
        assert!(matches("-home-a*", &["-home-a-proj", "s1"]));
        // Two parts: a name of two, and no name of one.
        assert!(matches("-p/s1", &["-p", "s1"]));
        assert!(!matches("-p/s1", &["-p"]));
        assert!(!matches("-p/s1", &["-p", "s2"]));
        // `*/s` is that session in any group.
        assert!(matches("*/s", &["-a", "s"]));
        assert!(matches("*/s", &["-b", "s"]));
        assert!(!matches("*/s", &["-b", "t"]));
        assert!(!matches("*/s", &["s"]));
    }

    #[test]
    fn a_name_is_judged_by_includes_and_excludes() {
        let names: [&[&str]; 3] = [&["-a", "s1"], &["-a", "s2"], &["-b", "s1"]];
        // No flag selects everything.
        let none = filter(&[], &[]);
        assert!(none.is_empty());
        for name in names {
            let verdict = none.judge(name, Judged::Name);
            assert_eq!(verdict.below, Below::All);
            assert!(verdict.includes.is_empty() && verdict.excludes.is_empty());
            assert!(verdict.selected());
        }
        // Includes alone.
        let only = filter(&["-a"], &[]);
        assert_eq!(name_below(&only, names[0]), Below::All);
        assert_eq!(name_below(&only, names[1]), Below::All);
        assert_eq!(name_below(&only, names[2]), Below::None);
        assert!(!only.judge(names[2], Judged::Name).selected());
        let session = filter(&["*/s1"], &[]);
        assert_eq!(name_below(&session, names[0]), Below::All);
        assert_eq!(name_below(&session, names[1]), Below::None);
        assert_eq!(name_below(&session, names[2]), Below::All);
        // Excludes alone.
        let without = filter(&[], &["-a/s2"]);
        assert_eq!(name_below(&without, names[0]), Below::All);
        assert_eq!(name_below(&without, names[1]), Below::None);
        assert_eq!(name_below(&without, names[2]), Below::All);
        // An exclude beside an include wins, whichever was given first.
        // The order of the flags is not in the Filter at all: the two lists are
        // apart, so an exclude given before an include is the same filter.
        let both = filter(&["-a"], &["-a/s2"]);
        assert_eq!(name_below(&both, names[0]), Below::All);
        assert_eq!(name_below(&both, names[1]), Below::None);
        // An exclude of the whole group beats an include of a session in it.
        let beaten = filter(&["-a/s1"], &["-a"]);
        assert_eq!(name_below(&beaten, names[0]), Below::None);
    }

    #[test]
    fn a_pattern_given_twice_counts_once_at_its_first_position() {
        let twice = filter(&["-a", "-b", "-a"], &["x", "x"]);
        assert_eq!(twice, filter(&["-a", "-b"], &["x"]));
        let verdict = twice.judge(&["-a", "s"], Judged::Name);
        assert_eq!(verdict.includes, vec![0]);
        let view = twice.view();
        assert_eq!(view.include, vec!["-a", "-b"]);
        assert_eq!(view.exclude, vec!["x"]);
    }

    #[test]
    fn a_verdict_names_the_positions_that_matched() {
        let f = filter(&["-b", "-a", "*/s1", "-a/s9"], &["-c", "-a/s1", "*/s1"]);
        let verdict = f.judge(&["-a", "s1"], Judged::Name);
        assert_eq!(verdict.includes, vec![1, 2]);
        assert_eq!(verdict.excludes, vec![1, 2]);
        assert_eq!(verdict.below, Below::None);
        // An include of more parts than given counts for a full name only.
        let group = f.judge(&["-a"], Judged::Group);
        assert_eq!(group.includes, vec![1]);
        assert!(group.excludes.is_empty());
    }

    #[test]
    fn a_session_identifier_holding_a_slash_is_one_part() {
        let name: &[&str] = &["-a", "x/y"];
        // The group's pattern selects it.
        assert!(matches("-a", name));
        assert_eq!(name_below(&filter(&["-a"], &[]), name), Below::All);
        // No pattern of two parts matches it, a star included.
        for pattern in ["-a/x/y", "-a/*", "*/*", "-a/x*", "-a/?/?"] {
            assert!(!matches(pattern, name), "{pattern}");
        }
        assert_eq!(name_below(&filter(&["*/*"], &[]), name), Below::None);
        // A run with no include takes it.
        assert_eq!(name_below(&filter(&[], &["-b"]), name), Below::All);
    }

    #[test]
    fn a_group_is_judged_all_some_or_none() {
        let check = |include: &[&str], exclude: &[&str], expected: Below| {
            let f = filter(include, exclude);
            assert_eq!(
                group_below(&f, &["-home-a-proj"]),
                expected,
                "{include:?} {exclude:?}"
            );
        };
        // No flag.
        check(&[], &[], Below::All);
        // An include of the group, by a prefix pattern, of a session in it, of
        // another group, and of a session in any group.
        check(&["-home-a-proj"], &[], Below::All);
        check(&["-home-a-*"], &[], Below::All);
        check(&["-home-a-proj/s1"], &[], Below::Some);
        check(&["-other"], &[], Below::None);
        check(&["-other/s1"], &[], Below::None);
        check(&["*/s1"], &[], Below::Some);
        // An exclude of the group, of a session in it, of another group.
        check(&[], &["-home-a-proj"], Below::None);
        check(&[], &["-home-a-proj/s1"], Below::Some);
        check(&[], &["-other"], Below::All);
        check(&[], &["*/s1"], Below::Some);
        // Both.
        check(&["-home-a-proj"], &["-home-a-proj/s1"], Below::Some);
        check(&["-home-a-proj"], &["-home-a-proj"], Below::None);
        check(&["-other"], &["-home-a-proj/s1"], Below::None);
    }

    #[test]
    fn the_excludes_that_left_a_group_out_are_in_its_verdict() {
        let f = filter(&[], &["-other", "-home-a-*", "-home-a-proj/s1"]);
        let verdict = f.judge(&["-home-a-proj"], Judged::Group);
        assert_eq!(verdict.below, Below::None);
        assert_eq!(verdict.excludes, vec![1]);
        // A deeper exclude is not recorded for the group.
        let deeper = filter(&[], &["-home-a-proj/s1"]).judge(&["-home-a-proj"], Judged::Group);
        assert_eq!(deeper.below, Below::Some);
        assert!(deeper.excludes.is_empty());
    }

    #[test]
    fn a_profile_is_judged_as_a_group_by_the_first_part_of_a_pattern() {
        // OpenCode's profile is the group of a name of two parts.
        let f = filter(&["work/s1"], &[]);
        assert_eq!(group_below(&f, &["work"]), Below::Some);
        assert_eq!(group_below(&f, &["home"]), Below::None);
        let g = filter(&["work"], &["work/s2"]);
        assert_eq!(group_below(&g, &["work"]), Below::Some);
    }

    #[test]
    fn what_matched_is_not_unmatched_and_the_rest_is_in_the_order_given() {
        let f = filter(&["a", "b", "c"], &["x", "y"]);
        let mut matches = Matches::default();
        assert_eq!(
            f.unmatched(&matches),
            Unmatched {
                include: vec!["a".into(), "b".into(), "c".into()],
                exclude: vec!["x".into(), "y".into()],
            }
        );
        matches.record_includes(&[1]);
        matches.record_excludes(&[0]);
        matches.record_includes(&[1]);
        assert_eq!(
            f.unmatched(&matches),
            Unmatched {
                include: vec!["a".into(), "c".into()],
                exclude: vec!["y".into()],
            }
        );
        matches.record_includes(&[0, 2]);
        matches.record_excludes(&[1]);
        assert_eq!(f.unmatched(&matches), Unmatched::default());
        // Includes and excludes are apart: position 0 of one is not of the other.
        let mut apart = Matches::default();
        apart.record_excludes(&[0, 1]);
        assert_eq!(f.unmatched(&apart).include.len(), 3);
        assert!(f.unmatched(&apart).exclude.is_empty());
    }

    #[test]
    fn an_include_of_a_group_is_recorded_through_the_names_judged_under_all() {
        let f = filter(&["-a", "-b"], &[]);
        let mut matches = Matches::default();
        // The group is `All`; each source below is judged by its full name, and
        // the verdict's includes are what is recorded.
        assert_eq!(group_below(&f, &["-a"]), Below::All);
        let name = f.judge(&["-a", "s1"], Judged::Name);
        matches.record_includes(&name.includes);
        assert_eq!(f.unmatched(&matches).include, vec!["-b".to_owned()]);
    }

    #[test]
    fn an_include_whose_only_sessions_are_excluded_is_unmatched() {
        let f = filter(&["-a/s1"], &["-a/s1"]);
        let mut matches = Matches::default();
        let name = f.judge(&["-a", "s1"], Judged::Name);
        assert_eq!(name.below, Below::None);
        // The collector records the excludes of a name it leaves out, and the
        // includes only of what it opens.
        matches.record_excludes(&name.excludes);
        let unmatched = f.unmatched(&matches);
        assert_eq!(unmatched.include, vec!["-a/s1".to_owned()]);
        assert!(unmatched.exclude.is_empty());
    }

    #[test]
    fn an_exclude_of_a_name_under_a_group_the_includes_left_out_is_unmatched() {
        let f = filter(&["-a"], &["-b/s1"]);
        // The group `-b` is left out by the includes; the walk never meets the
        // name, so nothing records the exclude.
        let group = f.judge(&["-b"], Judged::Group);
        assert_eq!(group.below, Below::None);
        assert!(group.excludes.is_empty());
        let mut matches = Matches::default();
        matches.record_excludes(&group.excludes);
        assert_eq!(f.unmatched(&matches).exclude, vec!["-b/s1".to_owned()]);
    }

    #[test]
    fn a_name_that_is_utf8_is_as_it_is() {
        assert_eq!(part_text(OsStr::new("-home-a-proj")), "-home-a-proj");
        assert_eq!(part_text(OsStr::new("é\\x")), "é\\x");
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_shows_each_such_byte_and_each_backslash() {
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"-a\xffb\\c\xc3");
        assert_eq!(part_text(name), "-a\\xffb\\\\c\\xc3");
        // A truncated sequence is every byte of it.
        let after = OsStr::from_bytes(b"\xe3\x81\xff");
        assert_eq!(part_text(after), "\\xe3\\x81\\xff");
        // Two different names never show as one text: a backslash of a valid
        // part and a byte that is not part of one differ.
        let one = OsStr::from_bytes(b"a\xffb");
        let other = OsStr::from_bytes(b"a\\xffb\xfe");
        assert_ne!(part_text(one), part_text(other));
        assert_eq!(part_text(other), "a\\\\xffb\\xfe");
    }

    #[test]
    fn the_closing_line_says_what_made_the_exit_in_order() {
        let none = Unmatched::default();
        let includes = Unmatched {
            include: vec!["-a".into(), "-b/s1".into()],
            exclude: vec![],
        };
        assert_eq!(closing_line(0, &none, false), None);
        assert_eq!(closing_line(0, &none, true), None);
        assert_eq!(
            closing_line(3, &none, false).as_deref(),
            Some("3 skipped, each on a line above; everything else was sent")
        );
        assert_eq!(
            closing_line(3, &none, true).as_deref(),
            Some("3 skipped, each on a line above; everything else was counted")
        );
        assert_eq!(
            closing_line(0, &includes, false).as_deref(),
            Some(
                "the filter matched nothing for --include -a, --include -b/s1; everything else was sent"
            )
        );
        assert_eq!(
            closing_line(1, &includes, true).as_deref(),
            Some(
                "1 skipped, each on a line above; the filter matched nothing for --include -a, --include -b/s1; everything else was counted"
            )
        );
    }

    #[test]
    fn an_unmatched_exclude_changes_no_exit() {
        let only_exclude = Unmatched {
            include: vec![],
            exclude: vec!["-x".into()],
        };
        assert_eq!(closing_line(0, &only_exclude, false), None);
        assert_eq!(closing_line(0, &only_exclude, true), None);
        // Nor is it in the line of a run that exits 1 for another reason.
        let line = closing_line(2, &only_exclude, false).unwrap();
        assert!(!line.contains("-x"), "{line}");
    }

    #[test]
    fn the_view_holds_the_patterns_in_the_order_given_and_empty_lists_for_a_flag_not_given() {
        let f = filter(&["-b", "-a/s1"], &[]);
        assert_eq!(
            serde_json::to_string(&f.view()).unwrap(),
            r#"{"include":["-b","-a/s1"],"exclude":[]}"#
        );
        assert_eq!(
            serde_json::to_string(&Filter::default().view()).unwrap(),
            r#"{"include":[],"exclude":[]}"#
        );
        let g = filter(&[], &["z", "y"]);
        assert_eq!(
            serde_json::to_string(&g.view()).unwrap(),
            r#"{"include":[],"exclude":["z","y"]}"#
        );
        assert_eq!(
            serde_json::to_string(&Unmatched {
                include: vec!["a".into()],
                exclude: vec![]
            })
            .unwrap(),
            r#"{"include":["a"],"exclude":[]}"#
        );
    }
}
