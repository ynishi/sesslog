//! `sesslog tags`: where the service's derived tags stand, and the version of
//! the rules its binary holds for each harness, as one JSON line.
//!
//! The command asks the route `GET /v1/tags/standing` ([`HttpStore::tags_standing`])
//! and prints what it answered, and nothing else: no count, no time, no error of
//! the service. With `--wait` it asks again every 5 seconds until the tags are
//! current, or until `--timeout` seconds (600 by default, 1 to 86,400) have
//! passed. It is a way to wait; it brings nothing in line, since the service's
//! own task does that.
//!
//! # Flow
//!
//! ```text
//! sesslog tags                    ask ──> one JSON line ──> exit 0, whatever the value
//!
//! sesslog tags --wait [--timeout N]
//!   loop: ask ──> current? ── yes ──> one JSON line ──> exit 0
//!                    │ no
//!                    ├─ the deadline has passed ──> the last answer as one JSON line
//!                    │                              ──> a line on standard error, exit 1
//!                    └─ sleep 5 s (or what is left of the time) ──> ask again
//! ```
//!
//! The line is `{"standing": "not-through" | "changing" | "current" | null,
//! "rules": {"<harness>": <version>, ...}}`. `standing` is `null` when the
//! service said something this client does not know ([`TagsTold::NotSaid`]), which
//! is never current: a `--wait` goes on asking.
//!
//! # Invariants
//!
//! - The command reads nothing but the route.
//! - Exit `0` is an answer, whatever the value, or, with `--wait`, the tags
//!   being current. Exit `1` is the command's one code of failure, so a script
//!   tells a time that ran out from a request that failed by the answer on
//!   standard output, which is there only in the first case.
//! - A request that fails (a service older than the route, a key without the
//!   scope `read`, a connection that cannot be made) ends the command at once,
//!   also with `--wait`; it is not asked again.
//! - Output is JSON on standard output; every message is on standard error.
//!
//! # Errors
//!
//! `asking where the derived tags stand failed`: the request failed; the
//! client's error carries its own fix (a `404` is a service older than the
//! route, a `403` a key without the scope `read`). `the derived tags were not
//! current within N seconds`: the time of `--timeout` ran out; the last answer is
//! on standard output.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use serde::Serialize;
use sesslog::app::TagsTold;
use sesslog::client::{HttpStore, TagsReport};
use sesslog::infra::wire::tags_standing_to_text;

use super::store::{BlockingStore, write_json};

/// How long `--wait` pauses between two requests.
pub(super) const WAIT_INTERVAL: Duration = Duration::from_secs(5);

/// The default of `--timeout`, in seconds.
pub(super) const DEFAULT_TIMEOUT_SECS: u32 = 600;

/// The most seconds `--timeout` takes.
pub(super) const MAX_TIMEOUT_SECS: u32 = 86_400;

/// What is printed: the standing as the wire spells it, or `null` for a text
/// this client does not know, and the version of the rules of each harness.
#[derive(Debug, Serialize)]
struct TagsView<'a> {
    standing: Option<&'static str>,
    rules: &'a BTreeMap<String, u16>,
}

impl<'a> TagsView<'a> {
    fn new(report: &'a TagsReport) -> Self {
        Self {
            standing: match report.standing {
                TagsTold::NotSaid => None,
                TagsTold::Said(standing) => Some(tags_standing_to_text(standing)),
            },
            rules: &report.rules,
        }
    }
}

/// The body of `sesslog tags`: the route's answer as one JSON line. With
/// `wait` (the time `--timeout` gives), it asks again every [`WAIT_INTERVAL`]
/// until the tags are current, and fails when the time runs out first.
pub(super) fn tags(
    store: &BlockingStore<HttpStore>,
    wait: Option<Duration>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    answer(
        || {
            store
                .block_on(store.store().tags_standing())
                .context("asking where the derived tags stand failed")
        },
        wait.map(|timeout| (WAIT_INTERVAL, timeout)),
        out,
    )
}

/// Prints what `ask` answers, once, or with `wait` (the pause between two
/// requests, and the time the waiting has) until the answer says the tags are
/// current. The last answer is printed when the time runs out.
fn answer(
    mut ask: impl FnMut() -> anyhow::Result<TagsReport>,
    wait: Option<(Duration, Duration)>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let Some((pause, timeout)) = wait else {
        let report = ask()?;
        return show(&report, out);
    };
    let deadline = Instant::now() + timeout;
    loop {
        let report = ask()?;
        if report.standing.is_current() {
            return show(&report, out);
        }
        let now = Instant::now();
        if now >= deadline {
            show(&report, out)?;
            return Err(anyhow!(
                "the derived tags were not current within {} seconds; the last answer is on standard output",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(pause.min(deadline.saturating_duration_since(now)));
    }
}

/// One answer as one JSON line.
fn show(report: &TagsReport, out: &mut dyn Write) -> anyhow::Result<()> {
    write_json(out, &TagsView::new(report))?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use serde_json::{Value, json};
    use sesslog::app::TagsStanding;

    use super::*;

    fn report(standing: TagsTold) -> TagsReport {
        TagsReport {
            standing,
            rules: BTreeMap::from([
                ("claude-code".to_owned(), 1),
                ("antigravity-cli".to_owned(), 0),
                ("opencode".to_owned(), 0),
            ]),
        }
    }

    fn said(standing: TagsStanding) -> TagsReport {
        report(TagsTold::Said(standing))
    }

    /// The lines of what was printed, each parsed.
    fn lines(out: &[u8]) -> Vec<Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// An `ask` that answers these in order, and counts its calls.
    fn asking(
        mut answers: VecDeque<TagsReport>,
        calls: &mut u32,
    ) -> impl FnMut() -> anyhow::Result<TagsReport> + '_ {
        move || {
            *calls += 1;
            answers
                .pop_front()
                .ok_or_else(|| anyhow!("asked more often than the case expected"))
        }
    }

    const PAUSE: Duration = Duration::from_millis(1);

    #[test]
    fn one_question_prints_the_answer_and_succeeds_for_each_standing() {
        for (told, text) in [
            (
                TagsTold::Said(TagsStanding::NotThrough),
                json!("not-through"),
            ),
            (TagsTold::Said(TagsStanding::Changing), json!("changing")),
            (TagsTold::Said(TagsStanding::Current), json!("current")),
            (TagsTold::NotSaid, Value::Null),
        ] {
            let mut calls = 0;
            let mut out = Vec::new();
            answer(
                asking(VecDeque::from([report(told)]), &mut calls),
                None,
                &mut out,
            )
            .unwrap();
            assert_eq!(calls, 1);
            assert_eq!(
                lines(&out),
                [json!({
                    "standing": text,
                    "rules": {"claude-code": 1, "antigravity-cli": 0, "opencode": 0}
                })]
            );
        }
    }

    #[test]
    fn a_wait_asks_again_until_the_tags_are_current_and_prints_the_last_answer_only() {
        let mut calls = 0;
        let mut out = Vec::new();
        answer(
            asking(
                VecDeque::from([
                    said(TagsStanding::NotThrough),
                    said(TagsStanding::Changing),
                    report(TagsTold::NotSaid),
                    said(TagsStanding::Current),
                ]),
                &mut calls,
            ),
            Some((PAUSE, Duration::from_secs(30))),
            &mut out,
        )
        .unwrap();
        assert_eq!(calls, 4);
        let printed = lines(&out);
        assert_eq!(printed.len(), 1);
        assert_eq!(printed[0]["standing"], "current");
    }

    #[test]
    fn a_wait_that_is_answered_current_at_once_asks_once() {
        let mut calls = 0;
        let mut out = Vec::new();
        answer(
            asking(VecDeque::from([said(TagsStanding::Current)]), &mut calls),
            Some((PAUSE, Duration::from_secs(30))),
            &mut out,
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(lines(&out).len(), 1);
    }

    #[test]
    fn a_wait_whose_time_runs_out_prints_the_last_answer_and_fails() {
        let mut out = Vec::new();
        let mut calls = 0;
        let mut ask = || {
            calls += 1;
            Ok(said(TagsStanding::Changing))
        };
        let error = answer(&mut ask, Some((PAUSE, Duration::from_millis(20))), &mut out)
            .expect_err("the tags never became current");
        assert!(error.to_string().contains("were not current"), "{error}");
        assert!(
            calls >= 2,
            "it asked again before the time ran out: {calls}"
        );
        let printed = lines(&out);
        assert_eq!(printed.len(), 1, "the last answer, once");
        assert_eq!(printed[0]["standing"], "changing");
    }

    #[test]
    fn a_request_that_fails_ends_the_command_with_nothing_printed_also_in_a_wait() {
        for wait in [None, Some((PAUSE, Duration::from_secs(30)))] {
            let mut out = Vec::new();
            let mut calls = 0;
            let mut ask = || {
                calls += 1;
                Err(anyhow!("the request failed"))
            };
            let error = answer(&mut ask, wait, &mut out).expect_err("the request failed");
            assert_eq!(error.to_string(), "the request failed");
            assert_eq!(calls, 1, "not asked again");
            assert!(out.is_empty());
        }
    }
}
