//! `sesslog search`: the entries whose raw text holds a text and that have the
//! tags asked for, newest first by arrival or by time, one JSON line each.
//!
//! The command runs the storage port's `search`, or `search_by_time` for
//! `--order time`, and pages it as `scan` pages a session: it asks for pages of
//! at most the page size it is given (999 for the command), goes on with the
//! cursor of the page, and stops at the end of the results or at the number the
//! user asked for. The matching is the store's ([`SearchQuery`]): the entry's
//! search text (`Raw::search_text`: the raw bytes as UTF-8 with invalid
//! sequences replaced and NUL characters removed) contains the search text,
//! ASCII letters compared without regard to case; the entry passes the filter
//! (source, host, profile, session, a window of time); and the entry has the
//! tags of `--tag` and its session those of `--session-tag`, of either origin.
//! How a store treats the case of letters outside ASCII is not specified. This
//! module prints; `cli::run` builds the query from the flags' values.
//!
//! # Flow
//!
//! ```text
//! SearchQuery (text or none, filter, tag filters; built by cli::run from the flags)
//!   │
//!   └─> loop: store.search / store.search_by_time (vault, query, min(remaining, 999), before)
//!         │       ──> for each entry of the page, in the store's order:
//!         │             hit view ──> one JSON line      (--full: the entry as `scan` prints it)
//!         │     before = page.next(), stop when it is None or `limit` entries are printed
//!         ▼
//!       the number printed
//! ```
//!
//! A hit is printed as one JSON object with these keys, all always present:
//! `ingest_seq` (the arrival number), `time` (the entry's event time, else its
//! observed time, which is the time the search window is placed by and a search
//! by time orders by), `source`, `host`, `profile` (or `null`), `session`,
//! `entry_id` (the text `get` takes) and `excerpt`: the raw text around the
//! first place the search text is found, at most 80 characters before it and
//! after it, with `...` where the text was cut. The excerpt is cut from the
//! entry's search text, as the store's search reads it, and the hit is found
//! with `SearchText::find`; a search by tags alone, with no text, shows the
//! start of the text.
//!
//! # Invariants
//!
//! - **The results are the store's, in the store's order.** Nothing is
//!   filtered, sorted or deduplicated here, so the same query gives the same
//!   lines whether the store is the service or the in-memory one.
//! - **At most `limit` hits are printed** and a page is never asked for more
//!   than are still wanted, so a small limit reads a small page.
//! - **An excerpt is a cut of the search text** at character boundaries, never
//!   inside a character; it holds the hit. When `find` does not find the text
//!   in an entry the store returned (a store may fold letters outside ASCII), or
//!   there is no text, the excerpt is the start of the search text.
//! - Output is JSON on standard output, one document on each line; every message
//!   is on standard error.
//! - **A search by a tag says when the tags are not said to be current.** When
//!   the search filtered by a tag (`--tag` or `--session-tag`) and the answers of
//!   the service did not all say that its derived tags are current, or said
//!   nothing (a service older than the header), [`warn_tags`] writes one line on
//!   standard error after the hits, with what the service said. The hits, the
//!   order and the exit code are the same with and without it; the module reads
//!   what the answers said from the client (`HttpStore::search_tags_told`) in
//!   `cli::run`, and stays generic over the port.
//!
//! # Errors
//!
//! `searching failed`: the store could not answer; the client's error carries its
//! own fix (a key without the scope `read` is a `403`). A search text that is
//! empty after trimming, holds a NUL character or is over 1024 bytes, a tag that
//! is not `name=value`, an order that is neither `arrival` nor `time`, and no
//! text with no tag are usage errors before the command starts, and a window
//! that holds no time (`--since` not before `--until`) is refused before
//! anything is sent.

use std::io::Write;
use std::num::NonZeroU32;

use anyhow::Context;
use serde::Serialize;
use sesslog::app::{SearchQuery, SearchText, Store, StoredEntry, TagsStanding, TagsTold};
use sesslog::domain::VaultId;
use sesslog::infra::stream::time_to_text;
use sesslog::infra::wire::tags_standing_to_text;

use super::store::{BlockingStore, EntryView, id_text, nonzero, write_json};

/// The characters of the raw text an excerpt keeps before and after the hit.
const CONTEXT: usize = 80;

/// What is printed for a hit.
#[derive(Debug, Serialize)]
struct HitView {
    ingest_seq: i64,
    time: String,
    source: &'static str,
    host: String,
    profile: Option<String>,
    session: String,
    entry_id: String,
    excerpt: String,
}

impl HitView {
    fn new(stored: &StoredEntry, needle: Option<&SearchText>) -> Self {
        let entry = stored.entry();
        Self {
            ingest_seq: stored.ingest_seq().get(),
            time: time_to_text(entry.effective_time()),
            source: entry.source().as_str(),
            host: entry.host().as_str().to_owned(),
            profile: entry.profile().map(|profile| profile.as_str().to_owned()),
            session: entry.session().as_str().to_owned(),
            entry_id: id_text(entry.entry_id()),
            excerpt: excerpt(&entry.raw().search_text(), needle, CONTEXT),
        }
    }
}

/// The cut of `text` around the first place `needle` is found
/// ([`SearchText::find`]: ASCII letters compared without regard to case), with up
/// to `context` characters on each side and `...` where the text goes on.
///
/// A store may also fold the case of letters outside ASCII, so an entry it
/// returns can hold the text only in a form `find` does not take for a match.
/// Then, and for a search by tags alone, which has no text, the excerpt is the
/// first `2 * context` characters of the text.
fn excerpt(text: &str, needle: Option<&SearchText>, context: usize) -> String {
    let Some(hit) = needle.and_then(|needle| needle.find(text)) else {
        let to = text
            .char_indices()
            .nth(2 * context)
            .map_or(text.len(), |(at, _)| at);
        let mut out = text.get(..to).unwrap_or("").to_owned();
        if to < text.len() {
            out.push_str("...");
        }
        return out;
    };
    let (start, end) = (hit.start, hit.end);
    let before = text.get(..start).unwrap_or("");
    let after = text.get(end..).unwrap_or("");
    let from = before
        .char_indices()
        .rev()
        .nth(context.saturating_sub(1))
        .map_or(0, |(at, _)| at);
    let to = after
        .char_indices()
        .nth(context)
        .map_or(after.len(), |(at, _)| at);
    let mut out = String::new();
    if from > 0 {
        out.push_str("...");
    }
    out.push_str(before.get(from..).unwrap_or(""));
    out.push_str(text.get(start..end).unwrap_or(""));
    out.push_str(after.get(..to).unwrap_or(""));
    if to < after.len() {
        out.push_str("...");
    }
    out
}

/// The order the hits are listed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    /// Newest first by arrival: the store's `search`.
    Arrival,
    /// Newest first by time: the store's `search_by_time`.
    Time,
}

/// How many hits are printed, in pages of what size, and in which form.
#[derive(Debug, Clone, Copy)]
pub(super) struct Listing {
    /// The most hits printed.
    pub(super) limit: u32,
    /// The most hits asked for in one page.
    pub(super) page: NonZeroU32,
    /// Each hit printed as `scan` prints an entry, in place of its excerpt.
    pub(super) full: bool,
}

impl Listing {
    /// Prints the hits of the pages `fetch` reads, each page asked for with at
    /// most the hits still wanted and the cursor of the page before, until the
    /// results end or `limit` are printed. It returns how many were printed.
    fn pages<C>(
        self,
        needle: Option<&SearchText>,
        out: &mut dyn Write,
        mut fetch: impl FnMut(NonZeroU32, Option<C>) -> anyhow::Result<(Vec<StoredEntry>, Option<C>)>,
    ) -> anyhow::Result<u64> {
        let mut remaining = u64::from(self.limit);
        let mut printed = 0_u64;
        let mut before = None;
        while remaining > 0 {
            let wanted = u32::try_from(remaining).map_or(u32::MAX, |wanted| wanted);
            let ask: NonZeroU32 = nonzero(wanted.min(self.page.get()));
            let (hits, next) = fetch(ask, before)?;
            for stored in &hits {
                if self.full {
                    write_json(out, &EntryView::new(stored))?;
                } else {
                    write_json(out, &HitView::new(stored, needle))?;
                }
                printed += 1;
                remaining = remaining.saturating_sub(1);
            }
            before = next;
            if before.is_none() {
                break;
            }
        }
        Ok(printed)
    }
}

/// The one line `sesslog search` writes on standard error after its hits, when
/// it filtered by a tag and the service did not say that its derived tags are
/// current: `told` is what the answers of its searches by a tag said, the
/// weakest of them, or `None` when it made none. It says what the service said,
/// or that it said nothing (a service older than the header), and what that may
/// mean for the hits. It writes nothing when the tags were said to be current
/// or when the search filtered by no tag, and it changes neither the hits nor
/// the exit code.
pub(super) fn warn_tags(told: Option<TagsTold>, err: &mut dyn Write) -> anyhow::Result<()> {
    let said = match told {
        None | Some(TagsTold::Said(TagsStanding::Current)) => return Ok(()),
        Some(TagsTold::NotSaid) => "it said nothing".to_owned(),
        Some(TagsTold::Said(standing)) => format!("it said {}", tags_standing_to_text(standing)),
    };
    writeln!(
        err,
        "sesslog: the service does not say that its derived tags are current ({said}); \
         a search by a tag may miss entries or answer from tags of older rules"
    )?;
    Ok(())
}

/// The body of `sesslog search`: the hits of `query` in `vault`, newest first
/// in `order`, at most `listing.limit`, as JSON lines, read in pages of at most
/// `listing.page`. With `listing.full` each is printed as `scan` prints an
/// entry. It returns how many were printed.
pub(super) fn search<S: Store>(
    store: &BlockingStore<S>,
    vault: VaultId,
    query: &SearchQuery,
    order: Order,
    listing: Listing,
    out: &mut dyn Write,
) -> anyhow::Result<u64> {
    let needle = query.text();
    let printed = match order {
        Order::Arrival => listing.pages(needle, out, |ask, before| {
            let hits = store
                .search(vault, query, ask, before)
                .context("searching failed")?;
            let next = hits.next();
            Ok((hits.into_entries(), next))
        })?,
        Order::Time => listing.pages(needle, out, |ask, before| {
            let hits = store
                .search_by_time(vault, query, ask, before)
                .context("searching failed")?;
            let next = hits.next();
            Ok((hits.into_entries(), next))
        })?,
    };
    out.flush()?;
    Ok(printed)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sesslog::app::{SearchFilter, SearchText};
    use sesslog::domain::{Entry, Source, TagFilter};

    use super::super::store::ENTRY_PAGE;
    use super::super::store::fixtures::{entry, memory, put, time, vault};
    use super::*;

    fn query(text: &str) -> SearchQuery {
        SearchQuery::new(SearchText::new(text).unwrap(), SearchFilter::default())
    }

    fn needle(text: &str) -> SearchText {
        SearchText::new(text).unwrap()
    }

    fn page(size: u32) -> NonZeroU32 {
        NonZeroU32::new(size).unwrap()
    }

    fn listing(limit: u32, page: NonZeroU32, full: bool) -> Listing {
        Listing { limit, page, full }
    }

    fn lines(out: &[u8]) -> Vec<Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn seqs(out: &[u8]) -> Vec<i64> {
        lines(out)
            .iter()
            .map(|hit| hit["ingest_seq"].as_i64().unwrap())
            .collect()
    }

    #[test]
    fn an_excerpt_holds_the_hit_and_its_surroundings_and_marks_the_cuts() {
        let needle_text = needle("needle");
        let found = Some(&needle_text);
        assert_eq!(excerpt("abc needle def", found, 80), "abc needle def");
        assert_eq!(
            excerpt("abcdef NEEDLE ghijkl", found, 3),
            "...ef NEEDLE gh..."
        );
        // No cut at either end, or at one end only.
        assert_eq!(excerpt("needle xyz", found, 10), "needle xyz");
        assert_eq!(excerpt("xx needle yyyyyy", found, 3), "xx needle yy...");
        // The first hit is the one shown.
        assert_eq!(excerpt("a-b-a-b", Some(&needle("b")), 1), "...-b-...");
        // The cut is at characters, not bytes.
        assert_eq!(
            excerpt("日本語の検索語です", Some(&needle("検索")), 2),
            "...語の検索語で..."
        );
        // A text the store returned without a match of this comparison gives its
        // start, and so does a search with no text.
        assert_eq!(excerpt("abcdef", Some(&needle("zzz")), 2), "abcd...");
        assert_eq!(excerpt("abcdef", None, 2), "abcd...");
        assert_eq!(excerpt("abc", None, 2), "abc");
    }

    #[test]
    fn the_hits_are_printed_newest_first_with_their_place_and_an_excerpt() {
        let store = memory();
        put(
            &store,
            vec![
                entry(
                    "s1",
                    "main",
                    "line:1",
                    1,
                    br#"{"text":"Run cargo test now"}"#,
                ),
                entry("s1", "main", "line:2", 2, br#"{"text":"nothing here"}"#),
                entry("s2", "main", "line:1", 1, br#"{"text":"CARGO TEST again"}"#),
            ],
        );
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("cargo test"),
            Order::Arrival,
            listing(10, ENTRY_PAGE, false),
            &mut out,
        )
        .unwrap();
        assert_eq!(printed, 2);
        let hits = lines(&out);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0]["ingest_seq"], 3);
        assert_eq!(hits[0]["session"], "s2");
        assert_eq!(hits[1]["ingest_seq"], 1);
        assert_eq!(hits[1]["session"], "s1");
        for hit in &hits {
            assert_eq!(hit["source"], "claude-code");
            assert_eq!(hit["host"], "host-a");
            assert!(hit["profile"].is_null());
            assert_eq!(hit["time"], "2023-11-14T22:13:20.000001Z");
            assert!(hit["entry_id"].as_str().is_some());
        }
        assert_eq!(hits[1]["excerpt"], r#"{"text":"Run cargo test now"}"#);
    }

    #[test]
    fn a_limit_stops_the_listing() {
        let store = memory();
        let made: Vec<Entry> = (1..=5)
            .map(|n| entry("s1", "main", &format!("line:{n}"), n, b"hit"))
            .collect();
        put(&store, made);
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("hit"),
            Order::Arrival,
            listing(3, ENTRY_PAGE, false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 3);
        assert_eq!(seqs(&out), [5, 4, 3]);
    }

    #[test]
    fn a_second_page_is_followed_to_the_end_or_to_the_limit() {
        let store = memory();
        let made: Vec<Entry> = (1..=5)
            .map(|n| entry("s1", "main", &format!("line:{n}"), n, b"hit"))
            .collect();
        put(&store, made);
        // Pages of two: three reads for five hits.
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("hit"),
            Order::Arrival,
            listing(100, page(2), false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 5);
        assert_eq!(seqs(&out), [5, 4, 3, 2, 1]);

        // A limit that ends inside the second page.
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("hit"),
            Order::Arrival,
            listing(3, page(2), false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 3);
        assert_eq!(seqs(&out), [5, 4, 3]);
    }

    #[test]
    fn a_filter_narrows_the_hits_and_no_hit_prints_nothing() {
        let store = memory();
        put(
            &store,
            vec![
                entry("s1", "main", "line:1", 1, b"needle"),
                entry("s2", "main", "line:1", 1, b"needle"),
            ],
        );
        let filter = SearchFilter::new(
            Some(Source::ClaudeCode),
            None,
            None,
            Some(sesslog::domain::SessionId::new("s1").unwrap()),
            None,
            None,
        )
        .unwrap();
        let narrowed = SearchQuery::new(SearchText::new("needle").unwrap(), filter);
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &narrowed,
            Order::Arrival,
            listing(10, ENTRY_PAGE, false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 1);
        assert_eq!(lines(&out)[0]["session"], "s1");

        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("absent"),
            Order::Arrival,
            listing(10, ENTRY_PAGE, false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 0);
        assert!(out.is_empty());
    }

    #[test]
    fn full_prints_the_entry_as_scan_prints_it() {
        let store = memory();
        put(
            &store,
            vec![entry("s1", "main", "line:1", 1, b"needle in a line")],
        );
        let mut out = Vec::new();
        search(
            &store,
            vault(),
            &query("needle"),
            Order::Arrival,
            listing(10, ENTRY_PAGE, true),
            &mut out,
        )
        .unwrap();
        let view = &lines(&out)[0];
        assert_eq!(view["raw"], "needle in a line");
        assert_eq!(view["raw_encoding"], "utf8");
        assert_eq!(view["slot"], "line:1");
        assert_eq!(view["ingest_seq"], 1);
    }

    #[test]
    fn a_raw_that_is_not_utf8_is_searched_and_shown_by_its_search_text() {
        let store = memory();
        let raw = [b'a', 0xFF, b' ', b'h', b'i', b't', 0, b'!'];
        put(&store, vec![entry("s1", "main", "line:1", 1, &raw)]);
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("hit!"),
            Order::Arrival,
            listing(10, ENTRY_PAGE, false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 1);
        // The invalid byte is replaced and the NUL character is removed.
        assert_eq!(lines(&out)[0]["excerpt"], "a\u{FFFD} hit!");
    }

    #[test]
    fn the_order_by_time_follows_the_effective_time_across_pages() {
        let store = memory();
        let at = |n: i64, event: i64| {
            let made = entry("s1", "main", &format!("line:{n}"), n, b"hit");
            let mut parts = made.into_parts();
            parts.event_time = Some(time(event));
            Entry::new(parts)
        };
        // Arrival 1 to 4; by time: 3, 1, 4, 2.
        put(&store, vec![at(1, 300), at(2, 100), at(3, 400), at(4, 200)]);
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &query("hit"),
            Order::Time,
            listing(10, page(1), false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 4);
        assert_eq!(seqs(&out), [3, 1, 4, 2]);
        assert_eq!(lines(&out)[0]["time"], "1970-01-01T00:00:00.000400Z");
    }

    #[test]
    fn a_search_by_tags_alone_prints_the_start_of_each_hit() {
        let store = memory();
        put(
            &store,
            vec![
                entry(
                    "s1",
                    "main",
                    "line:1",
                    1,
                    br#"{"type":"user","message":{"role":"user","content":"hello"}}"#,
                ),
                entry("s1", "main", "line:2", 2, br#"{"type":"mode","mode":"x"}"#),
            ],
        );
        let tags: TagFilter = ["speaker=user".parse().unwrap()].into_iter().collect();
        let by_tags =
            SearchQuery::tagged(None, SearchFilter::default(), tags, TagFilter::new()).unwrap();
        let mut out = Vec::new();
        let printed = search(
            &store,
            vault(),
            &by_tags,
            Order::Arrival,
            listing(10, ENTRY_PAGE, false),
            &mut out,
        );
        assert_eq!(printed.unwrap(), 1);
        let hit = &lines(&out)[0];
        assert_eq!(hit["ingest_seq"], 1);
        assert_eq!(
            hit["excerpt"],
            r#"{"type":"user","message":{"role":"user","content":"hello"}}"#
        );
    }

    fn notice(told: Option<TagsTold>) -> String {
        let mut err = Vec::new();
        warn_tags(told, &mut err).unwrap();
        String::from_utf8(err).unwrap()
    }

    #[test]
    fn a_line_on_standard_error_when_the_tags_are_not_said_to_be_current() {
        // No search by a tag, or the service said the tags are current: no line.
        assert_eq!(notice(None), "");
        assert_eq!(notice(Some(TagsTold::Said(TagsStanding::Current))), "");
        // Anything else is one line, with what the service said.
        for (told, said) in [
            (
                TagsTold::Said(TagsStanding::NotThrough),
                "it said not-through",
            ),
            (TagsTold::Said(TagsStanding::Changing), "it said changing"),
            (TagsTold::NotSaid, "it said nothing"),
        ] {
            let line = notice(Some(told));
            assert!(line.ends_with('\n'), "{line:?}");
            assert_eq!(line.lines().count(), 1, "{line:?}");
            assert!(line.contains(said), "{line}");
            assert!(
                line.contains("does not say that its derived tags are current"),
                "{line}"
            );
            assert!(line.contains("miss entries"), "{line}");
        }
    }
}
