//! What a read asks for: the session scan, the range filter and the search.
//!
//! Each is a value with a rule of its own, and the rule is written here once.
//! A store that selects in its backend writes the same rule there, and the
//! contract suite checks that it does.
//!
//! A search reads the tags a store keeps beside the entries
//! ([`TagFilter`](crate::domain::TagFilter)), so its rule takes the tags of the
//! entry and of its session as arguments: the entry alone does not hold them.

use std::ops::Range;

use crate::domain::{
    DomainError, Entry, Host, Profile, SessionId, Source, StreamId, TagFilter, Tags, Timestamp,
    ValueKind, check_label,
};

/// Which session a session scan reads, and optionally which of its streams.
///
/// Every field is a checked type and no rule spans them, so the fields are
/// public.
///
/// [`SessionScan::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionScan {
    /// The harness the session came from.
    pub source: Source,
    /// The session, as the harness calls it.
    pub session: SessionId,
    /// Restricts the scan to one stream of the session; `None` reads them all.
    pub stream: Option<StreamId>,
}

impl SessionScan {
    /// Whether the entry is in the scan: it has the source and the session of
    /// the scan, and the stream too when the scan names one.
    pub fn matches(&self, entry: &Entry) -> bool {
        entry.source() == self.source
            && entry.session() == &self.session
            && self
                .stream
                .as_ref()
                .is_none_or(|stream| stream == entry.stream())
    }
}

/// A half-open window of time was empty or reversed.
///
/// `since` is the first time the window holds and `until` the first time it no
/// longer holds, so `since` must be before `until`. Pass the two the right way
/// round, or leave one out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the window {since:?} until {until:?} holds no time: since must be before until")]
pub struct EmptyWindow {
    /// The start that was given, which the window holds.
    pub since: Timestamp,
    /// The end that was given, which the window does not hold.
    pub until: Timestamp,
}

/// The half-open window `since` (held) to `until` (not held) that a range scan
/// and a search select by, either bound being optional. It is the one
/// statement of the window rule: its bounds are checked when it is built, and
/// an entry is placed in it by its effective time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Window {
    since: Option<Timestamp>,
    until: Option<Timestamp>,
}

impl Window {
    /// Builds a window. When both times are given and `since` is not before
    /// `until`, it holds no time and is refused as [`EmptyWindow`].
    fn new(since: Option<Timestamp>, until: Option<Timestamp>) -> Result<Self, EmptyWindow> {
        match (since, until) {
            (Some(since), Some(until)) if since >= until => Err(EmptyWindow { since, until }),
            _ => Ok(Self { since, until }),
        }
    }

    /// Whether the entry's [effective time](Entry::effective_time) is in the
    /// window.
    fn holds(&self, entry: &Entry) -> bool {
        let time = entry.effective_time();
        self.since.is_none_or(|since| time >= since) && self.until.is_none_or(|until| time < until)
    }
}

/// Which entries a range scan returns.
///
/// An entry matches when its source is the one given (if any) and its
/// [effective time](Entry::effective_time) is in the window `since` (held)
/// to `until` (not held), either bound being optional. The default filter
/// matches every entry. A window that holds no time cannot be built, so a scan
/// is never given one.
///
/// [`RangeFilter::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RangeFilter {
    source: Option<Source>,
    window: Window,
}

impl RangeFilter {
    /// Builds a filter. When both times are given and `since` is not before
    /// `until`, the window holds no time and is refused as [`EmptyWindow`].
    pub fn new(
        source: Option<Source>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> Result<Self, EmptyWindow> {
        Ok(Self {
            source,
            window: Window::new(since, until)?,
        })
    }

    /// The source entries must come from, or `None` for any.
    pub fn source(&self) -> Option<Source> {
        self.source
    }

    /// The first time the window holds, or `None` for no lower bound.
    pub fn since(&self) -> Option<Timestamp> {
        self.window.since
    }

    /// The first time the window does not hold, or `None` for no upper bound.
    pub fn until(&self) -> Option<Timestamp> {
        self.window.until
    }

    /// Whether the entry is in the filter.
    pub fn matches(&self, entry: &Entry) -> bool {
        self.source.is_none_or(|source| source == entry.source()) && self.window.holds(entry)
    }
}

/// The text a search looks for in the raw text of entries.
///
/// It is not empty after trimming, holds no NUL character and is at most
/// [`SearchText::MAX_LEN`] bytes. The text is kept trimmed: leading and
/// trailing white space is not part of what is looked for.
///
/// [`SearchText::find`] is the rule of a match: the text is a substring,
/// compared without regard to ASCII letter case. How a store treats the case of
/// a letter outside ASCII is not specified by the port; the in-memory store
/// compares such letters exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SearchText(String);

impl SearchText {
    /// The most bytes a search text holds: 1024.
    pub const MAX_LEN: usize = 1024;

    /// The one place a text becomes a search text. The text is trimmed, and
    /// then refused with [`DomainError::Empty`], [`DomainError::TooLong`] or
    /// [`DomainError::ContainsNul`] when it breaks the rule.
    pub fn new(text: &str) -> Result<Self, DomainError> {
        let text = text.trim();
        check_label(ValueKind::SearchText, text, Self::MAX_LEN)?;
        Ok(Self(text.to_owned()))
    }

    /// The text, trimmed.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The byte range of the first match of the text in `text`, ASCII letters
    /// compared without regard to case, or `None` when it is not there.
    ///
    /// The comparison is by bytes, and that is exact for UTF-8: a byte that is
    /// not ASCII is compared as it is, and no such byte is both the first byte
    /// of a character and the continuation of another, so a match starts and
    /// ends on character boundaries and the range slices `text`.
    pub fn find(&self, text: &str) -> Option<Range<usize>> {
        let needle = self.0.as_bytes();
        let start = text
            .as_bytes()
            .windows(needle.len())
            .position(|window| window.eq_ignore_ascii_case(needle))?;
        Some(start..start + needle.len())
    }

    /// Whether `text` holds the text: `self.find(text).is_some()`.
    pub fn is_in(&self, text: &str) -> bool {
        self.find(text).is_some()
    }
}

/// Which entries a search considers besides the text: where they came from and
/// when they happened.
///
/// An entry passes when each field that is given is equal to the entry's, and
/// its [effective time](Entry::effective_time) is in the window `since` (held)
/// to `until` (not held), either bound being optional, as for a
/// [`RangeFilter`]. The default filter passes every entry. A window that holds
/// no time cannot be built.
///
/// [`SearchFilter::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchFilter {
    source: Option<Source>,
    host: Option<Host>,
    profile: Option<Profile>,
    session: Option<SessionId>,
    window: Window,
}

impl SearchFilter {
    /// Builds a filter. When both times are given and `since` is not before
    /// `until`, the window holds no time and is refused as [`EmptyWindow`].
    pub fn new(
        source: Option<Source>,
        host: Option<Host>,
        profile: Option<Profile>,
        session: Option<SessionId>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> Result<Self, EmptyWindow> {
        Ok(Self {
            source,
            host,
            profile,
            session,
            window: Window::new(since, until)?,
        })
    }

    /// The source entries must come from, or `None` for any.
    pub fn source(&self) -> Option<Source> {
        self.source
    }

    /// The host entries must have been read on, or `None` for any.
    pub fn host(&self) -> Option<&Host> {
        self.host.as_ref()
    }

    /// The profile entries must have been read under, or `None` for any. An
    /// entry with no profile never has the profile a filter names.
    pub fn profile(&self) -> Option<&Profile> {
        self.profile.as_ref()
    }

    /// The session entries must belong to, or `None` for any. The session is
    /// the harness's text, so it is told apart from another harness's by the
    /// source, which the filter may name too.
    pub fn session(&self) -> Option<&SessionId> {
        self.session.as_ref()
    }

    /// The first time the window holds, or `None` for no lower bound.
    pub fn since(&self) -> Option<Timestamp> {
        self.window.since
    }

    /// The first time the window does not hold, or `None` for no upper bound.
    pub fn until(&self) -> Option<Timestamp> {
        self.window.until
    }

    /// Whether the entry passes the filter.
    pub fn matches(&self, entry: &Entry) -> bool {
        self.source.is_none_or(|source| source == entry.source())
            && self.host.as_ref().is_none_or(|host| host == entry.host())
            && self
                .profile
                .as_ref()
                .is_none_or(|profile| Some(profile) == entry.profile())
            && self
                .session
                .as_ref()
                .is_none_or(|session| session == entry.session())
            && self.window.holds(entry)
    }
}

/// A search without a text was given no tag filter, so it would ask for every
/// entry. Give a text, or a tag of the entry or of its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a search without a text needs a tag of the entry or of its session")]
pub struct NothingToFind;

/// Whether a search filters by a tag, and by which kind: the tags of the entry,
/// the tags of its session, both, or neither.
///
/// [`SearchQuery::tag_filters`] is the one place that says it. The service's
/// handler of the search uses it to decide whether the answer tells where the
/// derived tags stand, and the client uses it to decide which searches it
/// keeps what they were told for, and which capability a search needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagFilters {
    /// The search filters by no tag.
    None,
    /// The search filters by tags of the entry only.
    Entry,
    /// The search filters by tags of the session of the entry only.
    Session,
    /// The search filters by tags of the entry and of its session.
    Both,
}

/// What a search asks for: a text to find in the raw text of entries, the
/// filter the entries must pass, and the tags the entries and their sessions
/// must have.
///
/// An entry matches when [`Raw::search_text`](crate::domain::Raw::search_text)
/// of its raw bytes contains the text ([`SearchText::find`]; ASCII letters
/// compared without regard to case), it passes the filter, its tags pass
/// [`SearchQuery::tags`] and its session's tags pass
/// [`SearchQuery::session_tags`] ([`TagFilter::matches`], over the tags of
/// every origin). The search text is the bytes read as UTF-8 with invalid
/// sequences replaced, and every NUL character removed, so a text can match
/// across a NUL. How a store treats the case of letters outside ASCII is not
/// specified; the in-memory store compares them exactly.
///
/// The text may be left out when a tag filter is given
/// ([`SearchQuery::tagged`]); a query that has neither cannot be built, so a
/// search always asks for something.
///
/// [`SearchQuery::matches`] is the rule. A store that selects in its backend
/// writes the same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    text: Option<SearchText>,
    filter: SearchFilter,
    tags: TagFilter,
    session_tags: TagFilter,
}

impl SearchQuery {
    /// A search for a text that passes the filter, with no tag filter. It
    /// cannot fail: each part is a checked type and no rule spans them.
    pub fn new(text: SearchText, filter: SearchFilter) -> Self {
        Self {
            text: Some(text),
            filter,
            tags: TagFilter::new(),
            session_tags: TagFilter::new(),
        }
    }

    /// A search with tag filters, and a text or none. Without a text, one of
    /// the two tag filters must want something, or the query is refused with
    /// [`NothingToFind`].
    pub fn tagged(
        text: Option<SearchText>,
        filter: SearchFilter,
        tags: TagFilter,
        session_tags: TagFilter,
    ) -> Result<Self, NothingToFind> {
        if text.is_none() && tags.is_empty() && session_tags.is_empty() {
            return Err(NothingToFind);
        }
        Ok(Self {
            text,
            filter,
            tags,
            session_tags,
        })
    }

    /// The text to find, or `None` for a search by tags alone.
    pub fn text(&self) -> Option<&SearchText> {
        self.text.as_ref()
    }

    /// The filter the entries must pass.
    pub fn filter(&self) -> &SearchFilter {
        &self.filter
    }

    /// The tags an entry must have.
    pub fn tags(&self) -> &TagFilter {
        &self.tags
    }

    /// The tags the session of an entry must have.
    pub fn session_tags(&self) -> &TagFilter {
        &self.session_tags
    }

    /// Whether the query filters by a tag, and by which kind. The one place
    /// that asks it: the handler of the search and the client both use it.
    pub fn tag_filters(&self) -> TagFilters {
        match (!self.tags.is_empty(), !self.session_tags.is_empty()) {
            (false, false) => TagFilters::None,
            (true, false) => TagFilters::Entry,
            (false, true) => TagFilters::Session,
            (true, true) => TagFilters::Both,
        }
    }

    /// Whether the entry matches the query, given its tags and its session's
    /// tags, one set for each origin.
    pub fn matches(&self, entry: &Entry, tags: &[&Tags], session_tags: &[&Tags]) -> bool {
        self.filter.matches(entry)
            && self.tags.matches(tags)
            && self.session_tags.matches(session_tags)
            && self
                .text
                .as_ref()
                .is_none_or(|text| text.is_in(&entry.raw().search_text()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{
        entry, entry_at, entry_in, entry_with_raw, session, stream, time, tweak,
    };
    use super::*;

    fn session_scan(source: Source, session_text: &str, stream_text: Option<&str>) -> SessionScan {
        SessionScan {
            source,
            session: session(session_text),
            stream: stream_text.map(stream),
        }
    }

    #[test]
    fn scan_without_a_stream_matches_every_stream_of_its_session() {
        let scan = session_scan(Source::ClaudeCode, "s1", None);
        assert!(scan.matches(&entry_in(Source::ClaudeCode, "s1", "main")));
        assert!(scan.matches(&entry_in(Source::ClaudeCode, "s1", "side")));
    }

    #[test]
    fn scan_with_a_stream_matches_that_stream_only() {
        let scan = session_scan(Source::ClaudeCode, "s1", Some("main"));
        assert!(scan.matches(&entry_in(Source::ClaudeCode, "s1", "main")));
        assert!(!scan.matches(&entry_in(Source::ClaudeCode, "s1", "side")));
    }

    #[test]
    fn scan_matches_its_session_and_its_source_only() {
        let scan = session_scan(Source::ClaudeCode, "s1", None);
        assert!(!scan.matches(&entry_in(Source::ClaudeCode, "s9", "main")));
        assert!(!scan.matches(&entry_in(Source::OpenCode, "s1", "main")));
        // A matching stream does not make up for another session.
        let with_stream = session_scan(Source::ClaudeCode, "s1", Some("main"));
        assert!(!with_stream.matches(&entry_in(Source::ClaudeCode, "s9", "main")));
    }

    #[test]
    fn filter_new_refuses_a_window_that_holds_no_time() {
        let (a, b) = (time(10), time(20));
        assert_eq!(
            RangeFilter::new(None, Some(a), Some(a)),
            Err(EmptyWindow { since: a, until: a })
        );
        assert_eq!(
            RangeFilter::new(None, Some(b), Some(a)),
            Err(EmptyWindow { since: b, until: a })
        );
        assert!(RangeFilter::new(None, Some(a), Some(b)).is_ok());
    }

    #[test]
    fn filter_new_accepts_one_bound_or_none_and_returns_what_it_was_given() {
        let t = time(10);
        let only_since = RangeFilter::new(None, Some(t), None).unwrap();
        assert_eq!(only_since.since(), Some(t));
        assert_eq!(only_since.until(), None);
        let only_until = RangeFilter::new(Some(Source::OpenCode), None, Some(t)).unwrap();
        assert_eq!(only_until.source(), Some(Source::OpenCode));
        assert_eq!(only_until.since(), None);
        assert_eq!(only_until.until(), Some(t));
        assert_eq!(
            RangeFilter::new(None, None, None),
            Ok(RangeFilter::default())
        );
    }

    #[test]
    fn default_filter_matches_everything() {
        let filter = RangeFilter::default();
        assert!(filter.matches(&entry_at(Source::ClaudeCode, None, -1_000)));
        assert!(filter.matches(&entry_at(Source::OpenCode, Some(5), 0)));
    }

    #[test]
    fn filter_holds_since_and_not_until() {
        let filter = RangeFilter::new(None, Some(time(100)), Some(time(200))).unwrap();
        let at = |event: i64| filter.matches(&entry_at(Source::ClaudeCode, Some(event), 0));
        assert!(!at(99));
        assert!(at(100));
        assert!(at(199));
        assert!(!at(200));
    }

    #[test]
    fn filter_uses_the_observed_time_only_without_an_event_time() {
        let filter = RangeFilter::new(None, Some(time(100)), Some(time(200))).unwrap();
        // No event time: the observed time decides.
        assert!(filter.matches(&entry_at(Source::ClaudeCode, None, 150)));
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, None, 250)));
        // An event time: it decides, whatever the observed time says.
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, Some(50), 150)));
        assert!(filter.matches(&entry_at(Source::ClaudeCode, Some(150), 250)));
    }

    #[test]
    fn filter_by_source_keeps_that_source_only() {
        let filter = RangeFilter::new(Some(Source::OpenCode), None, None).unwrap();
        assert!(filter.matches(&entry_at(Source::OpenCode, None, 0)));
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, None, 0)));
    }

    #[test]
    fn search_text_is_trimmed_and_checked() {
        assert_eq!(SearchText::new("  foo bar \n").unwrap().as_str(), "foo bar");
        assert_eq!(SearchText::new("日本").unwrap().as_str(), "日本");
        for blank in ["", "   ", "\n\t "] {
            assert_eq!(
                SearchText::new(blank),
                Err(DomainError::Empty {
                    what: ValueKind::SearchText
                }),
                "{blank:?}"
            );
        }
        assert_eq!(
            SearchText::new("a\0b"),
            Err(DomainError::ContainsNul {
                what: ValueKind::SearchText,
                offset: 1,
            })
        );
        assert!(SearchText::new(&"x".repeat(1024)).is_ok());
        assert_eq!(
            SearchText::new(&"x".repeat(1025)),
            Err(DomainError::TooLong {
                what: ValueKind::SearchText,
                len: 1025,
                max: 1024,
            })
        );
        // The limit is on the trimmed text.
        assert!(SearchText::new(&format!(" {} ", "x".repeat(1024))).is_ok());
    }

    #[test]
    fn search_text_is_found_without_regard_to_ascii_case_only() {
        let found = |needle: &str, haystack: &str| SearchText::new(needle).unwrap().is_in(haystack);
        assert!(found("hello", "Say HeLLo there"));
        assert!(found("HELLO", "say hello there"));
        assert!(found("hello", "hello"));
        assert!(!found("hello", "hell"));
        assert!(!found("hello", ""));
        assert!(found("見直し", "設計の見直しをする"));
        assert!(found("設計", "設計の見直しをする"));
        assert!(!found("見直す", "設計の見直しをする"));
        // The in-memory store compares a letter outside ASCII exactly. This is
        // its choice, not the port's rule: another store may fold it.
        assert!(!found("é", "É"));
        assert!(found("é", "café"));
        // Inside a longer word counts, as for any substring.
        assert!(found("ell", "hello"));
    }

    #[test]
    fn search_filter_new_refuses_a_window_that_holds_no_time() {
        let (a, b) = (time(10), time(20));
        assert_eq!(
            SearchFilter::new(None, None, None, None, Some(b), Some(a)),
            Err(EmptyWindow { since: b, until: a })
        );
        assert!(SearchFilter::new(None, None, None, None, Some(a), Some(b)).is_ok());
        assert_eq!(
            SearchFilter::new(None, None, None, None, None, None),
            Ok(SearchFilter::default())
        );
    }

    #[test]
    fn search_filter_returns_what_it_was_given() {
        let filter = SearchFilter::new(
            Some(Source::OpenCode),
            Some(Host::new("h").unwrap()),
            Some(Profile::new("p").unwrap()),
            Some(session("s")),
            Some(time(1)),
            Some(time(2)),
        )
        .unwrap();
        assert_eq!(filter.source(), Some(Source::OpenCode));
        assert_eq!(filter.host(), Some(&Host::new("h").unwrap()));
        assert_eq!(filter.profile(), Some(&Profile::new("p").unwrap()));
        assert_eq!(filter.session(), Some(&session("s")));
        assert_eq!(filter.since(), Some(time(1)));
        assert_eq!(filter.until(), Some(time(2)));
    }

    #[test]
    fn search_filter_checks_each_field_that_is_given() {
        let with = |host: &str, profile: Option<&str>| {
            tweak(entry(1), |parts| {
                parts.host = Host::new(host).unwrap();
                parts.profile = profile.map(|p| Profile::new(p).unwrap());
            })
        };
        let by_host = SearchFilter::new(
            None,
            Some(Host::new("laptop").unwrap()),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(by_host.matches(&with("laptop", None)));
        assert!(!by_host.matches(&with("desktop", None)));

        let by_profile = SearchFilter::new(
            None,
            None,
            Some(Profile::new("work").unwrap()),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(by_profile.matches(&with("laptop", Some("work"))));
        assert!(!by_profile.matches(&with("laptop", Some("home"))));
        assert!(
            !by_profile.matches(&with("laptop", None)),
            "an entry with no profile has none to match"
        );

        let by_session =
            SearchFilter::new(None, None, None, Some(session("s2")), None, None).unwrap();
        assert!(by_session.matches(&entry_in(Source::ClaudeCode, "s2", "main")));
        assert!(!by_session.matches(&entry_in(Source::ClaudeCode, "s1", "main")));

        let by_source =
            SearchFilter::new(Some(Source::OpenCode), None, None, None, None, None).unwrap();
        assert!(by_source.matches(&entry_at(Source::OpenCode, None, 0)));
        assert!(!by_source.matches(&entry_at(Source::ClaudeCode, None, 0)));
    }

    #[test]
    fn search_filter_window_is_the_range_filter_window() {
        let filter =
            SearchFilter::new(None, None, None, None, Some(time(100)), Some(time(200))).unwrap();
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, Some(99), 150)));
        assert!(filter.matches(&entry_at(Source::ClaudeCode, Some(100), 0)));
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, Some(200), 150)));
        assert!(filter.matches(&entry_at(Source::ClaudeCode, None, 150)));
        assert!(!filter.matches(&entry_at(Source::ClaudeCode, None, 250)));
    }

    #[test]
    fn query_needs_the_text_and_the_filter() {
        let text = SearchText::new("needle").unwrap();
        let by_host = SearchFilter::new(
            None,
            Some(Host::new("host-a").unwrap()),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let query = SearchQuery::new(text.clone(), by_host.clone());
        assert_eq!(query.text(), Some(&text));
        assert_eq!(query.filter(), &by_host);
        assert!(query.tags().is_empty() && query.session_tags().is_empty());
        assert!(query.matches(&entry_with_raw(b"a NEEDLE in hay", 1), &[], &[]));
        assert!(!query.matches(&entry_with_raw(b"only hay", 1), &[], &[]));
        let other_host = tweak(entry_with_raw(b"a needle", 1), |parts| {
            parts.host = Host::new("host-b").unwrap();
        });
        assert!(!query.matches(&other_host, &[], &[]));
    }

    fn tag(text: &str) -> crate::domain::Tag {
        text.parse().unwrap()
    }

    #[test]
    fn a_query_without_text_needs_a_tag_filter_and_reads_the_tags_given() {
        let filter = SearchFilter::default();
        assert_eq!(
            SearchQuery::tagged(None, filter.clone(), TagFilter::new(), TagFilter::new()),
            Err(NothingToFind)
        );
        let by_layer: TagFilter = [tag("layer=conversation")].into_iter().collect();
        let by_driver: TagFilter = [tag("driver=person")].into_iter().collect();
        let tags_only =
            SearchQuery::tagged(None, filter.clone(), by_layer.clone(), TagFilter::new()).unwrap();
        assert_eq!(tags_only.text(), None);
        assert_eq!(tags_only.tags(), &by_layer);
        let session_only =
            SearchQuery::tagged(None, filter.clone(), TagFilter::new(), by_driver.clone()).unwrap();
        assert_eq!(session_only.session_tags(), &by_driver);

        let entry = entry_with_raw(b"anything", 1);
        let conversation: Tags = [tag("layer=conversation")].into_iter().collect();
        let person: Tags = [tag("driver=person")].into_iter().collect();
        assert!(tags_only.matches(&entry, &[&conversation], &[]));
        assert!(!tags_only.matches(&entry, &[], &[&conversation]));
        assert!(session_only.matches(&entry, &[], &[&person]));
        assert!(!session_only.matches(&entry, &[&person], &[]));

        // With a text, the text must match as well.
        let both = SearchQuery::tagged(
            Some(SearchText::new("needle").unwrap()),
            filter,
            by_layer,
            TagFilter::new(),
        )
        .unwrap();
        assert!(!both.matches(&entry, &[&conversation], &[]));
        assert!(both.matches(&entry_with_raw(b"a needle", 1), &[&conversation], &[]));
    }

    #[test]
    fn a_query_says_whether_it_filters_by_a_tag_and_by_which_kind() {
        let by_layer: TagFilter = [tag("layer=conversation")].into_iter().collect();
        let by_driver: TagFilter = [tag("driver=person")].into_iter().collect();
        let text = || Some(SearchText::new("needle").unwrap());
        let query = |tags: &TagFilter, session_tags: &TagFilter| {
            SearchQuery::tagged(
                text(),
                SearchFilter::default(),
                tags.clone(),
                session_tags.clone(),
            )
            .unwrap()
        };
        let none = query(&TagFilter::new(), &TagFilter::new());
        assert_eq!(none.tag_filters(), TagFilters::None);
        assert_eq!(
            SearchQuery::new(SearchText::new("needle").unwrap(), SearchFilter::default())
                .tag_filters(),
            TagFilters::None
        );
        assert_eq!(
            query(&by_layer, &TagFilter::new()).tag_filters(),
            TagFilters::Entry
        );
        assert_eq!(
            query(&TagFilter::new(), &by_driver).tag_filters(),
            TagFilters::Session
        );
        assert_eq!(query(&by_layer, &by_driver).tag_filters(), TagFilters::Both);
    }

    #[test]
    fn query_reads_the_search_text_of_a_raw() {
        let raw = entry_with_raw(b"abc \xFF def", 1);
        let with_nul = entry_with_raw(b"a\0b", 1);
        let find = |entry: &Entry, text: &str| {
            SearchQuery::new(SearchText::new(text).unwrap(), SearchFilter::default()).matches(
                entry,
                &[],
                &[],
            )
        };
        assert!(find(&raw, "def"));
        assert!(find(&raw, "abc"));
        assert!(find(&raw, "\u{FFFD}"));
        assert!(!find(&raw, "xyz"));
        // A NUL character is not part of the search text.
        assert!(find(&with_nul, "ab"));
        assert!(find(&with_nul, "a"));
    }

    #[test]
    fn find_gives_the_byte_range_of_the_first_match() {
        let text = SearchText::new("見直し").unwrap();
        let haystack = "設計の見直しと見直し";
        let range = text.find(haystack).unwrap();
        assert_eq!(range, 9..18);
        assert_eq!(&haystack[range], "見直し");
        let ascii = SearchText::new("LLO").unwrap();
        assert_eq!(ascii.find("Hello hello"), Some(2..5));
        assert_eq!(ascii.find("help"), None);
        assert_eq!(ascii.find(""), None);
    }
}
