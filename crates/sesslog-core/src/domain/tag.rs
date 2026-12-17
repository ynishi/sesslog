//! Tags: free name and value pairs on an entry and on a session, and the
//! results of the judgements the rules of a harness make about an entry.
//!
//! A tag is not part of an entry. The entry is the original and never changes;
//! its tags are kept beside it by the store. There is no fixed set of names: a
//! name is any text of the rule of [`TagName`], and a name may have several
//! values. The names the rules of a harness derive are constants of
//! [`TagName`] (`TagName::LAYER` and the others), and the values of the closed
//! judgements are the enums [`Layer`], [`Speaker`] and [`Driver`]; the set of
//! names stays open.
//!
//! A tag has an origin ([`TagOrigin`]): derived from the entries by the
//! [`Rules`] of a harness, which a derivation replaces when the rules change,
//! or added by a person or an agent, which a derivation leaves alone. A store
//! keeps the two apart; a filter ([`TagFilter`]) reads both.
//!
//! # Who decides what
//!
//! Each judgement is made by one function, and its result is a type of this
//! module or [`SessionFacts`](super::SessionFacts); no caller makes it again.
//!
//! | Judgement | Decided by | Carried by |
//! |---|---|---|
//! | the text of a tag name, a value, a pair | [`TagName::new`], [`TagValue::new`], `Tag::from_str` | [`TagName`], [`TagValue`], [`Tag`] |
//! | what a path is: absolute, as written | [`TagValue::absolute_path`] | [`TagValue`] |
//! | which layer an entry is | the rules of its harness (`infra::derive`) | [`Layer`] |
//! | who speaks in an entry | the rules of its harness | [`Speaker`] |
//! | who drove a session | the rules (per entry), then [`SessionFacts::tags`](super::SessionFacts::tags) | [`Driver`] |
//! | a session's title | the rules (the candidates), then [`SessionFacts::tags`](super::SessionFacts::tags) | [`TagValue`] |
//! | whether an entry passes a tag filter | [`TagFilter::matches`] | `bool` |
//! | which rules made a stored tag | `infra::derive::rules` | [`Rules`] |
//!
//! # Invariants
//!
//! - A tag name is 1 to 64 bytes of `a-z`, `0-9`, `-`, `_` and `.`, and starts
//!   with a letter, so `=` never appears in one and `name=value` splits at the
//!   first `=`.
//! - A tag value follows the rule of a label: not empty, no NUL character, at
//!   most [`TagValue::MAX_LEN`] bytes.
//! - [`Tags`] holds a set of values for each name and no name without a value.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use super::error::{DomainError, ValueKind};
use super::source::Source;
use super::text::check_label;

/// The name of a tag.
///
/// 1 to [`TagName::MAX_LEN`] bytes of `a-z`, `0-9`, `-`, `_` and `.`, starting
/// with a letter. The names the rules of a harness derive are the constants of
/// this type; any other name is as good.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagName(Cow<'static, str>);

impl TagName {
    /// The most bytes of a name: 64.
    pub const MAX_LEN: usize = 64;

    /// The layer of an entry: one of the values of [`Layer`].
    pub const LAYER: TagName = TagName(Cow::Borrowed("layer"));
    /// Who speaks in an entry: values of [`Speaker`], one or several.
    pub const SPEAKER: TagName = TagName(Cow::Borrowed("speaker"));
    /// The tool an entry calls, by the name the harness gives it.
    pub const TOOL: TagName = TagName(Cow::Borrowed("tool"));
    /// A path an entry touches, or a session touched, as written.
    pub const PATH: TagName = TagName(Cow::Borrowed("path"));
    /// Whether an entry failed: `true` or `false`.
    pub const FAILED: TagName = TagName(Cow::Borrowed("failed"));
    /// The title of a session.
    pub const TITLE: TagName = TagName(Cow::Borrowed("title"));
    /// The directory a session started in.
    pub const DIRECTORY: TagName = TagName(Cow::Borrowed("directory"));
    /// Who drove a session: one of the values of [`Driver`].
    pub const DRIVER: TagName = TagName(Cow::Borrowed("driver"));
    /// How many sub-agent streams a session has, in decimal.
    pub const SUBAGENTS: TagName = TagName(Cow::Borrowed("subagents"));
    /// A sub-agent stream of a session, by the stream's label.
    pub const SUBAGENT: TagName = TagName(Cow::Borrowed("subagent"));

    /// The names the rules of a harness derive, for the test that each obeys
    /// the rule of a name and for a reader that lists them.
    pub const DERIVED: [TagName; 10] = [
        Self::SUBAGENT,
        Self::LAYER,
        Self::SPEAKER,
        Self::TOOL,
        Self::PATH,
        Self::FAILED,
        Self::TITLE,
        Self::DIRECTORY,
        Self::DRIVER,
        Self::SUBAGENTS,
    ];

    /// The one place a text becomes a tag name. An empty text is refused with
    /// [`DomainError::Empty`], one over [`TagName::MAX_LEN`] bytes with
    /// [`DomainError::TooLong`], and one with another character or not starting
    /// with a letter with [`DomainError::Malformed`].
    pub fn new(text: impl Into<String>) -> Result<Self, DomainError> {
        let text = text.into();
        let what = ValueKind::TagName;
        if text.is_empty() {
            return Err(DomainError::Empty { what });
        }
        if text.len() > Self::MAX_LEN {
            return Err(DomainError::TooLong {
                what,
                len: text.len(),
                max: Self::MAX_LEN,
            });
        }
        let starts_with_letter = text.as_bytes().first().is_some_and(u8::is_ascii_lowercase);
        let every_byte_allowed = text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        });
        if !(starts_with_letter && every_byte_allowed) {
            return Err(DomainError::Malformed { what, input: text });
        }
        Ok(Self(Cow::Owned(text)))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TagName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TagName {
    type Err = DomainError;

    /// The same check as [`TagName::new`].
    fn from_str(text: &str) -> Result<Self, DomainError> {
        Self::new(text)
    }
}

/// The value of a tag: text under the rule of a label, at most
/// [`TagValue::MAX_LEN`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagValue(String);

impl TagValue {
    /// The most bytes of a value: 4096, the length of a path.
    pub const MAX_LEN: usize = 4096;

    /// The one place a text becomes a tag value. An empty text, one with a NUL
    /// character and one over [`TagValue::MAX_LEN`] bytes are refused as a
    /// label is.
    pub fn new(text: impl Into<String>) -> Result<Self, DomainError> {
        let text = text.into();
        check_label(ValueKind::TagValue, &text, Self::MAX_LEN)?;
        Ok(Self(text))
    }

    /// The value of a text that is known to obey the rule: the values of the
    /// closed judgements of this module, each tested.
    fn known(text: &'static str) -> Self {
        Self(text.to_owned())
    }

    /// The decimal text of a count.
    pub fn count(count: u64) -> Self {
        Self(count.to_string())
    }

    /// What a path is, for a tag: a text that names a file or a directory from
    /// the root, as written. It is a path when it starts with `/`, with `\\`, or
    /// with a drive letter and `:\` or `:/`, and is a value; anything else (a
    /// relative path, a pattern, a word of a command) is `None`. Nothing of it
    /// is cut, joined or normalised.
    pub fn absolute_path(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let rooted = text.starts_with('/') || text.starts_with("\\\\");
        let drive = matches!(
            bytes,
            [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic()
        );
        if !(rooted || drive) {
            return None;
        }
        // arch-lint: allow(no-silent-result-drop) reason="a text that is no value (empty, a NUL, over its length) is no path, by design; the doc says so"
        Self::new(text).ok()
    }

    /// The value.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Takes the text out.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for TagValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One tag: a name and a value, written `name=value`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tag {
    name: TagName,
    value: TagValue,
}

impl Tag {
    /// Joins a name and a value. It cannot fail: each is a checked type.
    pub fn new(name: TagName, value: TagValue) -> Self {
        Self { name, value }
    }

    /// The name.
    pub fn name(&self) -> &TagName {
        &self.name
    }

    /// The value.
    pub fn value(&self) -> &TagValue {
        &self.value
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)
    }
}

impl FromStr for Tag {
    type Err = DomainError;

    /// The one place a text `name=value` becomes a tag. It is split at the
    /// first `=`, which no name holds; a text with none is refused with
    /// [`DomainError::Malformed`] of kind [`ValueKind::Tag`], and each part is
    /// checked by its type.
    fn from_str(text: &str) -> Result<Self, DomainError> {
        let Some((name, value)) = text.split_once('=') else {
            return Err(DomainError::Malformed {
                what: ValueKind::Tag,
                input: text.to_owned(),
            });
        };
        Ok(Self::new(TagName::new(name)?, TagValue::new(value)?))
    }
}

/// The tags of one entry or one session, of one origin: a set of values for
/// each name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tags(BTreeMap<TagName, BTreeSet<TagValue>>);

impl Tags {
    /// No tags.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a value under a name; a value already there is kept once.
    pub fn insert(&mut self, name: TagName, value: TagValue) {
        self.0.entry(name).or_default().insert(value);
    }

    /// Adds every value of `other`.
    pub fn merge(&mut self, other: &Tags) {
        for (name, value) in other.pairs() {
            self.insert(name.clone(), value.clone());
        }
    }

    /// The values under a name, in the order of their text.
    pub fn values(&self, name: &TagName) -> impl Iterator<Item = &TagValue> {
        self.0.get(name).into_iter().flatten()
    }

    /// Whether the value is under the name.
    pub fn contains(&self, name: &TagName, value: &TagValue) -> bool {
        self.0
            .get(name)
            .is_some_and(|values| values.contains(value))
    }

    /// Whether there is no tag.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each name with its values, in the order of the names.
    pub fn iter(&self) -> impl Iterator<Item = (&TagName, &BTreeSet<TagValue>)> {
        self.0.iter()
    }

    /// Each name and value, in the order of the names and then of the values.
    pub fn pairs(&self) -> impl Iterator<Item = (&TagName, &TagValue)> {
        self.0
            .iter()
            .flat_map(|(name, values)| values.iter().map(move |value| (name, value)))
    }
}

impl FromIterator<Tag> for Tags {
    fn from_iter<I: IntoIterator<Item = Tag>>(tags: I) -> Self {
        let mut all = Self::new();
        for tag in tags {
            all.insert(tag.name, tag.value);
        }
        all
    }
}

/// Which tags an entry, or its session, must have to pass a search.
///
/// [`TagFilter::matches`] is the rule: for every name of the filter, one of the
/// tag sets given (one for each origin) holds one of the filter's values under
/// that name. So several values of one name match an entry that has any of
/// them, and several names must all match. A value is compared whole. The empty
/// filter passes everything. A store that selects in its backend writes the
/// same rule there, and the contract suite checks that it does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TagFilter(Tags);

impl TagFilter {
    /// The filter that passes everything.
    pub fn new() -> Self {
        Self::default()
    }

    /// The filter with one more tag wanted.
    pub fn with(mut self, tag: Tag) -> Self {
        self.0.insert(tag.name, tag.value);
        self
    }

    /// Whether the filter wants nothing.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each name and value the filter wants.
    pub fn pairs(&self) -> impl Iterator<Item = (&TagName, &TagValue)> {
        self.0.pairs()
    }

    /// Whether tags of these origins pass: the rule of the type's doc.
    pub fn matches(&self, origins: &[&Tags]) -> bool {
        self.0.iter().all(|(name, values)| {
            values
                .iter()
                .any(|value| origins.iter().any(|tags| tags.contains(name, value)))
        })
    }
}

impl FromIterator<Tag> for TagFilter {
    fn from_iter<I: IntoIterator<Item = Tag>>(tags: I) -> Self {
        Self(tags.into_iter().collect())
    }
}

/// Where a tag came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagOrigin {
    /// Derived from the original entries by the rules of a harness: thrown
    /// away and made again when the rules change.
    Derived,
    /// Added by a person or an agent: left alone by a derivation.
    Added,
}

impl TagOrigin {
    /// The name of the origin, as a store writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Derived => "derived",
            Self::Added => "added",
        }
    }
}

/// Which rules derived a tag: the harness and the version of its rules.
///
/// Written `<source>/<version>`, as `claude-code/1`. A version is raised
/// whenever what the rules make changes, so a stored tag made by a lower
/// version is known to be stale, and one made by a higher version is not.
/// Version 0 is a harness without rules, which derives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rules {
    source: Source,
    version: u16,
}

impl Rules {
    /// The rules of `source` at `version`.
    pub const fn new(source: Source, version: u16) -> Self {
        Self { source, version }
    }

    /// The harness.
    pub const fn source(self) -> Source {
        self.source
    }

    /// The version; 0 for no rules.
    pub const fn version(self) -> u16 {
        self.version
    }
}

impl fmt::Display for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.source.as_str(), self.version)
    }
}

impl FromStr for Rules {
    type Err = DomainError;

    /// The one place a text becomes rules: `<source>/<version>`, the source by
    /// its canonical name and the version a decimal number. Anything else is
    /// [`DomainError::Malformed`] of kind [`ValueKind::Rules`].
    fn from_str(text: &str) -> Result<Self, DomainError> {
        let malformed = || DomainError::Malformed {
            what: ValueKind::Rules,
            input: text.to_owned(),
        };
        let (source, version) = text.rsplit_once('/').ok_or_else(malformed)?;
        let source = source.parse::<Source>().map_err(|_| malformed())?;
        if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(malformed());
        }
        let version = version.parse::<u16>().map_err(|_| malformed())?;
        Ok(Self::new(source, version))
    }
}

/// Which layer of a harness's log an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Layer {
    /// What was said and done: the user's and the assistant's messages, tool
    /// calls and their results, what the harness shows beside them.
    Conversation,
    /// The harness's own records about the session: a title, a mode, a
    /// permission, a snapshot. They may carry no event time.
    Bookkeeping,
    /// Records of the traffic of the harness's API.
    Api,
}

impl Layer {
    /// The value of the tag `layer`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Conversation => "conversation",
            Self::Bookkeeping => "bookkeeping",
            Self::Api => "api",
        }
    }

    /// The tag value.
    pub fn value(self) -> TagValue {
        TagValue::known(self.as_str())
    }
}

/// Who speaks in an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Speaker {
    /// The person using the harness.
    User,
    /// The model, or another agent writing to it.
    Assistant,
    /// A call of a tool.
    ToolCall,
    /// What a tool answered.
    ToolResult,
    /// The harness, in text of its own.
    Harness,
}

impl Speaker {
    /// The value of the tag `speaker`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::ToolCall => "tool-call",
            Self::ToolResult => "tool-result",
            Self::Harness => "harness",
        }
    }

    /// The tag value.
    pub fn value(self) -> TagValue {
        TagValue::known(self.as_str())
    }
}

/// Who drove a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Driver {
    /// A person, at the harness's own interface.
    Person,
    /// A program: a test, a measurement, an automation through the harness's
    /// programming interface.
    Automation,
}

impl Driver {
    /// The value of the tag `driver`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Automation => "automation",
        }
    }

    /// The tag value.
    pub fn value(self) -> TagValue {
        TagValue::known(self.as_str())
    }
}

/// The value of the tag `failed`.
pub fn failed_value(failed: bool) -> TagValue {
    TagValue::known(if failed { "true" } else { "false" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> TagName {
        TagName::new(text).unwrap()
    }

    fn value(text: &str) -> TagValue {
        TagValue::new(text).unwrap()
    }

    fn tag(text: &str) -> Tag {
        text.parse().unwrap()
    }

    #[test]
    fn a_name_is_lower_case_letters_digits_and_three_marks_from_a_letter() {
        let longest = "n".repeat(64);
        for good in ["layer", "a", "x-1", "my_tag.v2", longest.as_str()] {
            assert_eq!(name(good).as_str(), good);
            assert_eq!(good.parse::<TagName>(), Ok(name(good)));
        }
        assert_eq!(
            TagName::new(""),
            Err(DomainError::Empty {
                what: ValueKind::TagName
            })
        );
        assert!(matches!(
            TagName::new("n".repeat(65)),
            Err(DomainError::TooLong {
                len: 65,
                max: 64,
                ..
            })
        ));
        for bad in ["Layer", "1st", "-x", "a b", "a=b", "名前", "a:b", "_x"] {
            assert!(
                matches!(
                    TagName::new(bad),
                    Err(DomainError::Malformed {
                        what: ValueKind::TagName,
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn every_derived_name_obeys_the_rule_of_a_name() {
        for derived in TagName::DERIVED {
            assert_eq!(TagName::new(derived.as_str()), Ok(derived.clone()));
        }
    }

    #[test]
    fn every_value_of_a_judgement_obeys_the_rule_of_a_value() {
        let texts = [
            Layer::Conversation.as_str(),
            Layer::Bookkeeping.as_str(),
            Layer::Api.as_str(),
            Speaker::User.as_str(),
            Speaker::Assistant.as_str(),
            Speaker::ToolCall.as_str(),
            Speaker::ToolResult.as_str(),
            Speaker::Harness.as_str(),
            Driver::Person.as_str(),
            Driver::Automation.as_str(),
            "true",
            "false",
        ];
        for text in texts {
            assert_eq!(TagValue::new(text), Ok(TagValue::known(text)));
        }
        assert_eq!(Layer::Api.value(), value("api"));
        assert_eq!(Speaker::ToolCall.value(), value("tool-call"));
        assert_eq!(Driver::Automation.value(), value("automation"));
        assert_eq!(failed_value(true), value("true"));
        assert_eq!(failed_value(false), value("false"));
        assert_eq!(TagValue::count(12), value("12"));
    }

    #[test]
    fn a_value_is_a_label_of_up_to_4096_bytes() {
        assert_eq!(value("/work/日本 語.rs").as_str(), "/work/日本 語.rs");
        assert!(TagValue::new("v".repeat(4096)).is_ok());
        assert!(matches!(
            TagValue::new("v".repeat(4097)),
            Err(DomainError::TooLong { .. })
        ));
        assert!(matches!(
            TagValue::new(""),
            Err(DomainError::Empty {
                what: ValueKind::TagValue
            })
        ));
        assert!(matches!(
            TagValue::new("a\0b"),
            Err(DomainError::ContainsNul { .. })
        ));
    }

    #[test]
    fn a_path_is_absolute_and_kept_as_written() {
        for path in [
            "/work/src/main.rs",
            "/work/dir with space/a.rs,",
            "C:\\work\\a.rs",
            "d:/work/a.rs",
            "\\\\server\\share\\a.rs",
        ] {
            assert_eq!(TagValue::absolute_path(path), Some(value(path)), "{path:?}");
        }
        // A path under the home directory, written with a tilde.
        let under_home = ["~", "a"].join("/");
        let not_paths = [
            "src/main.rs",
            "./a.rs",
            "*.rs",
            "",
            "C:",
            "1:/x",
            under_home.as_str(),
        ];
        for not_a_path in not_paths {
            assert_eq!(TagValue::absolute_path(not_a_path), None, "{not_a_path:?}");
        }
        assert_eq!(
            TagValue::absolute_path(&format!("/{}", "a".repeat(4096))),
            None
        );
    }

    #[test]
    fn a_tag_is_written_name_equals_value_and_splits_at_the_first_equals() {
        let parsed = tag("path=/a=b");
        assert_eq!(parsed.name(), &TagName::PATH);
        assert_eq!(parsed.value(), &value("/a=b"));
        assert_eq!(parsed.to_string(), "path=/a=b");
        assert!(matches!(
            "layer".parse::<Tag>(),
            Err(DomainError::Malformed {
                what: ValueKind::Tag,
                ..
            })
        ));
        assert!(matches!(
            "=x".parse::<Tag>(),
            Err(DomainError::Empty {
                what: ValueKind::TagName
            })
        ));
        assert!(matches!(
            "layer=".parse::<Tag>(),
            Err(DomainError::Empty {
                what: ValueKind::TagValue
            })
        ));
        assert!(matches!(
            "Layer=x".parse::<Tag>(),
            Err(DomainError::Malformed { .. })
        ));
    }

    #[test]
    fn tags_keep_each_value_once_under_its_name() {
        let mut tags: Tags = [tag("path=/b"), tag("path=/a"), tag("layer=api")]
            .into_iter()
            .collect();
        tags.insert(TagName::PATH, value("/a"));
        let pairs: Vec<String> = tags
            .pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(pairs, ["layer=api", "path=/a", "path=/b"]);
        assert!(tags.contains(&TagName::PATH, &value("/b")));
        assert!(!tags.contains(&TagName::TOOL, &value("/b")));
        assert_eq!(tags.values(&TagName::PATH).count(), 2);
        assert_eq!(tags.values(&TagName::TOOL).count(), 0);
        let mut more = Tags::new();
        assert!(more.is_empty());
        more.merge(&tags);
        assert_eq!(more, tags);
        assert_eq!(tags.iter().count(), 2);
    }

    #[test]
    fn a_filter_wants_one_value_of_each_name_from_any_origin() {
        let derived: Tags = [tag("layer=conversation"), tag("speaker=user")]
            .into_iter()
            .collect();
        let added: Tags = [tag("topic=search")].into_iter().collect();
        let both = [&derived, &added];
        let filter = |tags: &[&str]| tags.iter().map(|text| tag(text)).collect::<TagFilter>();

        assert!(TagFilter::new().matches(&[]));
        assert!(TagFilter::new().is_empty());
        assert!(filter(&["layer=conversation"]).matches(&both));
        // Two values of one name: either.
        assert!(filter(&["speaker=assistant", "speaker=user"]).matches(&both));
        assert!(!filter(&["speaker=assistant", "speaker=harness"]).matches(&both));
        // Two names: both, from either origin.
        assert!(filter(&["speaker=user", "topic=search"]).matches(&both));
        assert!(!filter(&["speaker=user", "topic=other"]).matches(&both));
        assert!(!filter(&["speaker=user", "topic=search"]).matches(&[&derived]));
        // A value is compared whole.
        assert!(!filter(&["layer=convers"]).matches(&both));
        let built = TagFilter::new().with(tag("layer=api"));
        assert_eq!(built.pairs().count(), 1);
    }

    #[test]
    fn rules_are_written_source_slash_version() {
        let rules = Rules::new(Source::ClaudeCode, 1);
        assert_eq!(rules.to_string(), "claude-code/1");
        assert_eq!("claude-code/1".parse::<Rules>(), Ok(rules));
        assert_eq!(
            "opencode/0".parse::<Rules>(),
            Ok(Rules::new(Source::OpenCode, 0))
        );
        assert_eq!(rules.source(), Source::ClaudeCode);
        assert_eq!(rules.version(), 1);
        for bad in [
            "",
            "claude-code",
            "claude-code/",
            "claude-code/x",
            "claude-code/+1",
            "nowhere/1",
            "claude-code/70000",
        ] {
            assert!(
                matches!(
                    bad.parse::<Rules>(),
                    Err(DomainError::Malformed {
                        what: ValueKind::Rules,
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
        assert_eq!(TagOrigin::Derived.as_str(), "derived");
        assert_eq!(TagOrigin::Added.as_str(), "added");
    }
}
