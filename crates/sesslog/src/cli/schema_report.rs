//! The report of `sesslog schema`: the kinds of entry, their keys and the JSON
//! types of each key, per source and source version, and what each version
//! changed against the one before it.
//!
//! What the report holds and how it is read (kinds, paths, types, changes and
//! the bounds) is defined once, in the crate doc's Schema command section.
//!
//! The report is pure. [`SchemaReport::add`] takes a source, a source version
//! and the raw bytes of one entry as values, and [`SchemaReport::view`] gives
//! the document to print. Nothing here reads a store, a file or a variable,
//! holds a key or opens an entry, and a rule of `arch-lint.toml` holds the file
//! to that. The command that feeds it is [`super::schema`].
//!
//! # Flow
//!
//! ```text
//! add(source, version, raw)
//!   │
//!   ├─ group of (source, version) ──(none, and a bound is reached)──> groups_cut, done
//!   │
//!   ├─ pass 1  Deserializer::from_slice(raw), deserialize_any at every depth
//!   │            records the top-level type and the first value of the kind key
//!   │            ──(error or trailing data)──> group.not_json, done
//!   │
//!   ├─ kind    token, or a marker: (none) (not a token) (not an object) (other kinds)
//!   │
//!   └─ pass 2  the same calls over the same bytes
//!                stamps (path, type) once per entry into the kind
//!
//! view() ──> groups by source name and arrival ──> changes between neighbours
//! ```
//!
//! # Invariants
//!
//! - **Two identical passes.** Both passes read the bytes with
//!   `serde_json::Deserializer::from_slice`, calling `deserialize_any` at every
//!   depth and taking every string and key as text, so UTF-8 and escapes are
//!   checked in both. Neither skips a value unread, builds a tree of values or
//!   uses `IgnoredAny`, which skips a string without checking it. So the second
//!   pass cannot fail once the first has succeeded. Should it fail all the same,
//!   a debug assertion fails, and in a release build the counts already raised
//!   stay and the kind of the entry counts a cut.
//! - **One value of an entry is held**: the name of a kind that is a token.
//!   Every other value is read and dropped. A marker is in parentheses, which no
//!   kept name can hold.
//! - **Counted once per entry.** A count keeps the number of the entry that last
//!   raised it, so an entry raises it once and no set is kept per entry.
//! - **Bounded.** The numbers are [`Limits`]. Every record made (a group, a kind,
//!   a path) is charged its text and the size of its record against
//!   [`Limits::report_bytes`], and a record that would pass it is not made. The
//!   nodes of the maps are not charged, so the memory used may be up to about
//!   twice the budget; the lists of changes are made in [`SchemaReport::view`],
//!   outside the budget. What a bound left out is counted: a cut adds one, once
//!   per entry, to the `cut` of the entry's kind, and an entry with no group
//!   adds one to `groups_cut`.
//! - **Deterministic.** Kinds and paths are in byte order, types in the order of
//!   [`JsonType`], groups by the source's canonical name and then by arrival.
//!   Nothing printed depends on the order of a hash map.
//!
//! # Errors
//!
//! [`SchemaReport::add`] never fails. An entry that the first pass does not read
//! to the end is counted in its group's `entries` and `not_json` and in no kind
//! or path.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::Serialize;
use serde::de::{self, DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use sesslog::domain::{Source, SourceVersion};

/// A kind of an object that has no kind key.
const NONE: &str = "(none)";
/// A kind of an entry whose kind key holds anything but a token.
const NOT_A_TOKEN: &str = "(not a token)";
/// A kind of an entry whose top-level value is not an object.
const NOT_AN_OBJECT: &str = "(not an object)";
/// The kind of every entry past the kinds a group may hold.
const OTHER_KINDS: &str = "(other kinds)";
/// The most bytes of a kept kind name.
const MAX_TOKEN_BYTES: usize = 32;

/// The top-level key whose value names the kind of an entry: not empty and at
/// most [`KindKey::MAX_BYTES`] bytes.
#[derive(Debug, Clone)]
pub(super) struct KindKey(String);

impl KindKey {
    /// The most bytes of a kind key.
    pub(super) const MAX_BYTES: usize = 128;

    /// Checks a key given on the command line.
    pub(super) fn new(key: &str) -> Result<Self, String> {
        if key.is_empty() {
            return Err("the kind key is empty".to_owned());
        }
        if key.len() > Self::MAX_BYTES {
            return Err(format!(
                "the kind key is {} bytes, and the most is {}",
                key.len(),
                Self::MAX_BYTES
            ));
        }
        Ok(Self(key.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// The bounds of a report.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Paths are recorded to this many segments; deeper values are read and not
    /// recorded.
    pub(super) max_depth: usize,
    /// A key over this many bytes is not recorded, nor anything under it.
    pub(super) max_key_bytes: usize,
    /// A path over this many bytes is not recorded.
    pub(super) max_path_bytes: usize,
    /// A version over this many bytes is refused before its text is copied.
    pub(super) max_version_bytes: usize,
    /// The most groups.
    pub(super) max_groups: usize,
    /// The most kinds of a group, before the rest is `(other kinds)`.
    pub(super) max_kinds: usize,
    /// The counted budget, in bytes, of the records of the report.
    pub(super) report_bytes: usize,
}

impl Limits {
    /// The limits of the command.
    pub(super) const DEFAULT: Self = Self {
        max_depth: 32,
        max_key_bytes: 128,
        max_path_bytes: 1024,
        max_version_bytes: 256,
        max_groups: 1024,
        max_kinds: 256,
        report_bytes: 64 * 1024 * 1024,
    };
}

/// The JSON types the report tells apart. They are never widened: `1` is an
/// integer, and `1.0`, `-0` and an integer beyond 64 bits are floats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonType {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean,
    /// A number serde_json reads as a 64-bit integer, signed or not.
    Integer,
    /// Any other number.
    Float,
    /// A string.
    String,
    /// An array.
    Array,
    /// An object.
    Object,
}

impl JsonType {
    /// Every type, in the order they are printed.
    const ALL: [Self; 7] = [
        Self::Null,
        Self::Boolean,
        Self::Integer,
        Self::Float,
        Self::String,
        Self::Array,
        Self::Object,
    ];

    /// The place of the type in a fixed array.
    const fn index(self) -> usize {
        self as usize
    }

    /// The name printed.
    const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Float => "float",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

/// A count of entries, with the number of the entry that last raised it.
#[derive(Debug, Default, Clone, Copy)]
struct Tally {
    entries: u64,
    last: u64,
}

impl Tally {
    /// Counts the entry `stamp`, once however often it is raised.
    fn raise(&mut self, stamp: u64) {
        if self.last != stamp {
            self.last = stamp;
            self.entries += 1;
        }
    }
}

/// The entries a path occurs in, and those in which it has each type.
#[derive(Debug, Default)]
struct KeyStat {
    total: Tally,
    types: [Tally; 7],
}

/// A kind of entry within a group.
#[derive(Debug, Default)]
struct Kind {
    entries: u64,
    cut: Tally,
    keys: BTreeMap<String, KeyStat>,
}

/// The entries of one source and one source version.
#[derive(Debug)]
struct Group {
    source: Source,
    version: Option<String>,
    entries: u64,
    not_json: u64,
    kinds: BTreeMap<String, Kind>,
}

impl Group {
    /// Whether the group holds an entry that is JSON.
    const fn has_json(&self) -> bool {
        self.entries > self.not_json
    }
}

/// The groups of one source, by the text of the version.
#[derive(Debug, Default)]
struct SourceGroups {
    none: Option<usize>,
    versions: HashMap<String, usize>,
}

/// The report: built by [`SchemaReport::add`], printed from
/// [`SchemaReport::view`].
#[derive(Debug)]
pub(super) struct SchemaReport {
    kind_key: KindKey,
    limits: Limits,
    index: HashMap<Source, SourceGroups>,
    /// In the order of each group's first entry, which is its rank.
    groups: Vec<Group>,
    used: usize,
    entries: u64,
    groups_cut: u64,
}

impl SchemaReport {
    /// An empty report.
    pub(super) fn new(kind_key: KindKey, limits: Limits) -> Self {
        Self {
            kind_key,
            limits,
            index: HashMap::new(),
            groups: Vec::new(),
            used: 0,
            entries: 0,
            groups_cut: 0,
        }
    }

    /// Counts one entry. It never fails: what it cannot count it counts as cut
    /// or as not JSON.
    pub(super) fn add(&mut self, source: Source, version: Option<&SourceVersion>, raw: &[u8]) {
        self.entries += 1;
        let stamp = self.entries;
        let Some(index) = self.group_index(source, version) else {
            self.groups_cut += 1;
            return;
        };
        // `group_index` gave the place of a group that exists.
        let group = &mut self.groups[index];
        group.entries += 1;
        let Ok(first) = first_pass(raw, self.kind_key.as_str()) else {
            group.not_json += 1;
            return;
        };
        let kind = kind_of(group, first.name(), &self.limits, &mut self.used);
        kind.entries += 1;
        let mut walk = Walk {
            kind,
            used: &mut self.used,
            limits: &self.limits,
            stamp,
            record_root: first.root != JsonType::Object,
            path: String::new(),
            marks: Vec::new(),
            dead: 0,
        };
        let second = read(raw, &mut walk);
        debug_assert!(
            second.is_ok(),
            "the second pass failed where the first succeeded"
        );
        if second.is_err() {
            walk.kind.cut.raise(stamp);
        }
    }

    /// The group of the source and the version, made when it is new and the
    /// bounds let it be. `None` when it is not grouped.
    fn group_index(&mut self, source: Source, version: Option<&SourceVersion>) -> Option<usize> {
        let known = self.index.get(&source).and_then(|groups| match version {
            None => groups.none,
            Some(version) => groups.versions.get(version.as_str()).copied(),
        });
        if known.is_some() {
            return known;
        }
        let text = version.map(SourceVersion::as_str);
        let length = text.map_or(0, str::len);
        // The text is held by the group and by the index.
        let charge = size_of::<Group>() + 2 * (size_of::<String>() + length);
        if length > self.limits.max_version_bytes
            || self.groups.len() >= self.limits.max_groups
            || self.used.saturating_add(charge) > self.limits.report_bytes
        {
            return None;
        }
        let at = self.groups.len();
        self.used += charge;
        self.groups.push(Group {
            source,
            version: text.map(str::to_owned),
            entries: 0,
            not_json: 0,
            kinds: BTreeMap::new(),
        });
        let groups = self.index.entry(source).or_default();
        match text {
            None => groups.none = Some(at),
            Some(text) => {
                groups.versions.insert(text.to_owned(), at);
            }
        }
        Some(at)
    }

    /// The document to print. It borrows its texts from the report.
    pub(super) fn view(&self) -> ReportView<'_> {
        let mut sorted: Vec<&Group> = self.groups.iter().collect();
        // A stable sort: the groups of a source stay in arrival order.
        sorted.sort_by_key(|group| group.source.as_str());
        let mut changes = Vec::new();
        let mut previous: Option<&Group> = None;
        for &group in &sorted {
            if previous.is_some_and(|before| before.source != group.source) {
                previous = None;
            }
            if group.version.is_none() || !group.has_json() {
                continue;
            }
            if let Some(before) = previous {
                changes.push(change(before, group));
            }
            previous = Some(group);
        }
        ReportView {
            kind_key: self.kind_key.as_str(),
            entries: self.entries,
            groups_cut: self.groups_cut,
            groups: sorted.iter().copied().map(group_view).collect(),
            changes,
        }
    }
}

/// The kind of an entry within its group, made when it is new. A kind past the
/// bounds is `(other kinds)`, which is always made.
fn kind_of<'a>(
    group: &'a mut Group,
    name: &str,
    limits: &Limits,
    used: &mut usize,
) -> &'a mut Kind {
    let charge = |text: &str| size_of::<Kind>() + size_of::<String>() + text.len();
    let fits = group.kinds.len() < limits.max_kinds
        && used.saturating_add(charge(name)) <= limits.report_bytes;
    let key = if fits || group.kinds.contains_key(name) {
        name
    } else {
        OTHER_KINDS
    };
    match group.kinds.entry(key.to_owned()) {
        Entry::Occupied(kind) => kind.into_mut(),
        Entry::Vacant(slot) => {
            *used = used.saturating_add(charge(key));
            slot.insert(Kind::default())
        }
    }
}

/// What the first pass read.
struct First {
    root: JsonType,
    named: Named,
}

impl First {
    /// The name of the kind: a token or a marker.
    fn name(&self) -> &str {
        if self.root != JsonType::Object {
            return NOT_AN_OBJECT;
        }
        match &self.named {
            Named::Absent => NONE,
            Named::NotAToken => NOT_A_TOKEN,
            Named::Token(token) => token,
        }
    }
}

/// What the kind key of a top-level object holds.
enum Named {
    Absent,
    NotAToken,
    Token(String),
}

/// Whether a text may name a kind: 1 to 32 bytes of ASCII letters, digits, `_`,
/// `.` and `-`.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TOKEN_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Pass 1: validates the entry and reads its top-level type and kind.
fn first_pass(raw: &[u8], kind_key: &str) -> Result<First, serde_json::Error> {
    let mut scan = Scan {
        kind_key,
        root: None,
        seen: false,
        pending: false,
        named: Named::Absent,
    };
    read(raw, &mut scan)?;
    match scan.root {
        Some(root) => Ok(First {
            root,
            named: scan.named,
        }),
        None => Err(serde_json::Error::custom("no value was read")),
    }
}

/// Reads the entry to its end, and the end of the input after it, telling the
/// observer what it finds. Both passes make these calls.
fn read<O: Observe>(raw: &[u8], observer: &mut O) -> Result<(), serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let root = Node { observer, depth: 0 };
    root.deserialize(&mut deserializer)?;
    deserializer.end()
}

/// What a pass is told while it reads.
trait Observe {
    /// A key of an object at `depth` (the root is 0), before its value.
    fn key(&mut self, depth: usize, key: &str);
    /// An element of an array, before its value.
    fn element(&mut self);
    /// A value at `depth`; `text` is a string's text.
    fn value(&mut self, depth: usize, ty: JsonType, text: Option<&str>);
    /// The end of a member's or an element's value.
    fn leave(&mut self);
}

/// A value read at a depth, as a seed and as its visitor.
struct Node<'a, O> {
    observer: &'a mut O,
    depth: usize,
}

impl<'de, O: Observe> DeserializeSeed<'de> for Node<'_, O> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, O: Observe> Visitor<'de> for Node<'_, O> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<(), E> {
        self.observer.value(self.depth, JsonType::Boolean, None);
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _value: i64) -> Result<(), E> {
        self.observer.value(self.depth, JsonType::Integer, None);
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _value: u64) -> Result<(), E> {
        self.observer.value(self.depth, JsonType::Integer, None);
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<(), E> {
        self.observer.value(self.depth, JsonType::Float, None);
        Ok(())
    }

    // serde_json gives a string with no escape borrowed and one with escapes
    // through its scratch; `visit_borrowed_str` and `visit_string` come here.
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.observer
            .value(self.depth, JsonType::String, Some(value));
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.observer.value(self.depth, JsonType::Null, None);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Node { observer, depth } = self;
        observer.value(depth, JsonType::Array, None);
        loop {
            let element = Element {
                observer: &mut *observer,
                depth: depth + 1,
            };
            if seq.next_element_seed(element)?.is_none() {
                return Ok(());
            }
            observer.leave();
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Node { observer, depth } = self;
        observer.value(depth, JsonType::Object, None);
        loop {
            let key = Key {
                observer: &mut *observer,
                depth,
            };
            if map.next_key_seed(key)?.is_none() {
                return Ok(());
            }
            let value = Node {
                observer: &mut *observer,
                depth: depth + 1,
            };
            map.next_value_seed(value)?;
            observer.leave();
        }
    }
}

/// An element of an array: the observer is told of it, then of its value.
struct Element<'a, O> {
    observer: &'a mut O,
    depth: usize,
}

impl<'de, O: Observe> DeserializeSeed<'de> for Element<'_, O> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.observer.element();
        Node {
            observer: self.observer,
            depth: self.depth,
        }
        .deserialize(deserializer)
    }
}

/// A key of an object, as a seed and as its visitor.
struct Key<'a, O> {
    observer: &'a mut O,
    depth: usize,
}

impl<'de, O: Observe> DeserializeSeed<'de> for Key<'_, O> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, O: Observe> Visitor<'de> for Key<'_, O> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a key of an object")
    }

    // As for a string value, a borrowed key and a key of the scratch both come
    // here.
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.observer.key(self.depth, value);
        Ok(())
    }
}

/// Pass 1: the top-level type, and the first value of the kind key of a
/// top-level object.
struct Scan<'a> {
    kind_key: &'a str,
    root: Option<JsonType>,
    /// The kind key was met.
    seen: bool,
    /// The next value is the kind key's first.
    pending: bool,
    named: Named,
}

impl Observe for Scan<'_> {
    fn key(&mut self, depth: usize, key: &str) {
        if depth == 0 && !self.seen && key == self.kind_key {
            self.seen = true;
            self.pending = true;
        }
    }

    fn element(&mut self) {}

    fn value(&mut self, depth: usize, ty: JsonType, text: Option<&str>) {
        if depth == 0 {
            self.root = Some(ty);
        } else if depth == 1 && self.pending {
            self.pending = false;
            self.named = match text {
                Some(text) if ty == JsonType::String && is_token(text) => {
                    Named::Token(text.to_owned())
                }
                _ => Named::NotAToken,
            };
        }
    }

    fn leave(&mut self) {}
}

/// A step of a path.
enum Segment<'a> {
    Key(&'a str),
    Element,
}

/// Pass 2: the path buffer and the stamps of one entry.
struct Walk<'a> {
    kind: &'a mut Kind,
    used: &'a mut usize,
    limits: &'a Limits,
    /// The number of the entry.
    stamp: u64,
    /// Whether a top-level value that is not an object is recorded, at `.`.
    record_root: bool,
    path: String,
    /// The length of the path before each segment that is recorded.
    marks: Vec<usize>,
    /// The segments open that are not recorded, and so everything under them.
    dead: usize,
}

impl Walk<'_> {
    fn enter(&mut self, segment: Segment<'_>) {
        // Under a root that is not an object only the root is recorded.
        if self.dead > 0 || self.record_root {
            self.dead += 1;
            return;
        }
        let before = self.path.len();
        let mut recorded = self.marks.len() < self.limits.max_depth;
        if recorded {
            match segment {
                Segment::Key(key) if key.len() > self.limits.max_key_bytes => recorded = false,
                Segment::Key(key) => push_key(&mut self.path, key),
                Segment::Element => self.path.push_str("[]"),
            }
        }
        if recorded && self.path.len() > self.limits.max_path_bytes {
            recorded = false;
        }
        if recorded {
            self.marks.push(before);
        } else {
            self.path.truncate(before);
            self.kind.cut.raise(self.stamp);
            self.dead = 1;
        }
    }
}

impl Observe for Walk<'_> {
    fn key(&mut self, _depth: usize, key: &str) {
        self.enter(Segment::Key(key));
    }

    fn element(&mut self) {
        self.enter(Segment::Element);
    }

    fn value(&mut self, depth: usize, ty: JsonType, _text: Option<&str>) {
        if self.dead > 0 {
            return;
        }
        let path = if depth == 0 {
            if !self.record_root {
                return;
            }
            "."
        } else {
            self.path.as_str()
        };
        stamp_path(self.kind, self.used, self.limits, self.stamp, path, ty);
    }

    fn leave(&mut self) {
        if self.dead > 0 {
            self.dead -= 1;
        } else if let Some(before) = self.marks.pop() {
            self.path.truncate(before);
        }
    }
}

/// Counts the entry at the path with the type, making the path when the budget
/// lets it be.
fn stamp_path(
    kind: &mut Kind,
    used: &mut usize,
    limits: &Limits,
    stamp: u64,
    path: &str,
    ty: JsonType,
) {
    if !kind.keys.contains_key(path) {
        let charge = size_of::<KeyStat>() + size_of::<String>() + path.len();
        if used.saturating_add(charge) > limits.report_bytes {
            kind.cut.raise(stamp);
            return;
        }
        *used += charge;
        kind.keys.insert(path.to_owned(), KeyStat::default());
    }
    if let Some(stat) = kind.keys.get_mut(path) {
        stat.total.raise(stamp);
        if let Some(tally) = stat.types.get_mut(ty.index()) {
            tally.raise(stamp);
        }
    }
}

/// Writes a key as a step of a path.
fn push_key(path: &mut String, key: &str) {
    path.push('.');
    if is_plain(key) {
        path.push_str(key);
    } else {
        push_quoted(path, key);
    }
}

/// Whether jq writes a key without quotes: ASCII letters, digits and `_`, and
/// not a digit first.
fn is_plain(key: &str) -> bool {
    let mut bytes = key.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Writes a text as a JSON string.
fn push_quoted(path: &mut String, text: &str) {
    path.push('"');
    for character in text.chars() {
        match character {
            '"' => path.push_str("\\\""),
            '\\' => path.push_str("\\\\"),
            '\n' => path.push_str("\\n"),
            '\r' => path.push_str("\\r"),
            '\t' => path.push_str("\\t"),
            '\u{8}' => path.push_str("\\b"),
            '\u{c}' => path.push_str("\\f"),
            '\u{7f}' => path.push_str("\\u007f"),
            control if control < ' ' => {
                // Writing to a string cannot fail.
                let _ = write!(path, "\\u{:04x}", u32::from(control));
            }
            other => path.push(other),
        }
    }
    path.push('"');
}

/// The document of a report.
#[derive(Debug, Serialize)]
pub(super) struct ReportView<'a> {
    kind_key: &'a str,
    entries: u64,
    groups_cut: u64,
    groups: Vec<GroupView<'a>>,
    changes: Vec<ChangeView<'a>>,
}

#[derive(Debug, Serialize)]
struct GroupView<'a> {
    source: &'static str,
    source_version: Option<&'a str>,
    entries: u64,
    not_json: u64,
    kinds: KindsView<'a>,
}

#[derive(Debug, Serialize)]
struct KindView<'a> {
    entries: u64,
    cut: u64,
    keys: KeysView<'a>,
}

#[derive(Debug, Serialize)]
struct KeyView<'a> {
    entries: u64,
    types: TypesView<'a>,
}

/// The kinds of a group as a map, in byte order.
#[derive(Debug)]
struct KindsView<'a>(&'a BTreeMap<String, Kind>);

/// The paths of a kind as a map, in byte order.
#[derive(Debug)]
struct KeysView<'a>(&'a BTreeMap<String, KeyStat>);

/// The types of a path as a map: the types that occur, in the order of
/// [`JsonType`].
#[derive(Debug)]
struct TypesView<'a>(&'a [Tally; 7]);

impl Serialize for KindsView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, kind) in self.0 {
            let view = KindView {
                entries: kind.entries,
                cut: kind.cut.entries,
                keys: KeysView(&kind.keys),
            };
            map.serialize_entry(name, &view)?;
        }
        map.end()
    }
}

impl Serialize for KeysView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (path, stat) in self.0 {
            let view = KeyView {
                entries: stat.total.entries,
                types: TypesView(&stat.types),
            };
            map.serialize_entry(path, &view)?;
        }
        map.end()
    }
}

impl Serialize for TypesView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let present = self.0.iter().filter(|tally| tally.entries > 0).count();
        let mut map = serializer.serialize_map(Some(present))?;
        for (ty, tally) in JsonType::ALL.iter().zip(self.0) {
            if tally.entries > 0 {
                map.serialize_entry(ty.name(), &tally.entries)?;
            }
        }
        map.end()
    }
}

fn group_view(group: &Group) -> GroupView<'_> {
    GroupView {
        source: group.source.as_str(),
        source_version: group.version.as_deref(),
        entries: group.entries,
        not_json: group.not_json,
        kinds: KindsView(&group.kinds),
    }
}

/// What a version changed against the one before it.
#[derive(Debug, Serialize)]
struct ChangeView<'a> {
    source: &'static str,
    from: &'a str,
    to: &'a str,
    kinds_added: Vec<&'a str>,
    kinds_dropped: Vec<&'a str>,
    keys_added: Vec<KeyChange<'a>>,
    keys_dropped: Vec<KeyChange<'a>>,
    types_changed: Vec<TypesChange<'a>>,
}

/// A path added or dropped, with its types.
#[derive(Debug, Serialize)]
struct KeyChange<'a> {
    kind: &'a str,
    path: &'a str,
    types: Vec<&'static str>,
}

/// A path in both versions whose types differ.
#[derive(Debug, Serialize)]
struct TypesChange<'a> {
    kind: &'a str,
    path: &'a str,
    from: Vec<&'static str>,
    to: Vec<&'static str>,
}

/// The names of the types that occur, in the order of [`JsonType`].
fn type_names(types: &[Tally; 7]) -> Vec<&'static str> {
    JsonType::ALL
        .iter()
        .zip(types)
        .filter(|(_, tally)| tally.entries > 0)
        .map(|(ty, _)| ty.name())
        .collect()
}

/// Compares a group with the one before it.
fn change<'a>(before: &'a Group, now: &'a Group) -> ChangeView<'a> {
    let mut diff = ChangeView {
        source: now.source.as_str(),
        from: before.version.as_deref().unwrap_or_default(),
        to: now.version.as_deref().unwrap_or_default(),
        kinds_added: Vec::new(),
        kinds_dropped: Vec::new(),
        keys_added: Vec::new(),
        keys_dropped: Vec::new(),
        types_changed: Vec::new(),
    };
    for (name, kind) in &now.kinds {
        match before.kinds.get(name) {
            None => diff.kinds_added.push(name),
            Some(earlier) => compare_keys(name, earlier, kind, &mut diff),
        }
    }
    for name in before.kinds.keys() {
        if !now.kinds.contains_key(name) {
            diff.kinds_dropped.push(name);
        }
    }
    diff
}

/// Compares the paths of a kind that both groups hold.
fn compare_keys<'a>(name: &'a str, before: &'a Kind, now: &'a Kind, diff: &mut ChangeView<'a>) {
    for (path, stat) in &now.keys {
        match before.keys.get(path) {
            None => diff.keys_added.push(KeyChange {
                kind: name,
                path,
                types: type_names(&stat.types),
            }),
            Some(earlier) => {
                let from = type_names(&earlier.types);
                let to = type_names(&stat.types);
                if from != to {
                    diff.types_changed.push(TypesChange {
                        kind: name,
                        path,
                        from,
                        to,
                    });
                }
            }
        }
    }
    for (path, stat) in &before.keys {
        if !now.keys.contains_key(path) {
            diff.keys_dropped.push(KeyChange {
                kind: name,
                path,
                types: type_names(&stat.types),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn report() -> SchemaReport {
        SchemaReport::new(KindKey::new("type").unwrap(), Limits::DEFAULT)
    }

    fn version(text: &str) -> SourceVersion {
        SourceVersion::new(text).unwrap()
    }

    fn feed(report: &mut SchemaReport, text: Option<&str>, raw: &[u8]) {
        let version = text.map(version);
        report.add(Source::ClaudeCode, version.as_ref(), raw);
    }

    fn doc(report: &SchemaReport) -> Value {
        serde_json::to_value(report.view()).unwrap()
    }

    #[test]
    fn two_kinds() {
        let mut report = report();
        feed(&mut report, None, br#"{"type":"a"}"#);
        feed(&mut report, None, br#"{"type":"a","x":1}"#);
        feed(&mut report, None, br#"{"type":"b"}"#);
        let doc = doc(&report);
        assert_eq!(doc["kind_key"], "type");
        assert_eq!(doc["entries"], 3);
        assert_eq!(doc["groups_cut"], 0);
        let kinds = &doc["groups"][0]["kinds"];
        assert_eq!(kinds["a"]["entries"], 2);
        assert_eq!(kinds["b"]["entries"], 1);
        assert_eq!(kinds["a"]["cut"], 0);
        assert_eq!(kinds["a"]["keys"][".type"]["entries"], 2);
        assert_eq!(kinds["a"]["keys"][".x"]["entries"], 1);
    }

    #[test]
    fn a_key_with_two_types() {
        let mut report = report();
        feed(&mut report, None, br#"{"type":"a","id":1}"#);
        feed(&mut report, None, br#"{"type":"a","id":"x"}"#);
        feed(
            &mut report,
            None,
            br#"{"type":"f","a":1.5,"b":1.0,"c":-0,"d":1,"e":123456789012345678901234567890}"#,
        );
        let doc = doc(&report);
        let kinds = &doc["groups"][0]["kinds"];
        let id = &kinds["a"]["keys"][".id"];
        assert_eq!(id["entries"], 2);
        assert_eq!(id["types"], json!({"integer": 1, "string": 1}));
        let keys = &kinds["f"]["keys"];
        for path in [".a", ".b", ".c", ".e"] {
            assert_eq!(keys[path]["types"], json!({"float": 1}), "{path}");
        }
        assert_eq!(keys[".d"]["types"], json!({"integer": 1}));
    }

    #[test]
    fn a_key_added_in_a_later_version() {
        let mut report = report();
        feed(
            &mut report,
            Some("1.0"),
            br#"{"type":"a","id":1,"old":true}"#,
        );
        feed(&mut report, None, br#"{"type":"a"}"#);
        feed(
            &mut report,
            Some("1.1"),
            br#"{"type":"a","id":"x","new":true}"#,
        );
        let doc = doc(&report);
        let groups = doc["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0]["source_version"], "1.0");
        assert!(groups[1]["source_version"].is_null());
        assert_eq!(groups[2]["source_version"], "1.1");
        let changes = doc["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0],
            json!({
                "source": "claude-code",
                "from": "1.0",
                "to": "1.1",
                "kinds_added": [],
                "kinds_dropped": [],
                "keys_added": [{"kind": "a", "path": ".new", "types": ["boolean"]}],
                "keys_dropped": [{"kind": "a", "path": ".old", "types": ["boolean"]}],
                "types_changed": [
                    {"kind": "a", "path": ".id", "from": ["integer"], "to": ["string"]}
                ],
            })
        );
    }

    #[test]
    fn kinds_added_and_dropped() {
        let mut report = report();
        feed(&mut report, Some("1.0"), br#"{"type":"old"}"#);
        feed(&mut report, Some("1.1"), br#"{"type":"new"}"#);
        let changes = doc(&report)["changes"].clone();
        assert_eq!(changes[0]["kinds_added"], json!(["new"]));
        assert_eq!(changes[0]["kinds_dropped"], json!(["old"]));
        assert_eq!(changes[0]["keys_added"], json!([]));
    }

    #[test]
    fn an_entry_that_is_not_json() {
        let mut report = report();
        let not_utf8 = b"{\"type\":\"a\",\"x\":\"\xff\xfe\"}";
        let bad: [&[u8]; 7] = [
            b"{not json",
            br#"{"type":"a"} trailing"#,
            br#"{"type":"a","x":"\ud800"}"#,
            br#"{"type":"a","x":1e400}"#,
            not_utf8,
            b"",
            b"   ",
        ];
        for raw in bad {
            feed(&mut report, None, raw);
        }
        feed(&mut report, None, br#"{"type":"a","y":1}"#);
        feed(&mut report, None, br#"{"type":"a","y":2}"#);
        let doc = doc(&report);
        let group = &doc["groups"][0];
        assert_eq!(group["entries"], 9);
        assert_eq!(group["not_json"], 7);
        let kinds = group["kinds"].as_object().unwrap();
        assert_eq!(kinds.len(), 1);
        assert_eq!(group["kinds"]["a"]["entries"], 2);
        let keys = group["kinds"]["a"]["keys"].as_object().unwrap();
        let names: Vec<&str> = keys.keys().map(String::as_str).collect();
        assert_eq!(names, [".type", ".y"]);
        assert_eq!(group["kinds"]["a"]["keys"][".y"]["entries"], 2);
    }

    #[test]
    fn nesting_past_the_limit_is_not_json() {
        let mut report = report();
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        feed(&mut report, None, deep.as_bytes());
        let doc = doc(&report);
        assert_eq!(doc["groups"][0]["not_json"], 1);
        assert_eq!(doc["groups"][0]["kinds"], json!({}));
    }

    #[test]
    fn a_version_of_no_json() {
        let mut report = report();
        feed(&mut report, Some("1.0"), br#"{"type":"a","x":1}"#);
        feed(&mut report, Some("1.1"), b"nope");
        feed(&mut report, Some("1.1"), b"nope again");
        feed(&mut report, Some("1.2"), br#"{"type":"a","x":1,"y":1}"#);
        let doc = doc(&report);
        assert_eq!(doc["groups"][1]["source_version"], "1.1");
        assert_eq!(doc["groups"][1]["not_json"], 2);
        assert_eq!(doc["groups"][1]["kinds"], json!({}));
        let changes = doc["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0]["from"], "1.0");
        assert_eq!(changes[0]["to"], "1.2");
        assert_eq!(
            changes[0]["keys_added"],
            json!([{"kind": "a", "path": ".y", "types": ["integer"]}])
        );
    }

    #[test]
    fn markers_and_tokens() {
        let mut report = report();
        feed(&mut report, None, br#"{"x":1}"#);
        let long = format!(r#"{{"type":"{}"}}"#, "a".repeat(33));
        let limit = format!(r#"{{"type":"{}"}}"#, "b".repeat(32));
        let not_tokens: [&[u8]; 8] = [
            long.as_bytes(),
            br#"{"type":"a/b"}"#,
            br#"{"type":"a:b"}"#,
            br#"{"type":"a b"}"#,
            br#"{"type":1}"#,
            br#"{"type":""}"#,
            br#"{"type":null}"#,
            br#"{"type":{"a":1}}"#,
        ];
        for raw in not_tokens {
            feed(&mut report, None, raw);
        }
        feed(&mut report, None, limit.as_bytes());
        feed(&mut report, None, br#"{"type":"a.b-c_1"}"#);
        feed(&mut report, None, b"[1,2]");
        feed(&mut report, None, br#""text""#);
        let printed = doc(&report);
        let kinds = &printed["groups"][0]["kinds"];
        assert_eq!(kinds["(none)"]["entries"], 1);
        assert_eq!(kinds["(not a token)"]["entries"], 8);
        assert_eq!(kinds["b".repeat(32).as_str()]["entries"], 1);
        assert_eq!(kinds["a.b-c_1"]["entries"], 1);
        assert!(kinds.get("a/b").is_none());
        assert!(kinds.get("a".repeat(33).as_str()).is_none());
        // Only the root is recorded under a root that is not an object.
        let root = &kinds["(not an object)"];
        assert_eq!(root["entries"], 2);
        assert_eq!(root["keys"]["."]["types"], json!({"string": 1, "array": 1}));
        assert_eq!(root["keys"].as_object().unwrap().len(), 1);

        // Past the kinds a group may hold.
        let limits = Limits {
            max_kinds: 2,
            ..Limits::DEFAULT
        };
        let mut report = SchemaReport::new(KindKey::new("type").unwrap(), limits);
        for kind in ["a", "b", "c", "d", "a"] {
            let raw = format!(r#"{{"type":"{kind}"}}"#);
            feed(&mut report, None, raw.as_bytes());
        }
        let capped = doc(&report);
        let kinds = capped["groups"][0]["kinds"].as_object().unwrap();
        let names: Vec<&str> = kinds.keys().map(String::as_str).collect();
        assert_eq!(names, ["(other kinds)", "a", "b"]);
        assert_eq!(kinds["(other kinds)"]["entries"], 2);
        assert_eq!(kinds["a"]["entries"], 2);
    }

    #[test]
    fn a_kind_key_of_the_command_line() {
        let mut report = SchemaReport::new(KindKey::new("kind").unwrap(), Limits::DEFAULT);
        feed(&mut report, None, br#"{"type":"x","kind":"k"}"#);
        let doc = doc(&report);
        assert_eq!(doc["kind_key"], "kind");
        assert!(doc["groups"][0]["kinds"].get("k").is_some());
        assert!(KindKey::new("").is_err());
        assert!(KindKey::new(&"k".repeat(129)).is_err());
        assert!(KindKey::new(&"k".repeat(128)).is_ok());
    }

    #[test]
    fn a_repeated_kind_key() {
        let mut report = report();
        feed(&mut report, None, br#"{"type":"a","type":"b"}"#);
        let doc = doc(&report);
        let kinds = doc["groups"][0]["kinds"].as_object().unwrap();
        assert_eq!(kinds.len(), 1);
        assert_eq!(kinds["a"]["entries"], 1);
        assert_eq!(kinds["a"]["keys"][".type"]["entries"], 1);
    }

    #[test]
    fn paths() {
        let mut report = report();
        feed(
            &mut report,
            None,
            "{\"type\":\"p\",\"a\":{\"b\":1,\"c d\":[{\"e\":true},{\"e\":2}]},\
             \"\":null,\"1x\":0,\"\u{e9}\":0,\"q\\\"\\n\":0,\"\\b\\f\\u007f\":0}"
                .as_bytes(),
        );
        let doc = doc(&report);
        let keys = doc["groups"][0]["kinds"]["p"]["keys"].as_object().unwrap();
        let mut names: Vec<&str> = keys.keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut expected = vec![
            ".type",
            ".a",
            ".a.b",
            ".a.\"c d\"",
            ".a.\"c d\"[]",
            ".a.\"c d\"[].e",
            ".\"\"",
            ".\"1x\"",
            ".\"\u{e9}\"",
            ".\"q\\\"\\n\"",
            ".\"\\b\\f\\u007f\"",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
        assert_eq!(keys[".a"]["types"], json!({"object": 1}));
        assert_eq!(keys[".a.\"c d\""]["types"], json!({"array": 1}));
        assert_eq!(keys[".a.\"c d\"[]"]["types"], json!({"object": 1}));
        assert_eq!(
            keys[".a.\"c d\"[].e"]["types"],
            json!({"boolean": 1, "integer": 1})
        );
        assert_eq!(keys[".a.\"c d\"[].e"]["entries"], 1);
        assert_eq!(keys[".\"\""]["types"], json!({"null": 1}));
    }

    #[test]
    fn counts_are_per_entry() {
        let mut report = report();
        feed(
            &mut report,
            None,
            br#"{"type":"c","items":[{"k":1},{"k":2},{"k":3}]}"#,
        );
        let keys = doc(&report)["groups"][0]["kinds"]["c"]["keys"].clone();
        assert_eq!(keys[".items"]["entries"], 1);
        assert_eq!(keys[".items[]"]["entries"], 1);
        assert_eq!(keys[".items[]"]["types"], json!({"object": 1}));
        assert_eq!(keys[".items[].k"]["entries"], 1);
        assert_eq!(keys[".items[].k"]["types"], json!({"integer": 1}));
        feed(&mut report, None, br#"{"type":"c","items":[{"k":"s"}]}"#);
        let keys = doc(&report)["groups"][0]["kinds"]["c"]["keys"].clone();
        assert_eq!(keys[".items[].k"]["entries"], 2);
        assert_eq!(
            keys[".items[].k"]["types"],
            json!({"integer": 1, "string": 1})
        );
    }

    #[test]
    fn bounds() {
        // The depth: `.a.b.c` is a third segment.
        let limits = Limits {
            max_depth: 2,
            ..Limits::DEFAULT
        };
        let mut report = SchemaReport::new(KindKey::new("type").unwrap(), limits);
        feed(
            &mut report,
            None,
            br#"{"type":"d","a":{"b":{"c":1,"d":2}}}"#,
        );
        feed(&mut report, None, br#"{"type":"d","a":{"b":{"c":[1]}}}"#);
        let kind = doc(&report)["groups"][0]["kinds"]["d"].clone();
        assert_eq!(kind["cut"], 2);
        let names: Vec<&str> = kind["keys"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, [".a", ".a.b", ".type"]);

        // The bytes of a key, and nothing under a key that is too long.
        let limits = Limits {
            max_key_bytes: 4,
            ..Limits::DEFAULT
        };
        let mut report = SchemaReport::new(KindKey::new("type").unwrap(), limits);
        feed(
            &mut report,
            None,
            br#"{"type":"k","abcde":{"z":1},"ab":{"x":1}}"#,
        );
        let kind = doc(&report)["groups"][0]["kinds"]["k"].clone();
        assert_eq!(kind["cut"], 1);
        let names: Vec<&str> = kind["keys"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, [".ab", ".ab.x", ".type"]);

        // The bytes of a path: `.ab.cd` is 6, `.ab.cde` is 7.
        let limits = Limits {
            max_path_bytes: 6,
            ..Limits::DEFAULT
        };
        let mut report = SchemaReport::new(KindKey::new("type").unwrap(), limits);
        feed(
            &mut report,
            None,
            br#"{"type":"l","ab":{"cd":{"e":1},"cde":1}}"#,
        );
        let kind = doc(&report)["groups"][0]["kinds"]["l"].clone();
        assert_eq!(kind["cut"], 1);
        let names: Vec<&str> = kind["keys"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, [".ab", ".ab.cd", ".type"]);

        // The budget: one byte short of what the entry needs refuses the
        // last record, the path.
        let mut whole = report_with(Limits::DEFAULT);
        feed(&mut whole, None, br#"{"type":"b"}"#);
        let limits = Limits {
            report_bytes: whole.used - 1,
            ..Limits::DEFAULT
        };
        let mut report = report_with(limits);
        feed(&mut report, None, br#"{"type":"b"}"#);
        feed(&mut report, None, br#"{"type":"b"}"#);
        let kind = doc(&report)["groups"][0]["kinds"]["b"].clone();
        assert_eq!(kind["entries"], 2);
        assert_eq!(kind["cut"], 2);
        assert_eq!(kind["keys"], json!({}));

        // The groups, and a version that is too long.
        let limits = Limits {
            max_groups: 1,
            max_version_bytes: 3,
            ..Limits::DEFAULT
        };
        let mut report = report_with(limits);
        feed(&mut report, Some("1.0"), br#"{"type":"g"}"#);
        feed(&mut report, Some("1.1"), br#"{"type":"g"}"#);
        feed(&mut report, Some("1.0.0"), br#"{"type":"g"}"#);
        feed(&mut report, Some("1.0"), br#"{"type":"g"}"#);
        let capped = doc(&report);
        assert_eq!(capped["entries"], 4);
        assert_eq!(capped["groups_cut"], 2);
        assert_eq!(capped["groups"].as_array().unwrap().len(), 1);
        assert_eq!(capped["groups"][0]["entries"], 2);
        let limits = Limits {
            max_version_bytes: 3,
            ..Limits::DEFAULT
        };
        let mut report = report_with(limits);
        feed(&mut report, Some("1.0.0"), br#"{"type":"g"}"#);
        let doc = doc(&report);
        assert_eq!(doc["groups_cut"], 1);
        assert_eq!(doc["groups"], json!([]));
    }

    fn report_with(limits: Limits) -> SchemaReport {
        SchemaReport::new(KindKey::new("type").unwrap(), limits)
    }

    #[test]
    fn same_entries_same_bytes() {
        let entries: [&[u8]; 4] = [
            br#"{"type":"a","x":1}"#,
            br#"{"type":"b"}"#,
            br#"{"type":"a","y":"s","z":{"q":null}}"#,
            b"not json",
        ];
        let mut forward = report();
        let mut backward = report();
        for raw in entries {
            feed(&mut forward, Some("1.0"), raw);
        }
        for raw in entries.iter().rev() {
            feed(&mut backward, Some("1.0"), raw);
        }
        let one = serde_json::to_string(&forward.view()).unwrap();
        let other = serde_json::to_string(&backward.view()).unwrap();
        assert_eq!(one, other);
    }
}
