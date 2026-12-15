//! A row of OpenCode's database as values the collector owns, and the pure
//! functions from it to what an entry holds: the raw bytes, the slot, the
//! session, the sequence and the two times.
//!
//! # Flow
//!
//! ```text
//! the columns of a row, as SQLite gave them (Cell for each) + the joined value
//!   │
//!   └─> Row (columns sorted by the bytes of their names)
//!         │
//!         ├─> raw_bytes(table, row, json columns) ──> {"table":..,"row":{..}}
//!         ├─> slot(stream, row, key columns)      ──> <stream>:<key as a JSON array>
//!         ├─> session(cell)                       ──> text of 1 to 4096 bytes
//!         ├─> sequence(rule, row)                 ──> an i64, every step checked
//!         └─> times(row)                          ──> event time, update time, unread?
//! ```
//!
//! # Invariants
//!
//! - **The bytes are the same on every run.** The raw bytes are one compact JSON
//!   object, `{"table":"<SQLite name of the table>","row":{"<column>":<value>,..}}`,
//!   the keys `table` then `row`, and in `row` every column sorted by the bytes
//!   of its name, so a table the harness rebuilds with its columns in another
//!   order gives the same bytes. They are written by `serde_json::to_writer`
//!   from a `Serialize` of this module, a map over the sorted columns, and never
//!   through `serde_json::Value` or `Map`, whose order depends on a feature
//!   another crate can turn on.
//! - **A value keeps its storage class.** Null is `null`. An integer is a JSON
//!   number, exact. A real is a JSON number whose text this module lays out
//!   (`real_text`): the shortest digits that read back as the same `f64`, laid
//!   out as ECMAScript's `Number::toString` does, a value with no fraction
//!   written without an exponent (below `1e21`) keeping `.0` and negative zero
//!   being `-0.0`; an infinite one is `{"$real":"Infinity"}` or
//!   `{"$real":"-Infinity"}` (SQLite stores no NaN, and one that came would be `{"$real":"NaN"}`).
//!   UTF-8 text is a JSON string. Text that is not UTF-8 is
//!   `{"$base64":true,"encoded":"<standard base64>","type":"text"}`, and a blob
//!   `{"$base64":true,"encoded":"<standard base64>"}`.
//! - **A JSON column is the JSON it holds.** A value of a column the table's
//!   definition says holds JSON, when it is UTF-8 text that is valid JSON, is
//!   written through `serde_json::value::RawValue`: byte for byte inside, no key
//!   reordered, no number rewritten, and the whitespace before and after the
//!   value dropped. Any other value of such a column is written as any column's.
//!   JSON nested deeper than `serde_json` reads (128 levels) is text.
//! - **What the form does not tell apart.** In a JSON column the text `"x"` and
//!   the text `x` both give `"x"`, the text `123` and the integer 123 both give
//!   `123`, and JSON text shaped like a tag above gives what a blob or a real
//!   would. The harness writes those columns only as JSON text, so these cases
//!   come from values it does not write; and the entry keeps the column as the
//!   value it holds, which a wrapper around every JSON value would not. A value
//!   of a JSON column is either the JSON the harness wrote or a value it did not
//!   write in that form.
//! - **The format is fixed.** The order of keys, the form of each class and the
//!   list of JSON columns in `schema` are part of the raw bytes and so of every
//!   entry's identifier: changing any of them sends the rows of the tables it
//!   touches again, once, as new entries in their slots. The tests pin the exact
//!   bytes of every case, so a `serde_json` that writes an escape or an integer
//!   differently fails a test before a release. The text of a real is not left
//!   to `serde_json`: its writer of floats changed form within its major
//!   version (`1e21`, then `1e+21`), which would have sent every row holding a
//!   real again.
//! - **Two keys never give one slot.** The slot is `<stream>:` and the primary
//!   key's values as a compact JSON array in the key's order. JSON keeps text and
//!   numbers apart and escapes quotes, backslashes and every control byte (a zero
//!   byte is `\u0000`), so no slot holds a zero byte. A slot is at most 16 KiB
//!   and a session at most 4 KiB, which bounds what a row can make the collector
//!   hold. The entry's labels are made from them by the domain's
//!   `from_harness` constructors, which keep a text of at most 512 bytes as it is
//!   and label a longer one `sha256:` and the hex SHA-256 of its bytes, so no
//!   row is dropped for the length of its session or slot. The raw bytes are
//!   untouched.
//! - **The sequence is checked at every step.** A newer message is
//!   `seq * 2^32` and a newer part `seq * 2^32 + ordinal + 1`, `seq` that of its
//!   message, so a message's parts sort after it and before the next message.
//!   `seq` must be in `-2^31 ..= 2^31 - 1` and `ordinal` in `0 ..= 2^32 - 2`. An
//!   older message is `2 * time_created`, an older part `2 * time_created + 1` of
//!   its message. A session and an instruction row are `0`. Ties: older messages
//!   created in the same millisecond share a sequence, the parts of one older
//!   message share one, and every session and instruction row is at 0; within a
//!   stream the slot tells them apart, and across streams a reader orders equal
//!   sequences by stream and then by slot.
//! - **A time is a time or is not read.** The event time is `time_created` and
//!   the source's update time `time_updated`, integers of milliseconds, times
//!   1000 with checked arithmetic. A null is no time; a value that is not an
//!   integer, or is out of range, is no time and the entry counts once as
//!   unread.
//!
//! # Errors
//!
//! [`RowError`] says why a row cannot be placed. Each one makes the row a
//! `Skip`, never a failure of the run, and its fix is in the database or in the
//! harness: the row holds a value the collector does not place (a session or a
//! key that is not text, a sequence out of range, a part whose message is not
//! in the database), so the skip lasts as long as the row does.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::ser::{Error as _, SerializeMap};
use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use sesslog::domain::Timestamp;

use super::schema::{CREATED, SequenceRule, UPDATED};

/// The most bytes a slot holds.
const MAX_SLOT: usize = 16 * 1024;

/// The most bytes a session identifier holds.
const MAX_SESSION: usize = 4 * 1024;

/// The factor of a newer message's `seq`: the room of its parts.
const SEQ_SHIFT: i64 = 1 << 32;

/// The largest ordinal of a newer part: `2^32 - 2`, so that `ordinal + 1` fits
/// the room below the next message.
const MAX_ORDINAL: i64 = SEQ_SHIFT - 2;

/// The smallest `seq` of a newer message.
const MIN_SEQ: i64 = -(1 << 31);

/// The largest `seq` of a newer message.
const MAX_SEQ: i64 = (1 << 31) - 1;

/// A value of a column, in its SQLite storage class.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Cell {
    /// `NULL`.
    Null,
    /// An integer.
    Integer(i64),
    /// A real.
    Real(f64),
    /// Text, whatever its bytes are.
    Text(Vec<u8>),
    /// A blob.
    Blob(Vec<u8>),
}

/// What a missing column is: it has no value.
static NULL: Cell = Cell::Null;

/// A row: its columns sorted by the bytes of their names, and the value taken
/// from the joined table (null when there is none or no row matched).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Row {
    cells: Vec<(String, Cell)>,
    joined: Cell,
}

impl Row {
    /// A row of these columns, in any order.
    pub(super) fn new(mut cells: Vec<(String, Cell)>, joined: Cell) -> Self {
        cells.sort_by(|a, b| a.0.cmp(&b.0));
        Self { cells, joined }
    }

    /// The value of a column; a column that is not there is null.
    pub(super) fn get(&self, name: &str) -> &Cell {
        match self
            .cells
            .binary_search_by(|(column, _)| column.as_str().cmp(name))
        {
            Ok(index) => self.cells.get(index).map_or(&NULL, |(_, cell)| cell),
            Err(_) => &NULL,
        }
    }

    /// The value the join gave.
    fn joined(&self) -> &Cell {
        &self.joined
    }
}

/// Why a row cannot be placed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum RowError {
    /// The value of the session column is not a session identifier.
    #[error("the value of its session is {0}")]
    Session(&'static str),
    /// A value of the primary key cannot be written in a slot.
    #[error("its primary key holds {0}, which a slot cannot hold")]
    Key(&'static str),
    /// The slot is longer than the collector holds.
    #[error("its slot is {len} bytes, more than the 16 KiB the collector holds")]
    SlotTooLong {
        /// The length of the slot.
        len: usize,
    },
    /// A value the sequence is made of is not an integer.
    #[error("{0} is not an integer, so its sequence cannot be made")]
    NotInteger(&'static str),
    /// A value the sequence is made of is out of its range.
    #[error("{0} is out of the range its sequence takes")]
    OutOfRange(&'static str),
    /// A step of the sequence overflowed.
    #[error("its sequence does not fit 64 bits")]
    Overflow,
    /// The part's message is not in the database, or has no value to take.
    #[error("its message is not in the database, or has no sequence to take from")]
    NoMessage,
    /// A session, stream or slot the checks above let through is refused as a
    /// label, which no value reaches.
    #[error("its {0} is not a valid identifier")]
    Identifier(&'static str),
    /// The row could not be written as JSON.
    #[error("the row could not be written as JSON: {0}")]
    Encode(String),
}

/// The JSON of a text, with the whitespace around it dropped, or none when the
/// text is not JSON.
fn json_value(text: &str) -> Option<&RawValue> {
    // arch-lint: allow(no-silent-result-drop) reason="text that is not JSON is a plain string by design, which is the form of every other column"
    serde_json::from_str::<&RawValue>(text).ok()
}

/// A value of a column, as it is written.
struct Value<'a> {
    cell: &'a Cell,
    json: bool,
}

/// A value JSON has no form for: its bytes in base64, tagged.
fn tagged<S: Serializer>(
    serializer: S,
    bytes: &[u8],
    kind: Option<&str>,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(if kind.is_some() { 3 } else { 2 }))?;
    map.serialize_entry("$base64", &true)?;
    map.serialize_entry("encoded", &STANDARD.encode(bytes))?;
    if let Some(kind) = kind {
        map.serialize_entry("type", kind)?;
    }
    map.end()
}

/// The text of a finite real, decided here and not by `serde_json`, whose
/// writer of floats has changed its form within one major version (`1e21`,
/// then `1e+21`): the digits are the shortest that read back as the same
/// `f64`, as Rust's `{:e}` gives them; they are laid out as ECMAScript's
/// `Number::toString` lays them out (`0.000001`, `1e-7`, `123.5`,
/// `1e+21`), except that a value with no fraction written without an
/// exponent (below `1e21`) keeps `.0`, so it never reads as an integer, and
/// negative zero is `-0.0`. `None` only if `{:e}`
/// did not give `<digits>e<exponent>`.
fn real_text(value: f64) -> Option<String> {
    if value == 0.0 {
        return Some(
            if value.is_sign_negative() {
                "-0.0"
            } else {
                "0.0"
            }
            .to_owned(),
        );
    }
    let shortest = format!("{:e}", value.abs());
    let (mantissa, exponent) = shortest.split_once('e')?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let Ok(exponent) = exponent.parse::<i64>() else {
        return None;
    };
    // The value is 0.<digits> times ten to the power `point`. An `f64` has at
    // most 17 such digits and `point` lies within -323..=309, so the casts
    // below are of small values of the sign each branch checks.
    let point = exponent + 1;
    let count = digits.len() as i64;
    let mut text = String::new();
    if value.is_sign_negative() {
        text.push('-');
    }
    if count <= point && point <= 21 {
        text.push_str(&digits);
        text.extend(std::iter::repeat_n('0', (point - count) as usize));
        text.push_str(".0");
    } else if 0 < point && point <= 21 {
        let (whole, fraction) = digits.split_at(point as usize);
        text.push_str(whole);
        text.push('.');
        text.push_str(fraction);
    } else if -6 < point && point <= 0 {
        text.push_str("0.");
        text.extend(std::iter::repeat_n('0', (-point) as usize));
        text.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        text.push_str(first);
        if !rest.is_empty() {
            text.push('.');
            text.push_str(rest);
        }
        text.push('e');
        text.push(if exponent < 0 { '-' } else { '+' });
        text.push_str(&exponent.abs().to_string());
    }
    Some(text)
}

/// A real: a number, or the tag of a value JSON cannot hold.
fn real<S: Serializer>(serializer: S, value: f64) -> Result<S::Ok, S::Error> {
    if value.is_finite() {
        let text =
            real_text(value).ok_or_else(|| S::Error::custom("a real could not be written"))?;
        let number = RawValue::from_string(text).map_err(S::Error::custom)?;
        return number.serialize(serializer);
    }
    let word = if value.is_nan() {
        "NaN"
    } else if value.is_sign_negative() {
        "-Infinity"
    } else {
        "Infinity"
    };
    let mut map = serializer.serialize_map(Some(1))?;
    map.serialize_entry("$real", word)?;
    map.end()
}

impl Serialize for Value<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.cell {
            Cell::Null => serializer.serialize_none(),
            Cell::Integer(value) => serializer.serialize_i64(*value),
            Cell::Real(value) => real(serializer, *value),
            Cell::Blob(bytes) => tagged(serializer, bytes, None),
            Cell::Text(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => match self.json.then(|| json_value(text)).flatten() {
                    Some(raw) => raw.serialize(serializer),
                    None => serializer.serialize_str(text),
                },
                Err(_) => tagged(serializer, bytes, Some("text")),
            },
        }
    }
}

/// The columns of a row, as a map in their order.
struct Columns<'a> {
    row: &'a Row,
    json_columns: &'a [&'a str],
}

impl Serialize for Columns<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.row.cells.len()))?;
        for (name, cell) in &self.row.cells {
            let json = self.json_columns.contains(&name.as_str());
            map.serialize_entry(name, &Value { cell, json })?;
        }
        map.end()
    }
}

/// The whole object: the table, then the row.
struct Encoded<'a> {
    table: &'a str,
    columns: Columns<'a>,
}

impl Serialize for Encoded<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("table", self.table)?;
        map.serialize_entry("row", &self.columns)?;
        map.end()
    }
}

/// The raw bytes of a row of `table`, whose columns `json_columns` hold JSON.
///
/// # Errors
///
/// [`RowError::Encode`] when `serde_json` fails to write it, which no value
/// here causes.
pub(super) fn raw_bytes(
    table: &str,
    row: &Row,
    json_columns: &[&str],
) -> Result<Vec<u8>, RowError> {
    let encoded = Encoded {
        table,
        columns: Columns { row, json_columns },
    };
    let mut bytes = Vec::new();
    serde_json::to_writer(&mut bytes, &encoded)
        .map_err(|error| RowError::Encode(error.to_string()))?;
    Ok(bytes)
}

/// A value of a slot's key.
#[derive(Serialize)]
#[serde(untagged)]
enum Part<'a> {
    Text(&'a str),
    Integer(i64),
}

/// The slot of a row: the stream, `:`, and the values of its key columns as a
/// JSON array.
///
/// # Errors
///
/// [`RowError::Key`] for a null, a blob, a real or text that is not UTF-8, and
/// [`RowError::SlotTooLong`] for a slot over 16 KiB.
pub(super) fn slot(stream: &str, row: &Row, key_columns: &[&str]) -> Result<String, RowError> {
    let mut parts = Vec::with_capacity(key_columns.len());
    for column in key_columns {
        parts.push(match row.get(column) {
            Cell::Integer(value) => Part::Integer(*value),
            Cell::Text(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => Part::Text(text),
                Err(_) => return Err(RowError::Key("text that is not UTF-8")),
            },
            Cell::Null => return Err(RowError::Key("a null")),
            Cell::Blob(_) => return Err(RowError::Key("a blob")),
            Cell::Real(_) => return Err(RowError::Key("a real number")),
        });
    }
    let key = serde_json::to_string(&parts).map_err(|error| RowError::Encode(error.to_string()))?;
    let slot = format!("{stream}:{key}");
    if slot.len() > MAX_SLOT {
        return Err(RowError::SlotTooLong { len: slot.len() });
    }
    Ok(slot)
}

/// The session of a row, from the value of its session column.
///
/// # Errors
///
/// [`RowError::Session`] for a value that is not text, is empty, is not UTF-8,
/// holds a zero byte or is over 4 KiB.
pub(super) fn session(cell: &Cell) -> Result<String, RowError> {
    let Cell::Text(bytes) = cell else {
        return Err(RowError::Session("not text"));
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(RowError::Session("not UTF-8"));
    };
    if text.is_empty() {
        return Err(RowError::Session("empty"));
    }
    if text.contains('\0') {
        return Err(RowError::Session("holding a zero byte"));
    }
    if text.len() > MAX_SESSION {
        return Err(RowError::Session("over 4 KiB"));
    }
    Ok(text.to_owned())
}

/// An integer, or why the value is not one.
fn integer(cell: &Cell, what: &'static str) -> Result<i64, RowError> {
    match cell {
        Cell::Integer(value) => Ok(*value),
        _ => Err(RowError::NotInteger(what)),
    }
}

/// The sequence a newer message has: `seq * 2^32`, with `seq` in range.
fn newer_base(seq: i64, what: &'static str) -> Result<i64, RowError> {
    if !(MIN_SEQ..=MAX_SEQ).contains(&seq) {
        return Err(RowError::OutOfRange(what));
    }
    seq.checked_mul(SEQ_SHIFT).ok_or(RowError::Overflow)
}

/// Twice a creation time, the sequence an older message has.
fn doubled(created: i64) -> Result<i64, RowError> {
    created.checked_mul(2).ok_or(RowError::Overflow)
}

/// The sequence of a row by its table's rule.
///
/// # Errors
///
/// [`RowError`] for a value that is not an integer, out of its range, whose
/// product or sum overflows, or a part whose message is not in the database.
pub(super) fn sequence(rule: &SequenceRule, row: &Row) -> Result<i64, RowError> {
    match rule {
        SequenceRule::Zero => Ok(0),
        SequenceRule::NewerMessage { seq } => {
            newer_base(integer(row.get(seq), "its seq")?, "its seq")
        }
        SequenceRule::NewerPart { ordinal } => {
            let seq = joined_integer(row, "the seq of its message")?;
            let base = newer_base(seq, "the seq of its message")?;
            let ordinal = integer(row.get(ordinal), "its ordinal")?;
            if !(0..=MAX_ORDINAL).contains(&ordinal) {
                return Err(RowError::OutOfRange("its ordinal"));
            }
            base.checked_add(ordinal + 1).ok_or(RowError::Overflow)
        }
        SequenceRule::OlderMessage { created } => {
            doubled(integer(row.get(created), "its creation time")?)
        }
        SequenceRule::OlderPart => {
            let created = joined_integer(row, "the creation time of its message")?;
            doubled(created)?.checked_add(1).ok_or(RowError::Overflow)
        }
    }
}

/// The integer the join gave, or why there is none.
fn joined_integer(row: &Row, what: &'static str) -> Result<i64, RowError> {
    match row.joined() {
        Cell::Null => Err(RowError::NoMessage),
        other => integer(other, what),
    }
}

/// The times of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Times {
    /// When the row was created, if it says and it was read.
    pub(super) event: Option<Timestamp>,
    /// When the harness last updated the row, if it says and it was read.
    pub(super) updated: Option<Timestamp>,
    /// Whether a time was there and was not read: counted once for the entry.
    pub(super) unread: bool,
}

/// What a time column holds.
enum TimeRead {
    Absent,
    Read(Timestamp),
    Unread,
}

/// A time of milliseconds as the domain's.
fn read_time(cell: &Cell) -> TimeRead {
    match cell {
        Cell::Null => TimeRead::Absent,
        Cell::Integer(millis) => match millis.checked_mul(1_000) {
            Some(micros) => match Timestamp::from_unix_micros(micros) {
                Ok(time) => TimeRead::Read(time),
                Err(_) => TimeRead::Unread,
            },
            None => TimeRead::Unread,
        },
        Cell::Real(_) | Cell::Text(_) | Cell::Blob(_) => TimeRead::Unread,
    }
}

/// The event time, the update time and whether either was there and not read.
pub(super) fn times(row: &Row) -> Times {
    let mut unread = false;
    let mut take = |cell: &Cell| match read_time(cell) {
        TimeRead::Absent => None,
        TimeRead::Read(time) => Some(time),
        TimeRead::Unread => {
            unread = true;
            None
        }
    };
    let event = take(row.get(CREATED));
    let updated = take(row.get(UPDATED));
    Times {
        event,
        updated,
        unread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Cell {
        Cell::Text(value.as_bytes().to_vec())
    }

    fn row(cells: Vec<(&str, Cell)>) -> Row {
        row_joined(cells, Cell::Null)
    }

    fn row_joined(cells: Vec<(&str, Cell)>, joined: Cell) -> Row {
        let cells = cells
            .into_iter()
            .map(|(name, cell)| (name.to_owned(), cell))
            .collect();
        Row::new(cells, joined)
    }

    fn bytes(cells: Vec<(&str, Cell)>, json: &[&str]) -> String {
        String::from_utf8(raw_bytes("t", &row(cells), json).unwrap()).unwrap()
    }

    #[test]
    fn null_and_integers_are_exact() {
        assert_eq!(
            bytes(
                vec![
                    ("a", Cell::Null),
                    ("b", Cell::Integer(i64::MIN)),
                    ("c", Cell::Integer(i64::MAX)),
                    ("d", Cell::Integer(0)),
                ],
                &[]
            ),
            r#"{"table":"t","row":{"a":null,"b":-9223372036854775808,"c":9223372036854775807,"d":0}}"#
        );
    }

    #[test]
    fn a_real_is_the_shortest_text_that_reads_back() {
        assert_eq!(
            bytes(
                vec![
                    ("a", Cell::Real(1.5)),
                    ("b", Cell::Real(-0.0)),
                    ("c", Cell::Real(0.1)),
                    ("d", Cell::Real(1e21)),
                    ("e", Cell::Real(f64::MAX)),
                ],
                &[]
            ),
            r#"{"table":"t","row":{"a":1.5,"b":-0.0,"c":0.1,"d":1e+21,"e":1.7976931348623157e+308}}"#
        );
    }

    #[test]
    fn the_text_of_a_real_is_laid_out_here_and_reads_back() {
        for (value, written) in [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (100.0, "100.0"),
            (1e20, "100000000000000000000.0"),
            (1e21, "1e+21"),
            (123.5, "123.5"),
            (-2.5, "-2.5"),
            (0.000001, "0.000001"),
            (1e-7, "1e-7"),
            (-2.5e-10, "-2.5e-10"),
            (1.25e22, "1.25e+22"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
        ] {
            let text = real_text(value).unwrap();
            assert_eq!(text, written, "{value:e}");
            let back: f64 = text.parse().unwrap();
            assert_eq!(back.to_bits(), value.to_bits(), "{text}");
        }
    }

    #[test]
    fn an_infinite_real_is_tagged() {
        assert_eq!(
            bytes(
                vec![
                    ("a", Cell::Real(f64::INFINITY)),
                    ("b", Cell::Real(f64::NEG_INFINITY)),
                    ("c", Cell::Real(f64::NAN)),
                ],
                &[]
            ),
            r#"{"table":"t","row":{"a":{"$real":"Infinity"},"b":{"$real":"-Infinity"},"c":{"$real":"NaN"}}}"#
        );
    }

    #[test]
    fn text_is_a_string_with_every_control_byte_escaped() {
        assert_eq!(
            bytes(vec![("a", text("a\"b\\c\n\u{1}\0z é"))], &[]),
            r#"{"table":"t","row":{"a":"a\"b\\c\n\u0001\u0000z é"}}"#
        );
    }

    #[test]
    fn text_that_is_not_utf8_and_a_blob_are_base64() {
        assert_eq!(
            bytes(
                vec![
                    ("a", Cell::Text(vec![0xff, 0x61])),
                    ("b", Cell::Blob(vec![0, 1, 2])),
                    ("c", Cell::Blob(Vec::new())),
                ],
                &[]
            ),
            concat!(
                r#"{"table":"t","row":{"a":{"$base64":true,"encoded":"/2E=","type":"text"},"#,
                r#""b":{"$base64":true,"encoded":"AAEC"},"c":{"$base64":true,"encoded":""}}}"#
            )
        );
    }

    #[test]
    fn columns_given_out_of_order_are_written_sorted_after_the_table() {
        let one = bytes(
            vec![
                ("b", Cell::Integer(2)),
                ("a", Cell::Integer(1)),
                ("B", Cell::Null),
            ],
            &[],
        );
        let other = bytes(
            vec![
                ("B", Cell::Null),
                ("a", Cell::Integer(1)),
                ("b", Cell::Integer(2)),
            ],
            &[],
        );
        assert_eq!(one, other);
        assert_eq!(one, r#"{"table":"t","row":{"B":null,"a":1,"b":2}}"#);
    }

    #[test]
    fn a_json_column_that_holds_json_is_written_as_it_is() {
        let json = r#"{"b": 1,  "a":[1, 2.50, 1e2], "n": 12345678901234567890123}"#;
        let padded = format!(" \n\t{json}\r\n ");
        assert_eq!(
            bytes(vec![("data", text(&padded))], &["data"]),
            format!(r#"{{"table":"t","row":{{"data":{json}}}}}"#)
        );
        for scalar in ["1.50", "\"x\"", "null", "true", "[]"] {
            assert_eq!(
                bytes(vec![("data", text(scalar))], &["data"]),
                format!(r#"{{"table":"t","row":{{"data":{scalar}}}}}"#)
            );
        }
    }

    #[test]
    fn a_column_that_is_not_a_json_column_keeps_json_text_as_a_string() {
        assert_eq!(
            bytes(vec![("title", text(r#"{"a":1}"#))], &["data"]),
            r#"{"table":"t","row":{"title":"{\"a\":1}"}}"#
        );
    }

    #[test]
    fn a_json_column_with_another_value_is_written_as_any_column() {
        for (cell, written) in [
            (text("plain words"), r#""plain words""#.to_owned()),
            (text("{not json"), r#""{not json""#.to_owned()),
            (text(""), r#""""#.to_owned()),
            (text("1 2"), r#""1 2""#.to_owned()),
            (Cell::Null, "null".to_owned()),
            (Cell::Integer(7), "7".to_owned()),
            (Cell::Real(1.5), "1.5".to_owned()),
            (
                Cell::Blob(vec![0, 1, 2]),
                r#"{"$base64":true,"encoded":"AAEC"}"#.to_owned(),
            ),
            (
                Cell::Text(vec![0xff]),
                r#"{"$base64":true,"encoded":"/w==","type":"text"}"#.to_owned(),
            ),
        ] {
            assert_eq!(
                bytes(vec![("data", cell.clone())], &["data"]),
                format!(r#"{{"table":"t","row":{{"data":{written}}}}}"#),
                "{cell:?}"
            );
        }
    }

    #[test]
    fn the_cases_the_form_does_not_tell_apart_give_the_same_bytes() {
        let same = |one: Cell, other: Cell| {
            assert_eq!(
                bytes(vec![("data", one)], &["data"]),
                bytes(vec![("data", other)], &["data"])
            );
        };
        same(text("\"x\""), text("x"));
        same(text("123"), Cell::Integer(123));
        same(text("null"), Cell::Null);
        same(
            text(r#"{"$base64":true,"encoded":"AAEC"}"#),
            Cell::Blob(vec![0, 1, 2]),
        );
        same(text(r#"{"$real":"Infinity"}"#), Cell::Real(f64::INFINITY));
    }

    #[test]
    fn a_slot_is_the_stream_and_the_key_as_a_json_array() {
        let session = row(vec![("id", text("ses_1"))]);
        assert_eq!(
            slot("v2:session", &session, &["id"]).unwrap(),
            r#"v2:session:["ses_1"]"#
        );
        let part = row(vec![
            ("message_id", text("msg_1")),
            ("ordinal", Cell::Integer(3)),
        ]);
        assert_eq!(
            slot("v2:part", &part, &["message_id", "ordinal"]).unwrap(),
            r#"v2:part:["msg_1",3]"#
        );
        let instruction = row(vec![("session_id", text("ses_1")), ("key", text("key:a"))]);
        assert_eq!(
            slot("v2:instruction", &instruction, &["session_id", "key"]).unwrap(),
            r#"v2:instruction:["ses_1","key:a"]"#
        );
    }

    #[test]
    fn a_key_with_a_colon_a_quote_a_bracket_and_a_zero_byte_stays_one_slot() {
        let odd = row(vec![("id", text("a:b\"c]d\\e\0f"))]);
        let written = slot("v1:message", &odd, &["id"]).unwrap();
        assert_eq!(written, r#"v1:message:["a:b\"c]d\\e\u0000f"]"#);
        assert!(!written.contains('\0'));
    }

    #[test]
    fn two_keys_a_separator_would_confuse_give_two_slots() {
        let key = |first: Cell, second: Cell| {
            let row = row(vec![("session_id", first), ("key", second)]);
            slot("v2:instruction", &row, &["session_id", "key"]).unwrap()
        };
        assert_ne!(key(text("a:b"), text("c")), key(text("a"), text("b:c")));
        assert_ne!(
            key(text("a\",\"b"), text("c")),
            key(text("a"), text("b\",\"c"))
        );
        assert_ne!(key(text("m"), Cell::Integer(3)), key(text("m"), text("3")));
        assert_ne!(key(text("a"), text("")), key(text(""), text("a")));
    }

    #[test]
    fn a_key_that_a_slot_cannot_hold_is_refused() {
        for (cell, what) in [
            (Cell::Null, "a null"),
            (Cell::Blob(vec![1]), "a blob"),
            (Cell::Real(1.0), "a real number"),
            (Cell::Text(vec![0xff]), "text that is not UTF-8"),
        ] {
            let row = row(vec![("id", cell)]);
            assert_eq!(slot("v2:session", &row, &["id"]), Err(RowError::Key(what)));
        }
        // One bad value of two refuses the slot.
        let row = row(vec![("a", text("x")), ("b", Cell::Null)]);
        assert_eq!(slot("s", &row, &["a", "b"]), Err(RowError::Key("a null")));
    }

    #[test]
    fn a_slot_of_16_kib_is_held_and_one_byte_more_is_refused() {
        // `v2:session:["` and `"]` are 15 bytes around the text.
        let at = row(vec![("id", text(&"k".repeat(MAX_SLOT - 15)))]);
        assert_eq!(slot("v2:session", &at, &["id"]).unwrap().len(), MAX_SLOT);
        let over = row(vec![("id", text(&"k".repeat(MAX_SLOT - 14)))]);
        assert_eq!(
            slot("v2:session", &over, &["id"]),
            Err(RowError::SlotTooLong { len: MAX_SLOT + 1 })
        );
    }

    #[test]
    fn a_session_is_text_of_one_to_4_kib() {
        assert_eq!(session(&text("ses_1")).unwrap(), "ses_1");
        assert_eq!(session(&text(&"s".repeat(4096))).unwrap().len(), 4096);
        for (cell, what) in [
            (Cell::Null, "not text"),
            (Cell::Integer(1), "not text"),
            (Cell::Real(1.0), "not text"),
            (Cell::Blob(b"ses".to_vec()), "not text"),
            (text(""), "empty"),
            (Cell::Text(vec![b's', 0xff]), "not UTF-8"),
            (text("a\0b"), "holding a zero byte"),
            (text(&"s".repeat(4097)), "over 4 KiB"),
        ] {
            assert_eq!(session(&cell), Err(RowError::Session(what)), "{cell:?}");
        }
    }

    const NEWER_MESSAGE: SequenceRule = SequenceRule::NewerMessage { seq: "seq" };
    const NEWER_PART: SequenceRule = SequenceRule::NewerPart { ordinal: "ordinal" };
    const OLDER_MESSAGE: SequenceRule = SequenceRule::OlderMessage {
        created: "time_created",
    };

    fn newer_message(seq: i64) -> Result<i64, RowError> {
        sequence(&NEWER_MESSAGE, &row(vec![("seq", Cell::Integer(seq))]))
    }

    fn newer_part(seq: i64, ordinal: i64) -> Result<i64, RowError> {
        let part = row_joined(
            vec![("ordinal", Cell::Integer(ordinal))],
            Cell::Integer(seq),
        );
        sequence(&NEWER_PART, &part)
    }

    #[test]
    fn a_newer_message_and_its_parts_sort_in_order() {
        assert_eq!(newer_message(1).unwrap(), 4_294_967_296);
        assert_eq!(newer_part(1, 0).unwrap(), 4_294_967_297);
        assert_eq!(newer_part(1, 1).unwrap(), 4_294_967_298);
        assert!(newer_message(1).unwrap() < newer_part(1, 0).unwrap());
        assert!(newer_part(1, 1_000).unwrap() < newer_message(2).unwrap());
        assert_eq!(newer_message(0).unwrap(), 0);
    }

    #[test]
    fn the_bounds_of_seq_and_ordinal_are_held_and_one_past_each_is_refused() {
        assert_eq!(newer_message(MAX_SEQ).unwrap(), 9_223_372_032_559_808_512);
        assert_eq!(newer_message(MIN_SEQ).unwrap(), i64::MIN);
        assert_eq!(
            newer_message(MAX_SEQ + 1),
            Err(RowError::OutOfRange("its seq"))
        );
        assert_eq!(
            newer_message(MIN_SEQ - 1),
            Err(RowError::OutOfRange("its seq"))
        );
        assert_eq!(newer_part(MAX_SEQ, MAX_ORDINAL).unwrap(), i64::MAX);
        assert_eq!(
            newer_part(MAX_SEQ, MAX_ORDINAL + 1),
            Err(RowError::OutOfRange("its ordinal"))
        );
        assert_eq!(newer_part(MIN_SEQ, 0).unwrap(), i64::MIN + 1);
        assert_eq!(
            newer_part(MAX_SEQ + 1, 0),
            Err(RowError::OutOfRange("the seq of its message"))
        );
        assert_eq!(newer_part(1, -1), Err(RowError::OutOfRange("its ordinal")));
    }

    #[test]
    fn a_negative_seq_gives_a_negative_sequence_and_its_parts_follow() {
        assert_eq!(newer_message(-1).unwrap(), -4_294_967_296);
        assert_eq!(newer_part(-1, 0).unwrap(), -4_294_967_295);
        assert!(newer_part(-1, 5).unwrap() < newer_message(0).unwrap());
    }

    #[test]
    fn a_sequence_value_that_is_not_an_integer_is_refused() {
        let message = row(vec![("seq", Cell::Real(1.0))]);
        assert_eq!(
            sequence(&NEWER_MESSAGE, &message),
            Err(RowError::NotInteger("its seq"))
        );
        // A column that is not there is null.
        assert_eq!(
            sequence(&NEWER_MESSAGE, &row(Vec::new())),
            Err(RowError::NotInteger("its seq"))
        );
        let part = row_joined(vec![("ordinal", text("1"))], Cell::Integer(1));
        assert_eq!(
            sequence(&NEWER_PART, &part),
            Err(RowError::NotInteger("its ordinal"))
        );
        let part = row_joined(vec![("ordinal", Cell::Integer(1))], text("1"));
        assert_eq!(
            sequence(&NEWER_PART, &part),
            Err(RowError::NotInteger("the seq of its message"))
        );
    }

    #[test]
    fn a_part_whose_message_is_not_there_is_refused() {
        let part = row_joined(vec![("ordinal", Cell::Integer(1))], Cell::Null);
        assert_eq!(sequence(&NEWER_PART, &part), Err(RowError::NoMessage));
        assert_eq!(
            sequence(&SequenceRule::OlderPart, &row(Vec::new())),
            Err(RowError::NoMessage)
        );
    }

    #[test]
    fn an_older_message_and_part_double_the_creation_time() {
        let message = row(vec![("time_created", Cell::Integer(5))]);
        assert_eq!(sequence(&OLDER_MESSAGE, &message).unwrap(), 10);
        let part = row_joined(Vec::new(), Cell::Integer(5));
        assert_eq!(sequence(&SequenceRule::OlderPart, &part).unwrap(), 11);
        let early = row(vec![("time_created", Cell::Integer(-3))]);
        assert_eq!(sequence(&OLDER_MESSAGE, &early).unwrap(), -6);
    }

    #[test]
    fn an_older_creation_time_whose_double_overflows_is_refused() {
        let created = |value: i64| row(vec![("time_created", Cell::Integer(value))]);
        assert_eq!(
            sequence(&OLDER_MESSAGE, &created(i64::MAX / 2)).unwrap(),
            i64::MAX - 1
        );
        assert_eq!(
            sequence(&OLDER_MESSAGE, &created(i64::MAX / 2 + 1)),
            Err(RowError::Overflow)
        );
        assert_eq!(
            sequence(&OLDER_MESSAGE, &created(i64::MIN)),
            Err(RowError::Overflow)
        );
        let part = row_joined(Vec::new(), Cell::Integer(i64::MAX / 2));
        assert_eq!(sequence(&SequenceRule::OlderPart, &part).unwrap(), i64::MAX);
        let part = row_joined(Vec::new(), Cell::Integer(i64::MAX));
        assert_eq!(
            sequence(&SequenceRule::OlderPart, &part),
            Err(RowError::Overflow)
        );
    }

    #[test]
    fn a_session_and_an_instruction_row_are_at_zero() {
        assert_eq!(sequence(&SequenceRule::Zero, &row(Vec::new())).unwrap(), 0);
    }

    fn times_of(created: Cell, updated: Cell) -> Times {
        times(&row(vec![
            ("time_created", created),
            ("time_updated", updated),
        ]))
    }

    fn micros(time: Option<Timestamp>) -> Option<i64> {
        time.map(Timestamp::unix_micros)
    }

    #[test]
    fn milliseconds_become_microseconds() {
        let read = times_of(
            Cell::Integer(1_767_323_045_678),
            Cell::Integer(1_767_323_046_000),
        );
        assert_eq!(micros(read.event), Some(1_767_323_045_678_000));
        assert_eq!(micros(read.updated), Some(1_767_323_046_000_000));
        assert!(!read.unread);
    }

    #[test]
    fn a_null_and_a_missing_column_are_no_time_and_not_unread() {
        let read = times_of(Cell::Null, Cell::Null);
        assert_eq!((read.event, read.updated, read.unread), (None, None, false));
        let none = times(&row(Vec::new()));
        assert_eq!((none.event, none.updated, none.unread), (None, None, false));
    }

    #[test]
    fn a_value_that_is_not_an_integer_is_no_time_and_unread() {
        for cell in [Cell::Real(1.5), text("2026-01-02"), Cell::Blob(vec![1])] {
            let read = times_of(cell.clone(), Cell::Integer(1_000));
            assert_eq!(read.event, None, "{cell:?}");
            assert_eq!(micros(read.updated), Some(1_000_000));
            assert!(read.unread, "{cell:?}");
        }
    }

    #[test]
    fn a_time_past_the_years_of_the_domain_or_whose_product_overflows_is_unread() {
        // 9999-12-31T23:59:59.999Z is the last millisecond held.
        let last = times_of(Cell::Integer(253_402_300_799_999), Cell::Null);
        assert_eq!(micros(last.event), Some(253_402_300_799_999_000));
        assert!(!last.unread);
        for value in [
            253_402_300_800_000,
            -62_135_596_800_001,
            i64::MAX,
            i64::MIN,
            i64::MAX / 1_000 + 1,
        ] {
            let read = times_of(Cell::Null, Cell::Integer(value));
            assert_eq!((read.updated, read.unread), (None, true), "{value}");
        }
    }

    #[test]
    fn two_times_that_are_not_read_count_the_entry_once() {
        let read = times_of(Cell::Real(1.0), Cell::Real(2.0));
        assert_eq!((read.event, read.updated), (None, None));
        assert!(read.unread);
    }
}
