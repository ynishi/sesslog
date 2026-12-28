//! The tables of OpenCode's database that the collector knows, and what each
//! one is: its generation, its stream, its primary key, where its session and
//! its sequence come from, and which of its columns hold JSON.
//!
//! The definitions are those of the harness's public source: the newer
//! generation (`session_v2`, `session_message`, `session_part`,
//! `instruction_entry`) and the older one, from its first published migration
//! (`session`, `message`, `part`). The newer generation was checked against a real
//! database, written by version 2.4.6 of the harness, in which `instruction_entry`
//! had no row. The older generation was read from its definition only and is not
//! checked against a real database of it.
//!
//! # Flow
//!
//! ```text
//! names of `sqlite_master`
//!   │
//!   └─> known_tables ──> the tables of both generations that are there, older first,
//!                         in the order session, message, part, instruction
//!
//! Table + the columns `PRAGMA table_info` gave (+ those of the joined table)
//!   │
//!   ├─> lacking ──> Ok, or what the table needs and does not have
//!   └─> select_sql ──> the one SELECT that reads the table, columns sorted by name
//! ```
//!
//! # Invariants
//!
//! - **Pure.** Nothing here touches a database or a file.
//! - **The format is fixed.** The list of JSON columns of each table, with the
//!   order of keys and the form of each class in `row`, is part of the raw bytes
//!   of an entry, and so of its identifier. Adding or removing a name in a list
//!   below, or a table, changes the bytes of every row of the tables it touches
//!   and sends them all again, once, as new entries in their slots. Such a
//!   change is a breaking change of the collector and gets a line in the
//!   changelog.
//! - **A table is known by its name.** The generation is found from the table
//!   list, never from a version setting or the migration table, so a database
//!   that holds both generations is read for both. A table of a generation not
//!   named here is neither read nor seen.
//! - **What a table needs.** A table needs the columns of its primary key and of
//!   its session, a part also the column that names its message, and the joined
//!   table the columns it matches and takes the sequence from. Nothing else is
//!   needed: a column of the table that is not there is not in the row's bytes,
//!   and the two times and the column of a message's own sequence, when they are
//!   missing, are values that are not integers.
//!
//! # Errors
//!
//! [`Lacking`] says why a known table cannot be read; the table is skipped, the
//! other tables of the database are read, and the fix is an update of the
//! collector to the harness's schema.

/// Which generation of OpenCode's schema a table belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Generation {
    /// The first published migration.
    Older,
    /// The current public source.
    Newer,
}

/// The column of a table that holds the time its row was created, in
/// milliseconds since the Unix epoch.
pub(super) const CREATED: &str = "time_created";

/// The column of a table that holds the time its row was last updated.
pub(super) const UPDATED: &str = "time_updated";

/// Where the sequence of a row comes from. See `row::sequence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SequenceRule {
    /// Always 0.
    Zero,
    /// `seq * 2^32`, from the row's own integer column.
    NewerMessage {
        /// The column of the message's sequence.
        seq: &'static str,
    },
    /// `seq * 2^32 + ordinal + 1`, `seq` that of the joined message.
    NewerPart {
        /// The column of the part's ordinal.
        ordinal: &'static str,
    },
    /// `2 * created`, from the row's own creation time.
    OlderMessage {
        /// The column of the creation time.
        created: &'static str,
    },
    /// `2 * created + 1`, `created` that of the joined message.
    OlderPart,
}

/// The table a row is joined to for its sequence, by a `LEFT JOIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Join {
    /// The column of this table that names the joined row.
    pub(super) local: &'static str,
    /// The joined table.
    pub(super) table: &'static str,
    /// The column of the joined table that `local` is matched with.
    pub(super) key: &'static str,
    /// The column of the joined table that the sequence takes.
    pub(super) value: &'static str,
}

/// A table of OpenCode's database that the collector reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Table {
    /// The generation.
    pub(super) generation: Generation,
    /// The name in SQLite.
    pub(super) name: &'static str,
    /// The stream of the table's entries.
    pub(super) stream: &'static str,
    /// The columns of the primary key, in the key's order.
    pub(super) key_columns: &'static [&'static str],
    /// The column that holds the row's session.
    pub(super) session_column: &'static str,
    /// The columns whose text holds JSON, written as the JSON they hold.
    pub(super) json_columns: &'static [&'static str],
    /// The table joined for the sequence, if there is one.
    pub(super) join: Option<Join>,
    /// How the sequence is made.
    pub(super) sequence: SequenceRule,
}

/// The tables, in the order they are read: the older generation, then the
/// newer, and in each the session table, the messages, the parts, the
/// instructions.
static TABLES: [Table; 7] = [
    Table {
        generation: Generation::Older,
        name: "session",
        stream: "v1:session",
        key_columns: &["id"],
        session_column: "id",
        json_columns: &["summary_diffs", "revert", "permission", "metadata", "model"],
        join: None,
        sequence: SequenceRule::Zero,
    },
    Table {
        generation: Generation::Older,
        name: "message",
        stream: "v1:message",
        key_columns: &["id"],
        session_column: "session_id",
        json_columns: &["data"],
        join: None,
        sequence: SequenceRule::OlderMessage { created: CREATED },
    },
    Table {
        generation: Generation::Older,
        name: "part",
        stream: "v1:part",
        key_columns: &["id"],
        session_column: "session_id",
        json_columns: &["data"],
        join: Some(Join {
            local: "message_id",
            table: "message",
            key: "id",
            value: CREATED,
        }),
        sequence: SequenceRule::OlderPart,
    },
    Table {
        generation: Generation::Newer,
        name: "session_v2",
        stream: "v2:session",
        key_columns: &["id"],
        session_column: "id",
        json_columns: &[
            "fork_boundary",
            "summary_diffs",
            "metadata",
            "revert",
            "permission",
            "model",
        ],
        join: None,
        sequence: SequenceRule::Zero,
    },
    Table {
        generation: Generation::Newer,
        name: "session_message",
        stream: "v2:message",
        key_columns: &["id"],
        session_column: "session_id",
        json_columns: &["data"],
        join: None,
        sequence: SequenceRule::NewerMessage { seq: "seq" },
    },
    Table {
        generation: Generation::Newer,
        name: "session_part",
        stream: "v2:part",
        key_columns: &["message_id", "ordinal"],
        session_column: "session_id",
        json_columns: &["data"],
        join: Some(Join {
            local: "message_id",
            table: "session_message",
            key: "id",
            value: "seq",
        }),
        sequence: SequenceRule::NewerPart { ordinal: "ordinal" },
    },
    Table {
        generation: Generation::Newer,
        name: "instruction_entry",
        stream: "v2:instruction",
        key_columns: &["session_id", "key"],
        session_column: "session_id",
        json_columns: &["value"],
        join: None,
        sequence: SequenceRule::Zero,
    },
];

/// The known tables among `names`, in the order they are read.
pub(super) fn known_tables<S: AsRef<str>>(names: &[S]) -> Vec<&'static Table> {
    TABLES
        .iter()
        .filter(|table| names.iter().any(|name| name.as_ref() == table.name))
        .collect()
}

/// The names of the tables of a generation, in the order they are read.
pub(super) fn names_of(generation: Generation) -> Vec<&'static str> {
    TABLES
        .iter()
        .filter(|table| table.generation == generation)
        .map(|table| table.name)
        .collect()
}

/// Why a known table cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum Lacking {
    /// A column the table needs is not there.
    #[error("it has no column `{0}`")]
    Column(&'static str),
    /// The table the sequence is taken from is not there.
    #[error("the table `{0}`, which its sequence is taken from, is not there")]
    JoinTable(&'static str),
    /// A column of the table the sequence is taken from is not there.
    #[error("the table `{table}`, which its sequence is taken from, has no column `{column}`")]
    JoinColumn {
        /// The joined table.
        table: &'static str,
        /// The column it lacks.
        column: &'static str,
    },
}

/// Whether the table has the columns it needs: `columns` are those of the
/// table, and `joined` those of the table it joins, or none when that table is
/// not in the database.
///
/// # Errors
///
/// The first thing missing, as [`Lacking`].
pub(super) fn lacking(
    table: &Table,
    columns: &[String],
    joined: Option<&[String]>,
) -> Result<(), Lacking> {
    let has = |list: &[String], name: &str| list.iter().any(|column| column == name);
    let own = table
        .key_columns
        .iter()
        .chain(std::iter::once(&table.session_column))
        .chain(table.join.as_ref().map(|join| &join.local));
    for name in own.copied() {
        if !has(columns, name) {
            return Err(Lacking::Column(name));
        }
    }
    if let Some(join) = &table.join {
        let Some(joined) = joined else {
            return Err(Lacking::JoinTable(join.table));
        };
        for name in [join.key, join.value] {
            if !has(joined, name) {
                return Err(Lacking::JoinColumn {
                    table: join.table,
                    column: name,
                });
            }
        }
    }
    Ok(())
}

/// A name as a quoted SQLite identifier.
pub(super) fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The statement that reads a table: every column of `columns`, which the
/// caller has sorted, then the joined value when the table has a join, with the
/// rows ordered by the primary key.
pub(super) fn select_sql(table: &Table, columns: &[String]) -> String {
    let mut list: Vec<String> = columns
        .iter()
        .map(|column| format!("t.{}", quote(column)))
        .collect();
    if let Some(join) = &table.join {
        list.push(format!("m.{}", quote(join.value)));
    }
    let order: Vec<String> = table
        .key_columns
        .iter()
        .map(|column| format!("t.{}", quote(column)))
        .collect();
    let mut sql = format!("SELECT {} FROM {} AS t", list.join(", "), quote(table.name));
    if let Some(join) = &table.join {
        sql.push_str(&format!(
            " LEFT JOIN {} AS m ON m.{} = t.{}",
            quote(join.table),
            quote(join.key),
            quote(join.local)
        ));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(&order.join(", "));
    sql
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names_in(names: &[&str]) -> Vec<&'static str> {
        known_tables(names).iter().map(|table| table.name).collect()
    }

    fn table(name: &str) -> &'static Table {
        TABLES.iter().find(|table| table.name == name).unwrap()
    }

    fn columns(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn the_newer_generation_alone() {
        let found = names_in(&[
            "session_v2",
            "session_message",
            "session_part",
            "instruction_entry",
        ]);
        assert_eq!(
            found,
            [
                "session_v2",
                "session_message",
                "session_part",
                "instruction_entry"
            ]
        );
    }

    #[test]
    fn the_older_generation_alone() {
        assert_eq!(
            names_in(&["part", "message", "session"]),
            ["session", "message", "part"]
        );
    }

    #[test]
    fn both_generations_are_read_older_first() {
        let found = names_in(&["session_v2", "session", "part", "session_part"]);
        assert_eq!(found, ["session", "part", "session_v2", "session_part"]);
    }

    #[test]
    fn neither_generation_is_no_table() {
        assert!(names_in(&[]).is_empty());
        assert!(names_in(&["project", "todo", "permission"]).is_empty());
    }

    #[test]
    fn a_generation_with_some_of_its_tables_is_read_for_those() {
        assert_eq!(
            names_in(&["session_v2", "session_part"]),
            ["session_v2", "session_part"]
        );
        assert_eq!(names_in(&["message"]), ["message"]);
    }

    #[test]
    fn tables_of_no_generation_are_ignored() {
        let found = names_in(&[
            "session_share",
            "instruction_state",
            "instruction_blob",
            "session_inbox",
            "project",
            "todo",
            "session_v2",
        ]);
        assert_eq!(found, ["session_v2"]);
    }

    #[test]
    fn names_are_matched_whole_and_by_case() {
        assert!(names_in(&["Session", "sessions", "session_v2_old"]).is_empty());
    }

    #[test]
    fn a_list_of_owned_names_is_read_as_well() {
        let owned = vec!["part".to_owned(), "other".to_owned()];
        let found: Vec<&str> = known_tables(&owned).iter().map(|t| t.name).collect();
        assert_eq!(found, ["part"]);
    }

    #[test]
    fn each_table_has_the_stream_of_its_generation() {
        let streams: Vec<(&str, &str)> = TABLES.iter().map(|t| (t.name, t.stream)).collect();
        assert_eq!(
            streams,
            [
                ("session", "v1:session"),
                ("message", "v1:message"),
                ("part", "v1:part"),
                ("session_v2", "v2:session"),
                ("session_message", "v2:message"),
                ("session_part", "v2:part"),
                ("instruction_entry", "v2:instruction"),
            ]
        );
        assert_eq!(names_of(Generation::Older), ["session", "message", "part"]);
        assert_eq!(
            names_of(Generation::Newer),
            [
                "session_v2",
                "session_message",
                "session_part",
                "instruction_entry"
            ]
        );
    }

    #[test]
    fn a_table_with_its_columns_lacks_nothing() {
        let session = columns(&["id", "directory", "time_created"]);
        assert_eq!(lacking(table("session_v2"), &session, None), Ok(()));
        let instruction = columns(&["session_id", "key", "value"]);
        assert_eq!(
            lacking(table("instruction_entry"), &instruction, None),
            Ok(())
        );
    }

    #[test]
    fn a_missing_column_of_the_key_or_the_session_is_named() {
        assert_eq!(
            lacking(table("session_v2"), &columns(&["directory"]), None),
            Err(Lacking::Column("id"))
        );
        assert_eq!(
            lacking(
                table("instruction_entry"),
                &columns(&["session_id", "value"]),
                None
            ),
            Err(Lacking::Column("key"))
        );
        assert_eq!(
            lacking(
                table("session_message"),
                &columns(&["id", "seq", "data"]),
                None
            ),
            Err(Lacking::Column("session_id"))
        );
    }

    #[test]
    fn a_part_needs_its_joined_table_and_its_two_columns() {
        let part = columns(&["message_id", "ordinal", "session_id", "data"]);
        let message = columns(&["id", "seq", "session_id"]);
        assert_eq!(
            lacking(table("session_part"), &part, Some(message.as_slice())),
            Ok(())
        );
        assert_eq!(
            lacking(table("session_part"), &part, None),
            Err(Lacking::JoinTable("session_message"))
        );
        let no_seq = columns(&["id"]);
        assert_eq!(
            lacking(table("session_part"), &part, Some(no_seq.as_slice())),
            Err(Lacking::JoinColumn {
                table: "session_message",
                column: "seq"
            })
        );
        let no_id = columns(&["seq"]);
        assert_eq!(
            lacking(table("session_part"), &part, Some(no_id.as_slice())),
            Err(Lacking::JoinColumn {
                table: "session_message",
                column: "id"
            })
        );
        assert_eq!(
            lacking(
                table("session_part"),
                &columns(&["ordinal", "session_id"]),
                Some(message.as_slice())
            ),
            Err(Lacking::Column("message_id"))
        );
    }

    #[test]
    fn an_older_part_joins_the_creation_time_of_its_message() {
        let part = columns(&["id", "message_id", "session_id"]);
        let no_time = columns(&["id"]);
        assert_eq!(
            lacking(table("part"), &part, Some(no_time.as_slice())),
            Err(Lacking::JoinColumn {
                table: "message",
                column: "time_created"
            })
        );
        let message = columns(&["id", "time_created"]);
        assert_eq!(
            lacking(table("part"), &part, Some(message.as_slice())),
            Ok(())
        );
    }

    #[test]
    fn a_table_that_needs_no_join_ignores_the_joined_columns() {
        let message = columns(&["id", "session_id"]);
        assert_eq!(lacking(table("session_message"), &message, None), Ok(()));
    }

    #[test]
    fn the_select_of_a_plain_table_orders_by_its_key() {
        let sql = select_sql(
            table("instruction_entry"),
            &columns(&["key", "session_id", "value"]),
        );
        assert_eq!(
            sql,
            "SELECT t.\"key\", t.\"session_id\", t.\"value\" FROM \"instruction_entry\" AS t \
             ORDER BY t.\"session_id\", t.\"key\""
        );
    }

    #[test]
    fn the_select_of_a_part_joins_its_message_and_takes_the_value_last() {
        let sql = select_sql(
            table("session_part"),
            &columns(&["message_id", "ordinal", "session_id"]),
        );
        assert_eq!(
            sql,
            "SELECT t.\"message_id\", t.\"ordinal\", t.\"session_id\", m.\"seq\" \
             FROM \"session_part\" AS t LEFT JOIN \"session_message\" AS m \
             ON m.\"id\" = t.\"message_id\" ORDER BY t.\"message_id\", t.\"ordinal\""
        );
    }

    #[test]
    fn a_quote_in_a_name_is_doubled() {
        assert_eq!(quote("a\"b"), "\"a\"\"b\"");
        let sql = select_sql(table("session"), &columns(&["id", "we\"ird"]));
        assert!(sql.contains("t.\"we\"\"ird\""), "{sql}");
    }

    #[test]
    fn the_json_columns_are_those_of_the_published_definitions() {
        assert_eq!(table("session_message").json_columns, ["data"]);
        assert_eq!(table("part").json_columns, ["data"]);
        assert_eq!(table("instruction_entry").json_columns, ["value"]);
        assert_eq!(
            table("session_v2").json_columns,
            [
                "fork_boundary",
                "summary_diffs",
                "metadata",
                "revert",
                "permission",
                "model"
            ]
        );
        assert_eq!(
            table("session").json_columns,
            ["summary_diffs", "revert", "permission", "metadata", "model"]
        );
    }
}
