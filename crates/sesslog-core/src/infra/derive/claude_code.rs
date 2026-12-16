//! The rules of Claude Code, version 1. The module doc of `derive` states
//! them; each judgement is one function here, and [`derive()`] only puts their
//! results together.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::domain::{
    Derived, Driver, Entry, Layer, Rules, SessionClues, Source, Speaker, StreamId, StreamKind,
    TagName, TagValue, Tags, TitleClue, TitleSource, failed_value,
};

/// The rules of this module. A change of what any function here makes raises
/// the version.
pub(super) const RULES: Rules = Rules::new(Source::ClaudeCode, 1);

/// The record types of the conversation.
const CONVERSATION: [&str; 4] = ["user", "assistant", "attachment", "system"];

/// The record types of the traffic of the API.
const API: [&str; 4] = [
    "api-request",
    "api-request-blob",
    "api-request-shape",
    "api-request-route",
];

/// The record types of the harness's bookkeeping.
const BOOKKEEPING: [&str; 15] = [
    "summary",
    "ai-title",
    "agent-name",
    "last-prompt",
    "mode",
    "permission-mode",
    "session-owner",
    "atis-latch",
    "queue-operation",
    "file-history-snapshot",
    "file-history-delta",
    "tools-used",
    "cost-state",
    "continued-in",
    "custom-title",
];

/// The tags the harness wraps its own text in, when it writes that text as a
/// user's message.
const HARNESS_WRAPPERS: [&str; 7] = [
    "<system-reminder>",
    "<task-notification>",
    "<bash-stdout>",
    "<bash-stderr>",
    "<local-command-stdout>",
    "<local-command-stderr>",
    "<local-command-caveat>",
];

/// The file tools, and the field of their input that names a path.
const PATH_FIELDS: [(&str, &str); 8] = [
    ("Read", "file_path"),
    ("Write", "file_path"),
    ("Edit", "file_path"),
    ("MultiEdit", "file_path"),
    ("NotebookEdit", "notebook_path"),
    ("Glob", "path"),
    ("Grep", "path"),
    ("LS", "path"),
];

/// The stream of a session's main transcript, as the collector names it.
const MAIN_STREAM: &str = "main";

/// The start of a sub-agent's stream, as the collector names it.
const SUBAGENT_STREAM: &str = "subagent:";

/// The most characters of a title.
const TITLE_CHARS: usize = 200;

/// What the rules make of one entry of Claude Code.
pub(super) fn derive(entry: &Entry) -> Derived {
    let stream = stream_kind(entry.stream());
    let Some(record) = record(entry.raw().as_bytes()) else {
        return Derived {
            tags: Tags::new(),
            clues: SessionClues {
                stream,
                ..SessionClues::default()
            },
        };
    };
    let speakers = speakers(&record, stream.as_ref());
    let paths = paths(&record);
    let mut tags = Tags::new();
    if let Some(layer) = layer(&record) {
        tags.insert(TagName::LAYER, layer.value());
    }
    for speaker in &speakers {
        tags.insert(TagName::SPEAKER, speaker.value());
    }
    for tool in tools(&record) {
        tags.insert(TagName::TOOL, tool);
    }
    for path in &paths {
        tags.insert(TagName::PATH, path.clone());
    }
    if let Some(failed) = failed(&record) {
        tags.insert(TagName::FAILED, failed_value(failed));
    }
    let clues = SessionClues {
        title: title(&record, &speakers, stream.as_ref()),
        directory: directory(&record),
        paths,
        driver: driver(&record),
        stream,
    };
    Derived { tags, clues }
}

/// The record a line holds: a JSON object, or `None` for anything else. Only a
/// line that starts with `{` is read, as the collector reads one.
fn record(raw: &[u8]) -> Option<Map<String, Value>> {
    if raw.first() != Some(&b'{') {
        return None;
    }
    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(record)) => Some(record),
        Ok(_) | Err(_) => None,
    }
}

/// A text field of the record's top level.
fn text_field<'a>(record: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    record.get(key).and_then(Value::as_str)
}

/// Whether a boolean field of the record's top level is `true`.
fn flag(record: &Map<String, Value>, key: &str) -> bool {
    record.get(key).and_then(Value::as_bool) == Some(true)
}

/// The record's type: its top-level `type`, never a nested one.
fn kind(record: &Map<String, Value>) -> Option<&str> {
    text_field(record, "type")
}

/// The content of the record's message: a text, or a list of blocks.
fn content(record: &Map<String, Value>) -> Option<&Value> {
    record
        .get("message")
        .and_then(|message| message.get("content"))
}

/// The content blocks of the record's message, each an object.
fn blocks(record: &Map<String, Value>) -> impl Iterator<Item = &Map<String, Value>> {
    content(record)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

/// The type of a content block.
fn block_kind(block: &Map<String, Value>) -> Option<&str> {
    block.get("type").and_then(Value::as_str)
}

/// The text a user wrote in the record: its content when that is a text, else
/// its text blocks joined by a line feed. `None` when it holds no text.
fn user_text(record: &Map<String, Value>) -> Option<String> {
    match content(record)? {
        Value::String(text) => Some(text.clone()),
        Value::Array(_) => {
            let texts: Vec<&str> = blocks(record)
                .filter(|block| block_kind(block) == Some("text"))
                .filter_map(|block| block.get("text").and_then(Value::as_str))
                .collect();
            if texts.is_empty() {
                None
            } else {
                Some(texts.join("\n"))
            }
        }
        _ => None,
    }
}

/// Which layer the record is: by its top-level type and the three lists.
fn layer(record: &Map<String, Value>) -> Option<Layer> {
    let kind = kind(record)?;
    if CONVERSATION.contains(&kind) {
        Some(Layer::Conversation)
    } else if API.contains(&kind) {
        Some(Layer::Api)
    } else if BOOKKEEPING.contains(&kind) {
        Some(Layer::Bookkeeping)
    } else {
        None
    }
}

/// What the stream of an entry is, by the collector's names.
fn stream_kind(stream: &StreamId) -> Option<StreamKind> {
    let text = stream.as_str();
    if text == MAIN_STREAM {
        Some(StreamKind::Main)
    } else if text.starts_with(SUBAGENT_STREAM) {
        Some(StreamKind::Subagent(stream.clone()))
    } else {
        None
    }
}

/// Who speaks in the user's text of a record that holds no tool result.
fn user_text_speaker(record: &Map<String, Value>, stream: Option<&StreamKind>) -> Speaker {
    if flag(record, "isMeta") || flag(record, "isCompactSummary") {
        return Speaker::Harness;
    }
    match text_field(record, "turnOrigin") {
        Some("peer") => return Speaker::Assistant,
        Some("task_notification") => return Speaker::Harness,
        _ => {}
    }
    let wrapped = user_text(record).is_some_and(|text| {
        let text = text.trim_start();
        HARNESS_WRAPPERS
            .iter()
            .any(|wrapper| text.starts_with(wrapper))
    });
    if wrapped {
        return Speaker::Harness;
    }
    if matches!(stream, Some(StreamKind::Subagent(_))) {
        return Speaker::Assistant;
    }
    Speaker::User
}

/// Who speaks in the record.
fn speakers(record: &Map<String, Value>, stream: Option<&StreamKind>) -> BTreeSet<Speaker> {
    let mut speakers = BTreeSet::new();
    match kind(record) {
        Some("user") => {
            let mut text = matches!(content(record), Some(Value::String(_)));
            for block in blocks(record) {
                match block_kind(block) {
                    Some("tool_result") => {
                        speakers.insert(Speaker::ToolResult);
                    }
                    Some("text" | "image") => text = true,
                    _ => {}
                }
            }
            if text && !speakers.contains(&Speaker::ToolResult) {
                speakers.insert(user_text_speaker(record, stream));
            }
        }
        Some("assistant") => {
            if matches!(content(record), Some(Value::String(_))) {
                speakers.insert(Speaker::Assistant);
            }
            for block in blocks(record) {
                match block_kind(block) {
                    Some("tool_use" | "server_tool_use") => {
                        speakers.insert(Speaker::ToolCall);
                    }
                    Some("text" | "thinking" | "redacted_thinking") => {
                        speakers.insert(Speaker::Assistant);
                    }
                    _ => {}
                }
            }
        }
        Some("system" | "attachment") => {
            speakers.insert(Speaker::Harness);
        }
        _ => {}
    }
    speakers
}

/// The tool use blocks of an assistant's record.
fn tool_uses(record: &Map<String, Value>) -> impl Iterator<Item = &Map<String, Value>> {
    let assistant = kind(record) == Some("assistant");
    blocks(record).filter(move |block| assistant && block_kind(block) == Some("tool_use"))
}

/// The tools the record calls, by name. A name that is no tag value (empty, or
/// over its length) names no tool.
fn tools(record: &Map<String, Value>) -> BTreeSet<TagValue> {
    tool_uses(record)
        .filter_map(|block| block.get("name").and_then(Value::as_str))
        // arch-lint: allow(no-silent-result-drop) reason="a name that is no tag value names no tool, by design; the doc says so"
        .filter_map(|name| TagValue::new(name).ok())
        .collect()
}

/// The paths the record touches: the path field of each file tool's input,
/// when it is an absolute path.
fn paths(record: &Map<String, Value>) -> BTreeSet<TagValue> {
    let mut paths = BTreeSet::new();
    for block in tool_uses(record) {
        let Some(name) = block.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(input) = block.get("input").and_then(Value::as_object) else {
            continue;
        };
        for (tool, field) in PATH_FIELDS {
            if tool != name {
                continue;
            }
            if let Some(path) = input
                .get(field)
                .and_then(Value::as_str)
                .and_then(TagValue::absolute_path)
            {
                paths.insert(path);
            }
        }
    }
    paths
}

/// Whether the record failed: `Some(true)` for a tool result that is an error
/// or an error of the API, `Some(false)` for a tool result that is not, and
/// `None` for a record of which the question is not asked.
fn failed(record: &Map<String, Value>) -> Option<bool> {
    match kind(record) {
        Some("user") => {
            let mut answer = None;
            for block in blocks(record) {
                if block_kind(block) == Some("tool_result") {
                    let error = block.get("is_error").and_then(Value::as_bool) == Some(true);
                    answer = Some(answer == Some(true) || error);
                }
            }
            answer
        }
        Some("assistant") => flag(record, "isApiErrorMessage").then_some(true),
        Some("system") => (text_field(record, "subtype") == Some("api_error")).then_some(true),
        _ => None,
    }
}

/// A text as a title: its white space folded to one space, trimmed, and cut at
/// [`TITLE_CHARS`] characters with `...` after a cut. `None` when nothing is
/// left.
fn title_text(text: &str) -> Option<TagValue> {
    let folded: Vec<&str> = text.split_whitespace().collect();
    let folded = folded.join(" ");
    let mut title: String = folded.chars().take(TITLE_CHARS).collect();
    if folded.chars().nth(TITLE_CHARS).is_some() {
        title.push_str("...");
    }
    // arch-lint: allow(no-silent-result-drop) reason="an empty title is no title, by design; the doc says so"
    TagValue::new(title).ok()
}

/// The record's candidate for its session's title: the title the harness wrote,
/// or the text of the user in the main stream.
fn title(
    record: &Map<String, Value>,
    speakers: &BTreeSet<Speaker>,
    stream: Option<&StreamKind>,
) -> Option<TitleClue> {
    if kind(record) == Some("ai-title") {
        let text = title_text(text_field(record, "aiTitle")?)?;
        return Some(TitleClue {
            source: TitleSource::Harness,
            text,
        });
    }
    let plain_user = speakers.len() == 1 && speakers.contains(&Speaker::User);
    if plain_user && matches!(stream, Some(StreamKind::Main)) {
        let text = title_text(&user_text(record)?)?;
        return Some(TitleClue {
            source: TitleSource::FirstPrompt,
            text,
        });
    }
    None
}

/// The directory the harness was in when it wrote the record.
fn directory(record: &Map<String, Value>) -> Option<TagValue> {
    text_field(record, "cwd").and_then(TagValue::absolute_path)
}

/// Who drove the session, as the record shows: by the entry point that started
/// the harness.
fn driver(record: &Map<String, Value>) -> Option<Driver> {
    let entrypoint = text_field(record, "entrypoint")?;
    if entrypoint == "cli" {
        Some(Driver::Person)
    } else if entrypoint.starts_with("sdk") {
        Some(Driver::Automation)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    //! Every line here is written by hand in the form of a Claude Code record;
    //! none is copied from a log.

    use super::*;
    use crate::domain::{
        EntryParts, Host, Raw, SchemaVersion, Sequence, SessionId, SlotId, Timestamp,
    };

    fn entry_in(stream: &str, raw: &str) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("s1").unwrap(),
            parent_session: None,
            stream: StreamId::new(stream).unwrap(),
            slot: SlotId::new("line:1").unwrap(),
            seq: Sequence::new(1),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: Timestamp::from_unix_micros(0).unwrap(),
            raw: Raw::new(raw.as_bytes().to_vec()).unwrap(),
        })
    }

    fn derived(raw: &str) -> Derived {
        derive(&entry_in("main", raw))
    }

    fn tags_of(raw: &str) -> Vec<String> {
        derived(raw)
            .tags
            .pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    }

    fn value(text: &str) -> TagValue {
        TagValue::new(text).unwrap()
    }

    const PROMPT: &str = r#"{"type":"user","cwd":"/work/repo","entrypoint":"cli","timestamp":"2026-01-01T00:00:00Z","message":{"role":"user","content":"Find   the bug\nin the parser"}}"#;

    #[test]
    fn a_plain_prompt_is_the_user_in_the_conversation_and_a_title_candidate() {
        assert_eq!(tags_of(PROMPT), ["layer=conversation", "speaker=user"]);
        let clues = derived(PROMPT).clues;
        assert_eq!(
            clues.title,
            Some(TitleClue {
                source: TitleSource::FirstPrompt,
                text: value("Find the bug in the parser"),
            })
        );
        assert_eq!(clues.directory, Some(value("/work/repo")));
        assert_eq!(clues.driver, Some(Driver::Person));
        assert_eq!(clues.stream, Some(StreamKind::Main));
    }

    #[test]
    fn a_user_text_the_harness_marks_or_wraps_is_the_harness() {
        for line in [
            r#"{"type":"user","isMeta":true,"message":{"role":"user","content":"Caveat: the messages below"}}"#,
            r#"{"type":"user","isCompactSummary":true,"message":{"role":"user","content":"This session is continued"}}"#,
            r#"{"type":"user","message":{"role":"user","content":"<system-reminder>remember</system-reminder>"}}"#,
            r#"{"type":"user","message":{"role":"user","content":"  <bash-stdout>ok</bash-stdout>"}}"#,
            r#"{"type":"user","turnOrigin":"task_notification","message":{"role":"user","content":"done"}}"#,
            r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"<local-command-stdout>x</local-command-stdout>"}]}}"#,
        ] {
            assert_eq!(
                tags_of(line),
                ["layer=conversation", "speaker=harness"],
                "{line}"
            );
            assert_eq!(derived(line).clues.title, None, "{line}");
        }
    }

    #[test]
    fn a_user_text_another_agent_wrote_is_the_assistant() {
        let peer = r#"{"type":"user","turnOrigin":"peer","message":{"role":"user","content":"a note from a peer"}}"#;
        assert_eq!(tags_of(peer), ["layer=conversation", "speaker=assistant"]);
        let to_subagent = entry_in(
            "subagent:a1",
            r#"{"type":"user","isSidechain":true,"message":{"role":"user","content":"Search the repository"}}"#,
        );
        let made = derive(&to_subagent);
        assert_eq!(
            made.tags.values(&TagName::SPEAKER).collect::<Vec<_>>(),
            [&value("assistant")]
        );
        assert_eq!(made.clues.title, None, "a sub-agent's prompt is no title");
        assert_eq!(
            made.clues.stream,
            Some(StreamKind::Subagent(StreamId::new("subagent:a1").unwrap()))
        );
    }

    #[test]
    fn a_tool_use_is_a_tool_call_with_its_tool_and_its_paths() {
        let line = r#"{"type":"assistant","cwd":"/work/repo","entrypoint":"sdk-cli","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"/work/repo/src/lib.rs"}}]}}"#;
        assert_eq!(
            tags_of(line),
            [
                "layer=conversation",
                "path=/work/repo/src/lib.rs",
                "speaker=tool-call",
                "tool=Read",
            ]
        );
        let clues = derived(line).clues;
        assert_eq!(
            clues.paths,
            BTreeSet::from([value("/work/repo/src/lib.rs")])
        );
        assert_eq!(clues.driver, Some(Driver::Automation));
    }

    #[test]
    fn a_path_is_taken_from_a_path_field_only_and_never_from_a_command() {
        let line = r#"{"type":"assistant","message":{"role":"assistant","content":[
            {"type":"tool_use","name":"Bash","input":{"command":"cat /work/a.rs; ls /work/b/,"}},
            {"type":"tool_use","name":"Grep","input":{"pattern":"x","path":"/work/dir"}},
            {"type":"tool_use","name":"Glob","input":{"pattern":"*.rs","path":"src"}},
            {"type":"tool_use","name":"mcp__notes__get","input":{"path":"/notes/a"}},
            {"type":"tool_use","name":"Edit","input":{"file_path":"/work/dir with space/x.rs,"}}
        ]}}"#
            .replace('\n', "");
        let made = derived(&line);
        assert_eq!(
            made.clues.paths,
            BTreeSet::from([value("/work/dir"), value("/work/dir with space/x.rs,")])
        );
        assert_eq!(
            made.tags
                .values(&TagName::TOOL)
                .map(TagValue::as_str)
                .collect::<Vec<_>>(),
            ["Bash", "Edit", "Glob", "Grep", "mcp__notes__get"]
        );
    }

    #[test]
    fn an_assistant_text_is_the_assistant_and_both_roles_of_one_record_are_kept() {
        let text = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"..."},{"type":"text","text":"Done."}]}}"#;
        assert_eq!(tags_of(text), ["layer=conversation", "speaker=assistant"]);
        let both = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Reading."},{"type":"tool_use","name":"Read","input":{}}]}}"#;
        assert_eq!(
            tags_of(both),
            [
                "layer=conversation",
                "speaker=assistant",
                "speaker=tool-call",
                "tool=Read"
            ]
        );
    }

    #[test]
    fn a_tool_result_says_whether_it_failed() {
        let failed = r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"no such file","is_error":true}]}}"#;
        assert_eq!(
            tags_of(failed),
            ["failed=true", "layer=conversation", "speaker=tool-result"]
        );
        let passed = r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}}"#;
        assert_eq!(
            tags_of(passed),
            ["failed=false", "layer=conversation", "speaker=tool-result"]
        );
        assert_eq!(derived(passed).clues.title, None);
        let api_error = r#"{"type":"assistant","isApiErrorMessage":true,"message":{"role":"assistant","content":[{"type":"text","text":"error"}]}}"#;
        assert!(tags_of(api_error).contains(&"failed=true".to_owned()));
        let system_error = r#"{"type":"system","subtype":"api_error","content":"retrying"}"#;
        assert_eq!(
            tags_of(system_error),
            ["failed=true", "layer=conversation", "speaker=harness"]
        );
    }

    #[test]
    fn the_layer_is_the_top_level_type_never_a_nested_one() {
        let api = r#"{"type":"api-request-blob","message":{"content":[{"type":"text","text":"x"},{"type":"tool_use","name":"Read","input":{"file_path":"/a"}}]}}"#;
        assert_eq!(
            tags_of(api),
            ["layer=api"],
            "a blob's blocks are not the conversation"
        );
        assert_eq!(
            tags_of(r#"{"type":"api-request","id":"r1"}"#),
            ["layer=api"]
        );
        for bookkeeping in [
            r#"{"type":"mode","mode":"normal","sessionId":"s1"}"#,
            r#"{"type":"permission-mode","permissionMode":"default","sessionId":"s1"}"#,
            r#"{"type":"file-history-snapshot","messageId":"m1","snapshot":{}}"#,
            r#"{"type":"queue-operation","operation":"enqueue"}"#,
        ] {
            assert_eq!(tags_of(bookkeeping), ["layer=bookkeeping"], "{bookkeeping}");
        }
        // A type the rules do not know, a nested type and no type: no layer.
        assert!(tags_of(r#"{"type":"from-a-later-version"}"#).is_empty());
        assert!(tags_of(r#"{"message":{"type":"user"}}"#).is_empty());
        assert!(tags_of(r#"{"type":7}"#).is_empty());
        assert_eq!(
            tags_of(r#"{"type":"attachment","attachment":{"type":"file"}}"#),
            ["layer=conversation", "speaker=harness"]
        );
    }

    #[test]
    fn the_harness_title_is_a_title_of_the_harness() {
        let line = r#"{"type":"ai-title","aiTitle":"  Fix the   parser ","sessionId":"s1"}"#;
        assert_eq!(tags_of(line), ["layer=bookkeeping"]);
        assert_eq!(
            derived(line).clues.title,
            Some(TitleClue {
                source: TitleSource::Harness,
                text: value("Fix the parser"),
            })
        );
        assert_eq!(
            derived(r#"{"type":"ai-title","aiTitle":"  "}"#).clues.title,
            None
        );
    }

    #[test]
    fn a_long_title_is_cut_at_its_characters() {
        let long = "語".repeat(250);
        let line = format!(r#"{{"type":"user","message":{{"role":"user","content":"{long}"}}}}"#);
        let title = derived(&line).clues.title.unwrap().text;
        assert_eq!(title.as_str(), format!("{}...", "語".repeat(200)));
    }

    #[test]
    fn a_line_that_is_no_object_gets_no_tag_and_its_stream_still_counts() {
        for line in ["not json", "[1,2]", "{broken", "", " {\"type\":\"user\"}"] {
            let made = derive(&entry_in("subagent:z", line));
            assert!(made.tags.is_empty(), "{line:?}");
            assert_eq!(
                made.clues.stream,
                Some(StreamKind::Subagent(StreamId::new("subagent:z").unwrap()))
            );
            assert_eq!(made.clues.title, None);
        }
        assert_eq!(derive(&entry_in("other", "{}")).clues.stream, None);
    }

    #[test]
    fn a_relative_directory_and_an_unknown_entrypoint_say_nothing() {
        let line = r#"{"type":"user","cwd":"repo","entrypoint":"vscode","message":{"role":"user","content":"hi"}}"#;
        let clues = derived(line).clues;
        assert_eq!(clues.directory, None);
        assert_eq!(clues.driver, None);
    }
}
