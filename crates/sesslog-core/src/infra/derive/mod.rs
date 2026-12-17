//! The rules of each harness: what a store derives from an entry, and which
//! version of the rules it derives with.
//!
//! A harness writes its log in a form of its own (Claude Code a JSON object on
//! each line), so reading it is reading a written form, and the written forms
//! live here, in `infra`, and not in the domain or the application layer
//! (`arch-lint.toml`). What the rules decide is carried out of here in the
//! domain's types: [`Derived`] (the entry's [`Tags`](crate::domain::Tags) and
//! its [`SessionClues`](crate::domain::SessionClues)), whose values are the
//! domain's judgements ([`Layer`](crate::domain::Layer),
//! [`Speaker`](crate::domain::Speaker), [`Driver`](crate::domain::Driver)).
//!
//! The derivation of an entry is a pure function of that entry: no clock, no
//! store, no other entry. A store calls [`derive()`] for every entry it stores,
//! in the transaction that stores it, and records [`rules`] beside what it
//! derived, so that what an earlier version made can be found and derived
//! again. A collector never calls it: the entries leave the machine as they
//! were written.
//!
//! # Flow
//!
//! ```text
//! entry ──> derive ──> by its source:
//!             claude-code      ──> claude_code::derive (rules version 1)
//!             antigravity-cli  ──> nothing (rules version 0)
//!             opencode         ──> nothing (rules version 0)
//!                  │
//!                  ▼
//!             Derived { tags, clues }      stored with rules(source)
//! ```
//!
//! # The rules of Claude Code, version 1
//!
//! What each judgement reads, decided by one function each in `claude_code`:
//!
//! | Tag | Read from | Decided by |
//! |---|---|---|
//! | `layer` | the record's top-level `type`, by three lists: conversation (`user`, `assistant`, `attachment`, `system`), the API's traffic (`api-request` and its parts), the harness's bookkeeping (a title, a mode, a permission mode, the session's owner, snapshots of files and others). A nested `type` (of a content block) decides nothing; a type in no list gives no layer | `layer` |
//! | `speaker` | the record's type and its content blocks: a tool result is `tool-result`; a user's text is `harness` when the harness marks it (`isMeta`, `isCompactSummary`, an origin of a notification, a text it wraps in one of its own tags), `assistant` when another agent wrote it (an origin of a peer, or any user text of a sub-agent stream) and `user` otherwise; an assistant's text or thinking is `assistant` and a tool use `tool-call`; `system` and `attachment` are `harness` | `speakers` |
//! | `tool` | the `name` of each `tool_use` block | `tools` |
//! | `path` | the path fields of the file tools' inputs (`file_path` of `Read`, `Write`, `Edit` and `MultiEdit`, `notebook_path` of `NotebookEdit`, `path` of `Glob`, `Grep` and `LS`), as written, when absolute ([`TagValue::absolute_path`](crate::domain::TagValue::absolute_path)). Nothing is cut out of a shell command | `paths` |
//! | `failed` | `is_error` of a tool result (`false` when absent), `isApiErrorMessage` of an assistant's record, the subtype `api_error` of a system record | `failed` |
//! | a session's `title` | the `aiTitle` of an `ai-title` record, else the first plain user text of the main stream, its white space folded and cut at 200 characters | `title` |
//! | a session's `directory` | the `cwd` of its earliest record that has one | `directory` |
//! | a session's `driver` | `entrypoint`: `cli` is a person, a value that starts with `sdk` a program | `driver` |
//! | a session's `subagent` and `subagents` | the streams named `subagent:<id>` by the collector: each such stream, and their number | `stream_kind` |
//!
//! A line that is not a JSON object gets no tag of its own; its stream still
//! counts. The other two harnesses have no rules yet: their logs were not
//! looked at, and what they hold waits for that.
//!
//! # Versions
//!
//! A change of what a rule makes, of any harness, raises that harness's
//! version in [`rules`]. The version also covers what is made from the rules'
//! output: a change of the fold of a session
//! ([`SessionFacts::merge`](crate::domain::SessionFacts::merge),
//! [`SessionFacts::tags`](crate::domain::SessionFacts::tags)) or of the form a
//! store keeps the facts in raises the version of every harness that has
//! rules, since a stored row is known stale only by its rules.
//!
//! A `server_tool_use` block (a tool the API runs itself) makes the speaker
//! `tool-call` but names no `tool` and no `path`: only `tool_use` blocks are
//! read for those. A store holds the rules that made each derived tag,
//! so the derived tags of a lower version are found and made again (for the
//! PostgreSQL store, by a task of the running `sesslog-server serve`).

mod claude_code;

use crate::domain::{Derived, Entry, Rules, Source};

/// The rules this build derives with, for each source.
pub const fn rules(source: Source) -> Rules {
    match source {
        Source::ClaudeCode => claude_code::RULES,
        Source::AntigravityCli => Rules::new(Source::AntigravityCli, 0),
        Source::OpenCode => Rules::new(Source::OpenCode, 0),
    }
}

/// What the rules of the entry's source make of it.
pub fn derive(entry: &Entry) -> Derived {
    match entry.source() {
        Source::ClaudeCode => claude_code::derive(entry),
        Source::AntigravityCli | Source::OpenCode => Derived::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        EntryParts, Host, Raw, SchemaVersion, Sequence, SessionId, SlotId, StreamId, TagName,
        Timestamp,
    };

    fn entry(source: Source, raw: &str) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("s1").unwrap(),
            parent_session: None,
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new("line:1").unwrap(),
            seq: Sequence::new(1),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: Timestamp::from_unix_micros(0).unwrap(),
            raw: Raw::new(raw.as_bytes().to_vec()).unwrap(),
        })
    }

    #[test]
    fn each_source_has_its_rules_and_only_claude_code_derives() {
        assert_eq!(rules(Source::ClaudeCode).to_string(), "claude-code/1");
        assert_eq!(
            rules(Source::AntigravityCli).to_string(),
            "antigravity-cli/0"
        );
        assert_eq!(rules(Source::OpenCode).to_string(), "opencode/0");
        for source in Source::ALL {
            assert_eq!(rules(source).source(), source);
        }
        let line = r#"{"type":"user","message":{"role":"user","content":"hello"}}"#;
        let claude = derive(&entry(Source::ClaudeCode, line));
        assert!(claude.tags.values(&TagName::LAYER).count() == 1);
        for other in [Source::AntigravityCli, Source::OpenCode] {
            assert_eq!(derive(&entry(other, line)), Derived::default());
        }
    }
}
