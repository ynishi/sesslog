//! The JSON bodies of the service as the client reads them, and the mappers to
//! the domain: the error body, the outcome of a batch and the session list.
//!
//! The stream format carries entries and nothing else; what is not an entry
//! is JSON. The serde types here are private to the client and are how an
//! answer is read, nothing more. The domain derives no serde, and a binary
//! value or a time is read with the stream format's one text, never a second
//! form. A session of the list is `source`, `session`, `host`, `profile` (text
//! or `null`), the times, the counts, `last_ingest_seq` and `tags` (each name
//! with an array of its values; absent is none).
//!
//! # Flow
//!
//! ```text
//! error body   ──> ErrorBodyIn ──> ApiCode          (an unreadable body is ApiCode::Other)
//! batch answer ──> PutsIn ──> stored(&ids) ──> Vec<(EntryId, IngestSeq)>
//!                                  │ not one result per entry sent, in order,
//!                                  │ or a result the batch cannot have
//!                                  ▼ ClientError::Answer
//! session list ──> SessionsIn ──> SessionListPage     (a field of the wrong form is ClientError::Answer)
//! standing of the tags ──> TagsIn ──> TagsReport      (the text by wire::tags_told: one it does not
//!                                                      know is NotSaid; a body of another form is ClientError::Answer)
//! ```
//!
//! # Invariants
//!
//! - A JSON answer that does not match what was asked is
//!   [`ClientError::Answer`], never a guess: the outcome of a batch is checked
//!   against the entries sent before it reaches `PutPlan`.
//! - An error body is read for its code alone. Its message is not shown: the
//!   client has its own text for each code.
//! - Unknown keys are ignored, so a service that adds a key still answers.
//!
//! # Errors
//!
//! Every refusal is [`ClientError::Answer`], with a message naming the field.

use std::collections::BTreeMap;

use serde::Deserialize;
use sesslog_core::domain::{
    EntryId, Host, IngestSeq, Profile, SessionId, Source, TagName, TagValue, Tags, Timestamp,
};
use sesslog_core::infra::stream::{binary_from_text, time_from_text};
use sesslog_core::infra::wire::tags_told;

use super::error::{ApiCode, ClientError};
use super::{
    AuditEventRecord, AuditEventsPage, IssuedKey, KeyRecord, RevokedKey, SessionHead,
    SessionListCursor, SessionListPage, TagsReport,
};

/// The error body: `{"error": code, "message": text}`.
#[derive(Deserialize)]
struct ErrorBodyIn {
    error: String,
}

/// The code of an error answer's body; [`ApiCode::Other`] when the body is not
/// the service's error body.
pub(super) fn error_code(body: &[u8]) -> ApiCode {
    serde_json::from_slice::<ErrorBodyIn>(body)
        .map_or(ApiCode::Other, |body| ApiCode::from_name(&body.error))
}

/// One result of a batch's outcome.
#[derive(Deserialize)]
struct PutIn {
    entry_id: String,
    result: String,
    ingest_seq: Option<i64>,
}

/// The outcome of a batch: one result per entry, in batch order.
#[derive(Deserialize)]
struct PutsIn {
    puts: Vec<PutIn>,
}

fn answer(message: impl Into<String>) -> ClientError {
    ClientError::Answer(message.into())
}

/// The entries a batch answer says were stored now, with the ingest sequence
/// each was given, after checking that the answer has one result for each entry
/// sent, in the order sent, and no result a batch of distinct entries cannot
/// have.
pub(super) fn stored_in(
    body: &[u8],
    sent: &[EntryId],
) -> Result<Vec<(EntryId, IngestSeq)>, ClientError> {
    let parsed: PutsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the outcome of the batch is not JSON of the API"))?;
    if parsed.puts.len() != sent.len() {
        return Err(answer(format!(
            "the outcome has {} results for {} entries sent",
            parsed.puts.len(),
            sent.len()
        )));
    }
    let mut stored = Vec::new();
    for (put, expected) in parsed.puts.iter().zip(sent) {
        let bytes = binary_from_text(&put.entry_id)
            .map_err(|_| answer("an entry identifier of the outcome is not valid"))?;
        let id = EntryId::try_from(bytes.as_slice())
            .map_err(|_| answer("an entry identifier of the outcome is not valid"))?;
        if id != *expected {
            return Err(answer("the outcome is not in the order of the batch"));
        }
        match (put.result.as_str(), put.ingest_seq) {
            ("stored", Some(seq)) => {
                let seq = IngestSeq::new(seq)
                    .map_err(|_| answer("an ingest sequence of the outcome is not valid"))?;
                stored.push((id, seq));
            }
            ("already_stored", None) => {}
            _ => {
                return Err(answer(
                    "a result of the outcome is not one the batch can have",
                ));
            }
        }
    }
    Ok(stored)
}

/// One session of the list.
#[derive(Deserialize)]
struct SessionHeadIn {
    source: String,
    session: String,
    host: String,
    profile: Option<String>,
    first_event_time: Option<String>,
    last_event_time: Option<String>,
    first_ingested_at: String,
    last_ingested_at: String,
    entry_count: u64,
    raw_bytes_total: u64,
    last_ingest_seq: i64,
    /// The tags, each name with its values; a service that sends none gives
    /// none.
    #[serde(default)]
    tags: BTreeMap<String, Vec<String>>,
    /// How many values were not shown; absent is none.
    #[serde(default)]
    tags_omitted: u64,
}

/// The session list: the sessions of a page and the cursor of the next.
#[derive(Deserialize)]
struct SessionsIn {
    sessions: Vec<SessionHeadIn>,
    next_cursor: Option<String>,
}

fn time(field: &'static str, text: &str) -> Result<Timestamp, ClientError> {
    time_from_text(text)
        .map_err(|_| answer(format!("{field} of a session is not a time of the format")))
}

fn optional_time(
    field: &'static str,
    text: Option<&str>,
) -> Result<Option<Timestamp>, ClientError> {
    text.map(|text| time(field, text)).transpose()
}

fn head_of(body: SessionHeadIn) -> Result<SessionHead, ClientError> {
    let source = body
        .source
        .parse::<Source>()
        .map_err(|_| answer("source of a session is not a known source"))?;
    let session = SessionId::new(body.session)
        .map_err(|_| answer("session of a session is not a valid session"))?;
    let host = Host::new(body.host).map_err(|_| answer("host of a session is not a valid host"))?;
    let profile = body
        .profile
        .map(Profile::new)
        .transpose()
        .map_err(|_| answer("profile of a session is not a valid profile"))?;
    let last_ingest_seq = IngestSeq::new(body.last_ingest_seq)
        .map_err(|_| answer("last_ingest_seq of a session is not valid"))?;
    let mut tags = Tags::new();
    for (name, values) in body.tags {
        let name =
            TagName::new(name).map_err(|_| answer("a tag name of a session is not valid"))?;
        for value in values {
            let value = TagValue::new(value)
                .map_err(|_| answer("a tag value of a session is not valid"))?;
            tags.insert(name.clone(), value);
        }
    }
    Ok(SessionHead {
        source,
        session,
        host,
        profile,
        first_event_time: optional_time("first_event_time", body.first_event_time.as_deref())?,
        last_event_time: optional_time("last_event_time", body.last_event_time.as_deref())?,
        first_ingested_at: time("first_ingested_at", &body.first_ingested_at)?,
        last_ingested_at: time("last_ingested_at", &body.last_ingested_at)?,
        entry_count: body.entry_count,
        raw_bytes_total: body.raw_bytes_total,
        last_ingest_seq,
        tags,
        tags_omitted: body.tags_omitted,
    })
}

/// The page of the session list an answer holds.
pub(super) fn sessions_in(body: &[u8]) -> Result<SessionListPage, ClientError> {
    let parsed: SessionsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the session list is not JSON of the API"))?;
    let heads = parsed
        .sessions
        .into_iter()
        .map(head_of)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SessionListPage {
        heads,
        next: parsed.next_cursor.map(SessionListCursor::new),
    })
}

/// The answer of the route of where the derived tags stand: `standing` (a text)
/// and `rules` (a version for each harness).
#[derive(Deserialize)]
struct TagsIn {
    standing: String,
    rules: BTreeMap<String, u16>,
}

/// The report an answer of the route holds. The standing is read by the one
/// function of the wire (`tags_told`), so a text this client does not know is
/// `NotSaid`; a body that is not the route's is [`ClientError::Answer`].
pub(super) fn tags_report_in(body: &[u8]) -> Result<TagsReport, ClientError> {
    let parsed: TagsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the answer of the standing of the tags is not JSON of the API"))?;
    Ok(TagsReport {
        standing: tags_told(Some(&parsed.standing)),
        rules: parsed.rules,
    })
}

/// A key as the service gives it: no hash and no token.
#[derive(Deserialize)]
struct KeyIn {
    key_id: String,
    vault_id: String,
    prefix: String,
    label: String,
    scopes: Vec<String>,
    created_at: String,
    expires_at: Option<String>,
    revoked_at: Option<String>,
    last_used_at: Option<String>,
    issued_by: Option<String>,
}

/// A time of a key or an event, in the stream format's one text.
fn when(what: &'static str, field: &'static str, text: &str) -> Result<Timestamp, ClientError> {
    time_from_text(text)
        .map_err(|_| answer(format!("{field} of {what} is not a time of the format")))
}

/// A time that may be `null`.
fn maybe_when(
    what: &'static str,
    field: &'static str,
    text: Option<&str>,
) -> Result<Option<Timestamp>, ClientError> {
    text.map(|text| when(what, field, text)).transpose()
}

fn key_of(body: KeyIn) -> Result<KeyRecord, ClientError> {
    Ok(KeyRecord {
        created_at: when("a key", "created_at", &body.created_at)?,
        expires_at: maybe_when("a key", "expires_at", body.expires_at.as_deref())?,
        revoked_at: maybe_when("a key", "revoked_at", body.revoked_at.as_deref())?,
        last_used_at: maybe_when("a key", "last_used_at", body.last_used_at.as_deref())?,
        key_id: body.key_id,
        vault_id: body.vault_id,
        prefix: body.prefix,
        label: body.label,
        scopes: body.scopes,
        issued_by: body.issued_by,
    })
}

/// The answer of the list of keys: `{"keys": [...]}`.
#[derive(Deserialize)]
struct KeysIn {
    keys: Vec<KeyIn>,
}

/// The keys an answer of the list holds.
pub(super) fn keys_in(body: &[u8]) -> Result<Vec<KeyRecord>, ClientError> {
    let parsed: KeysIn =
        serde_json::from_slice(body).map_err(|_| answer("the key list is not JSON of the API"))?;
    parsed.keys.into_iter().map(key_of).collect()
}

/// The answer of an issue: the key and, beside it, its token.
#[derive(Deserialize)]
struct IssuedIn {
    #[serde(flatten)]
    key: KeyIn,
    token: String,
}

/// The key an answer of an issue holds, with its token.
pub(super) fn issued_in(body: &[u8]) -> Result<IssuedKey, ClientError> {
    let parsed: IssuedIn = serde_json::from_slice(body)
        .map_err(|_| answer("the answer of an issued key is not JSON of the API"))?;
    Ok(IssuedKey::new(key_of(parsed.key)?, parsed.token))
}

/// The answer of a revoke: `{"key_id": text, "revoked_at": time}`.
#[derive(Deserialize)]
struct RevokedIn {
    key_id: String,
    revoked_at: String,
}

/// The revocation an answer holds.
pub(super) fn revoked_in(body: &[u8]) -> Result<RevokedKey, ClientError> {
    let parsed: RevokedIn = serde_json::from_slice(body)
        .map_err(|_| answer("the answer of a revoked key is not JSON of the API"))?;
    Ok(RevokedKey {
        revoked_at: when("a revoke", "revoked_at", &parsed.revoked_at)?,
        key_id: parsed.key_id,
    })
}

/// An audit event as the service gives it: every field is there, `null` where
/// the kind of event has none.
#[derive(Deserialize)]
struct EventIn {
    event_id: i64,
    occurred_at: String,
    kind: String,
    outcome: String,
    vault_id: Option<String>,
    actor: String,
    actor_key_id: Option<String>,
    target_key_id: Option<String>,
    scope: Option<String>,
    granted_scopes: Option<Vec<String>>,
    window_start: Option<String>,
}

fn event_of(body: EventIn) -> Result<AuditEventRecord, ClientError> {
    Ok(AuditEventRecord {
        occurred_at: when("an audit event", "occurred_at", &body.occurred_at)?,
        window_start: maybe_when(
            "an audit event",
            "window_start",
            body.window_start.as_deref(),
        )?,
        event_id: body.event_id,
        kind: body.kind,
        outcome: body.outcome,
        vault_id: body.vault_id,
        actor: body.actor,
        actor_key_id: body.actor_key_id,
        target_key_id: body.target_key_id,
        scope: body.scope,
        granted_scopes: body.granted_scopes,
    })
}

/// The answer of the list of events: `{"events": [...], "next_before": n | null}`.
#[derive(Deserialize)]
struct EventsIn {
    events: Vec<EventIn>,
    next_before: Option<i64>,
}

/// The page of audit events an answer holds.
pub(super) fn events_in(body: &[u8]) -> Result<AuditEventsPage, ClientError> {
    let parsed: EventsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the audit event list is not JSON of the API"))?;
    let events = parsed
        .events
        .into_iter()
        .map(event_of)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AuditEventsPage {
        events,
        next_before: parsed.next_before,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sesslog_core::infra::stream::{binary_to_text, time_to_text};

    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; EntryId::LEN])
    }

    fn text_of(id: EntryId) -> String {
        binary_to_text(id.as_array())
    }

    fn body(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn a_known_code_and_an_unknown_one_are_read_from_the_error_body() {
        let known = body(&json!({"error": "rate_limited", "message": "slow down"}));
        assert_eq!(error_code(&known), ApiCode::RateLimited);
        let unknown = body(&json!({"error": "from_the_future", "message": "x"}));
        assert_eq!(error_code(&unknown), ApiCode::Other);
        assert_eq!(error_code(b"<html>bad gateway</html>"), ApiCode::Other);
        assert_eq!(error_code(b""), ApiCode::Other);
        assert_eq!(error_code(&body(&json!({"error": 7}))), ApiCode::Other);
    }

    #[test]
    fn the_outcome_of_a_batch_gives_the_entries_stored_now() {
        let sent = [id(1), id(2), id(3)];
        let answer = body(&json!({"puts": [
            {"entry_id": text_of(id(1)), "result": "stored", "ingest_seq": 7},
            {"entry_id": text_of(id(2)), "result": "already_stored"},
            {"entry_id": text_of(id(3)), "result": "stored", "ingest_seq": 8},
        ]}));
        let stored = stored_in(&answer, &sent).unwrap();
        assert_eq!(
            stored,
            vec![
                (id(1), IngestSeq::new(7).unwrap()),
                (id(3), IngestSeq::new(8).unwrap())
            ]
        );
        assert!(
            stored_in(&body(&json!({"puts": []})), &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_outcome_that_does_not_match_the_batch_is_refused() {
        let sent = [id(1), id(2)];
        let stored_1 = json!({"entry_id": text_of(id(1)), "result": "stored", "ingest_seq": 7});
        let stored_2 = json!({"entry_id": text_of(id(2)), "result": "stored", "ingest_seq": 8});
        let cases = [
            ("too few", json!({"puts": [stored_1.clone()]})),
            (
                "too many",
                json!({"puts": [stored_1.clone(), stored_2.clone(), stored_2.clone()]}),
            ),
            (
                "another order",
                json!({"puts": [stored_2.clone(), stored_1.clone()]}),
            ),
            (
                "no sequence",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "stored"}]}),
            ),
            (
                "a sequence below one",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "stored", "ingest_seq": 0}]}),
            ),
            (
                "a repeat in the batch",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "repeated_in_batch"}]}),
            ),
            (
                "an unknown result",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "lost"}]}),
            ),
            (
                "an identifier that is not valid",
                json!({"puts": [stored_1.clone(), {"entry_id": "!", "result": "already_stored"}]}),
            ),
            ("not the API's shape", json!({"stored": 2})),
        ];
        for (name, answer) in cases {
            let error = stored_in(&body(&answer), &sent).unwrap_err();
            assert!(matches!(error, ClientError::Answer(_)), "{name}: {error:?}");
        }
        assert!(matches!(
            stored_in(b"not json", &sent),
            Err(ClientError::Answer(_))
        ));
    }

    fn head(
        overrides: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        let time = time_to_text(Timestamp::from_unix_micros(1_700_000_000_000_001).unwrap());
        object.insert("source".into(), json!("claude-code"));
        object.insert("session".into(), json!("ses-1"));
        object.insert("host".into(), json!("host-a"));
        object.insert("profile".into(), json!(null));
        object.insert("first_event_time".into(), json!(time));
        object.insert("last_event_time".into(), json!(null));
        object.insert("first_ingested_at".into(), json!(time));
        object.insert("last_ingested_at".into(), json!(time));
        object.insert("entry_count".into(), json!(3));
        object.insert("raw_bytes_total".into(), json!(4096));
        object.insert("last_ingest_seq".into(), json!(9));
        overrides(&mut object);
        serde_json::Value::Object(object)
    }

    #[test]
    fn a_session_head_is_read_into_the_domain_types() {
        let answer = body(&json!({"sessions": [head(|_| {})], "next_cursor": "abc"}));
        let page = sessions_in(&answer).unwrap();
        assert_eq!(page.heads.len(), 1);
        let head = &page.heads[0];
        assert_eq!(head.source, Source::ClaudeCode);
        assert_eq!(head.session.as_str(), "ses-1");
        assert_eq!(head.host.as_str(), "host-a");
        assert_eq!(head.profile, None);
        assert_eq!(
            head.first_event_time,
            Some(Timestamp::from_unix_micros(1_700_000_000_000_001).unwrap())
        );
        assert_eq!(head.last_event_time, None);
        assert_eq!(head.entry_count, 3);
        assert_eq!(head.raw_bytes_total, 4096);
        assert_eq!(head.last_ingest_seq, IngestSeq::new(9).unwrap());
        assert_eq!(
            page.next.as_ref().map(SessionListCursor::as_str),
            Some("abc")
        );

        let last = body(&json!({"sessions": [], "next_cursor": null}));
        let page = sessions_in(&last).unwrap();
        assert!(page.heads.is_empty() && page.next.is_none());
    }

    #[test]
    fn the_tags_of_a_session_are_read_and_a_bad_one_is_refused() {
        let tagged = head(|object| {
            object.insert(
                "tags".into(),
                json!({"title": ["Fix the parser"], "path": ["/a", "/b"]}),
            );
            object.insert("tags_omitted".into(), json!(5));
        });
        let answer = body(&json!({"sessions": [tagged], "next_cursor": null}));
        let page = sessions_in(&answer).unwrap();
        assert_eq!(page.heads[0].tags_omitted, 5);
        let pairs: Vec<String> = page.heads[0]
            .tags
            .pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(pairs, ["path=/a", "path=/b", "title=Fix the parser"]);
        // A head without tags, as an older service sends it, has none.
        let untagged = body(&json!({"sessions": [head(|_| {})], "next_cursor": null}));
        assert!(sessions_in(&untagged).unwrap().heads[0].tags.is_empty());
        for bad in [
            json!({"Bad": ["x"]}),
            json!({"title": [""]}),
            json!({"title": "x"}),
            json!(["title"]),
        ] {
            let session = head(|object| {
                object.insert("tags".into(), bad.clone());
            });
            let answer = body(&json!({"sessions": [session], "next_cursor": null}));
            assert!(
                matches!(sessions_in(&answer), Err(ClientError::Answer(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_session_field_of_the_wrong_form_is_refused() {
        let edits: [(&str, serde_json::Value); 8] = [
            ("source", json!("not-a-harness")),
            ("session", json!("")),
            ("host", json!("")),
            ("profile", json!("a\u{0}b")),
            ("first_ingested_at", json!("2023-11-14")),
            ("last_ingest_seq", json!(0)),
            ("entry_count", json!(-1)),
            ("first_event_time", json!(5)),
        ];
        for (field, value) in edits {
            let session = head(|object| {
                object.insert(field.to_owned(), value.clone());
            });
            let answer = body(&json!({"sessions": [session], "next_cursor": null}));
            assert!(
                matches!(sessions_in(&answer), Err(ClientError::Answer(_))),
                "{field}"
            );
        }
        assert!(matches!(sessions_in(b"[]"), Err(ClientError::Answer(_))));
    }

    #[test]
    fn the_answer_of_the_standing_route_is_read_and_a_text_not_known_says_nothing() {
        use sesslog_core::app::{TagsStanding, TagsTold};
        let rules = json!({"claude-code": 1, "antigravity-cli": 0, "opencode": 0});
        for (text, told) in [
            ("not-through", TagsTold::Said(TagsStanding::NotThrough)),
            ("changing", TagsTold::Said(TagsStanding::Changing)),
            ("current", TagsTold::Said(TagsStanding::Current)),
            ("paused", TagsTold::NotSaid),
        ] {
            let report = tags_report_in(&body(&json!({"standing": text, "rules": rules}))).unwrap();
            assert_eq!(report.standing, told, "{text}");
            assert_eq!(report.rules.get("claude-code"), Some(&1));
            assert_eq!(report.rules.get("opencode"), Some(&0));
            assert_eq!(report.rules.len(), 3);
        }
        for bad in [
            json!({"standing": "current"}),
            json!({"rules": {}}),
            json!({"standing": 1, "rules": {}}),
            json!({"standing": "current", "rules": {"claude-code": -1}}),
            json!([]),
        ] {
            assert!(
                matches!(tags_report_in(&body(&bad)), Err(ClientError::Answer(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            tags_report_in(b"nope"),
            Err(ClientError::Answer(_))
        ));
    }

    const TIME: &str = "2026-12-18T10:00:00.000000Z";

    fn key_json() -> serde_json::Value {
        json!({
            "key_id": "01010101-0101-7101-8101-010101010101",
            "vault_id": "02020202-0202-0202-0202-020202020202",
            "prefix": "slk_live_AAAAAAAA",
            "label": "collector",
            "scopes": ["ingest", "read"],
            "created_at": TIME,
            "expires_at": null,
            "revoked_at": null,
            "last_used_at": TIME,
            "issued_by": null
        })
    }

    #[test]
    fn the_list_of_keys_is_read_with_its_times_and_a_bad_time_is_refused() {
        let keys = keys_in(&body(&json!({"keys": [key_json()]}))).unwrap();
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.key_id, "01010101-0101-7101-8101-010101010101");
        assert_eq!(key.prefix, "slk_live_AAAAAAAA");
        assert_eq!(key.scopes, ["ingest", "read"]);
        assert_eq!(time_to_text(key.created_at), TIME);
        assert_eq!(key.expires_at, None);
        assert_eq!(key.last_used_at.map(time_to_text).as_deref(), Some(TIME));
        assert_eq!(key.issued_by, None);
        assert!(keys_in(&body(&json!({"keys": []}))).unwrap().is_empty());

        let mut bad = key_json();
        bad["created_at"] = json!("yesterday");
        for refused in [json!({"keys": [bad]}), json!({"keys": 1}), json!([])] {
            assert!(
                matches!(keys_in(&body(&refused)), Err(ClientError::Answer(_))),
                "{refused}"
            );
        }
        assert!(matches!(keys_in(b"nope"), Err(ClientError::Answer(_))));
    }

    #[test]
    fn an_issued_key_is_read_with_its_token_and_the_debug_shows_no_token() {
        let mut issued = key_json();
        issued["token"] = json!("slk_live_the-token-of-the-key");
        let read = issued_in(&body(&issued)).unwrap();
        assert_eq!(read.key.label, "collector");
        assert_eq!(read.token(), "slk_live_the-token-of-the-key");
        let shown = format!("{read:?}");
        assert!(!shown.contains("the-token-of-the-key"), "{shown}");
        // An answer with no token is not an issued key.
        assert!(matches!(
            issued_in(&body(&key_json())),
            Err(ClientError::Answer(_))
        ));
    }

    #[test]
    fn a_revoke_is_read_with_its_time() {
        let read = revoked_in(&body(&json!({"key_id": "k", "revoked_at": TIME}))).unwrap();
        assert_eq!(read.key_id, "k");
        assert_eq!(time_to_text(read.revoked_at), TIME);
        for bad in [
            json!({"key_id": "k"}),
            json!({"key_id": "k", "revoked_at": "never"}),
        ] {
            assert!(
                matches!(revoked_in(&body(&bad)), Err(ClientError::Answer(_))),
                "{bad}"
            );
        }
    }

    fn event_json(n: i64) -> serde_json::Value {
        json!({
            "event_id": n,
            "occurred_at": TIME,
            "kind": "key_issue",
            "outcome": "issued",
            "vault_id": "02020202-0202-0202-0202-020202020202",
            "actor": "key",
            "actor_key_id": "01010101-0101-7101-8101-010101010101",
            "target_key_id": null,
            "scope": null,
            "granted_scopes": ["read"],
            "window_start": null
        })
    }

    #[test]
    fn a_page_of_audit_events_is_read_with_its_next_and_a_missing_field_is_refused() {
        let page = events_in(&body(
            &json!({"events": [event_json(9), event_json(8)], "next_before": 8}),
        ))
        .unwrap();
        assert_eq!(page.events.len(), 2);
        assert_eq!(page.events[0].event_id, 9);
        assert_eq!(page.events[0].kind, "key_issue");
        assert_eq!(page.events[0].granted_scopes, Some(vec!["read".to_owned()]));
        assert_eq!(page.events[0].scope, None);
        assert_eq!(page.next_before, Some(8));
        let last = events_in(&body(&json!({"events": [], "next_before": null}))).unwrap();
        assert!(last.events.is_empty() && last.next_before.is_none());

        let mut no_kind = event_json(1);
        no_kind.as_object_mut().unwrap().remove("kind");
        let mut bad_time = event_json(1);
        bad_time["occurred_at"] = json!("then");
        for bad in [
            json!({"events": [no_kind], "next_before": null}),
            json!({"events": [bad_time], "next_before": null}),
            json!({"events": []}),
        ] {
            let outcome = events_in(&body(&bad));
            // An absent `next_before` is the end, as `null` is; the other two
            // are not events.
            if bad["events"].as_array().is_some_and(Vec::is_empty) {
                assert!(outcome.is_ok());
            } else {
                assert!(matches!(outcome, Err(ClientError::Answer(_))), "{bad}");
            }
        }
    }
}
