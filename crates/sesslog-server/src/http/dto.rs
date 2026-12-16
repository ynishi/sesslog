//! The JSON bodies of the service, and the mappers between them and the domain.
//!
//! The stream format carries entries and nothing else. What is not an entry is
//! JSON (`application/json`), written here from boundary types with serde: the
//! outcome of a batch, a session head, a key, an audit event, an error. The one
//! JSON body a client sends is the request to issue a key. The audit types of
//! the crate carry no serde derive: the written form of an event is this
//! module's.
//!
//! # Flow
//!
//! ```text
//! response:  PutOutcome / SessionHead / ApiKey / RecordedEvent
//!                ──> PutsBody / SessionHeadBody / KeyBody / AuditEventBody ──> JSON
//!            (times and an entry identifier in the core's one text; a session,
//!             a host and a profile as the plain text they are)
//!
//! request:   JSON ──> IssueBody ──> into_request ──> IssueRequest
//!                                     │ LabelError, ScopeError, EnvError, a bad time
//!                                     ▼ each wrapped as ApiError::BadRequest here
//! ```
//!
//! # Invariants
//!
//! - An entry identifier and a time are written in the one text of the stream
//!   format, never in a second form. A session, a host and a profile are JSON
//!   strings as the harness and the collector wrote them.
//! - A key's body never holds its hash, and holds its token only in the answer
//!   to the request that issued it.
//! - An audit event's body has every field, `null` where its kind has none, and
//!   holds ids, names and times only: no token, hash, prefix or label.
//! - The error body is `{"error": code, "message": text}`, with `line` and
//!   `field` for a stream error that has them. The message is a fixed text
//!   chosen by the variant; it never holds a token, a header or any part of the
//!   request.
//! - The mapper of an admin request wraps the errors of the rules it applies
//!   ([`LabelError`](crate::auth::LabelError), [`ScopeError`](crate::auth::ScopeError),
//!   [`EnvError`](crate::auth::EnvError)) as [`ApiError::BadRequest`] itself:
//!   there is no `From` that would do it elsewhere.
//!
//! # Errors
//!
//! A request that does not map is `400` with the code `bad_request`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sesslog_core::app::{PutOutcome, PutResult, Skip};
use sesslog_core::domain::{Tags, Timestamp};
use sesslog_core::infra::stream::{binary_to_text, time_from_text, time_to_text};

use super::error::ApiError;
use crate::audit::RecordedEvent;
use crate::auth::{ApiKey, KeyLabel, Scope, Scopes, TokenEnv};
use crate::keys::{IssueRequest, IssuedKey};
use crate::sessions::SessionHead;

/// The body of an error answer.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    /// The code of the error, which a client may match on.
    pub error: &'static str,
    /// A fixed text for a person.
    pub message: &'static str,
    /// The line of the stream the error is on, for a stream error that has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// The key of the field the error is about, for a stream error that has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<&'static str>,
}

/// What became of one entry of a batch.
#[derive(Debug, Serialize)]
pub struct PutBody {
    /// The identifier of the entry.
    pub entry_id: String,
    /// `stored`, `already_stored` or `repeated_in_batch`.
    pub result: &'static str,
    /// The ingest sequence the entry was given, for `stored`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest_seq: Option<i64>,
}

/// The outcome of a batch: one result per entry, in batch order.
#[derive(Debug, Serialize)]
pub struct PutsBody {
    /// The results.
    pub puts: Vec<PutBody>,
}

/// The body that says what a batch did.
pub fn puts_body(outcome: &PutOutcome) -> PutsBody {
    let puts = outcome
        .puts()
        .iter()
        .map(|put| {
            let (result, ingest_seq) = match put.result {
                PutResult::Stored(seq) => ("stored", Some(seq.get())),
                PutResult::Skipped(Skip::AlreadyStored) => ("already_stored", None),
                PutResult::Skipped(Skip::RepeatedInBatch) => ("repeated_in_batch", None),
            };
            PutBody {
                entry_id: binary_to_text(put.entry_id.as_array()),
                result,
                ingest_seq,
            }
        })
        .collect();
    PutsBody { puts }
}

/// One session of the list.
#[derive(Debug, Serialize)]
pub struct SessionHeadBody {
    /// The harness the session came from.
    pub source: &'static str,
    /// The session, as the harness calls it.
    pub session: String,
    /// The machine the latest entry of the session was read on.
    pub host: String,
    /// The profile the latest entry was read under, or null.
    pub profile: Option<String>,
    /// The earliest event time, or null.
    pub first_event_time: Option<String>,
    /// The latest event time, or null.
    pub last_event_time: Option<String>,
    /// When the first entry was taken in.
    pub first_ingested_at: String,
    /// When the last entry was taken in.
    pub last_ingested_at: String,
    /// How many entries the session has.
    pub entry_count: u64,
    /// The sum of the raw sizes of its entries.
    pub raw_bytes_total: u64,
    /// The ingest sequence of its last entry.
    pub last_ingest_seq: i64,
    /// The tags of the session the list shows, every origin merged: each name
    /// with its values, in the order of their text.
    pub tags: BTreeMap<String, Vec<String>>,
    /// How many values of its many-valued tags are not shown.
    pub tags_omitted: u64,
}

/// The tags as the object of a body: each name with its values.
pub fn tags_body(tags: &Tags) -> BTreeMap<String, Vec<String>> {
    tags.iter()
        .map(|(name, values)| {
            (
                name.as_str().to_owned(),
                values
                    .iter()
                    .map(|value| value.as_str().to_owned())
                    .collect(),
            )
        })
        .collect()
}

/// The body of a session head.
pub fn session_head_body(head: &SessionHead) -> SessionHeadBody {
    SessionHeadBody {
        source: head.source.as_str(),
        session: head.session.as_str().to_owned(),
        host: head.host.as_str().to_owned(),
        profile: head
            .profile
            .as_ref()
            .map(|profile| profile.as_str().to_owned()),
        first_event_time: head.first_event_time.map(time_to_text),
        last_event_time: head.last_event_time.map(time_to_text),
        first_ingested_at: time_to_text(head.first_ingested_at),
        last_ingested_at: time_to_text(head.last_ingested_at),
        entry_count: head.entry_count,
        raw_bytes_total: head.raw_bytes_total,
        last_ingest_seq: head.last_ingest_seq.get(),
        tags: tags_body(&head.tags),
        tags_omitted: head.tags_omitted,
    }
}

/// The body of the session list.
#[derive(Debug, Serialize)]
pub struct SessionsBody {
    /// The sessions of the page, newest first.
    pub sessions: Vec<SessionHeadBody>,
    /// The cursor of the next page, or null at the end.
    pub next_cursor: Option<String>,
}

/// A key as a client sees it: no hash, and no token.
#[derive(Debug, Serialize)]
pub struct KeyBody {
    /// The identifier of the key.
    pub key_id: String,
    /// The vault of the key.
    pub vault_id: String,
    /// What tells the key apart.
    pub prefix: String,
    /// What a person calls the key.
    pub label: String,
    /// What the key may do, as names.
    pub scopes: Vec<&'static str>,
    /// When the key was made.
    pub created_at: String,
    /// When the key stops working, or null.
    pub expires_at: Option<String>,
    /// When the key was revoked, or null.
    pub revoked_at: Option<String>,
    /// The time of the last request that authenticated with the key, or null
    /// before the first.
    pub last_used_at: Option<String>,
    /// The admin key that issued this key, or null when the command did.
    pub issued_by: Option<String>,
}

/// The body of a key.
pub fn key_body(key: &ApiKey) -> KeyBody {
    KeyBody {
        key_id: key.key_id.to_string(),
        vault_id: key.vault.to_string(),
        prefix: key.prefix.to_string(),
        label: key.label.to_string(),
        scopes: key.scopes.names(),
        created_at: time_to_text(key.created_at),
        expires_at: key.expires_at.map(time_to_text),
        revoked_at: key.revoked_at.map(time_to_text),
        last_used_at: key.last_used_at.map(time_to_text),
        issued_by: key.issued_by.map(|issuer| issuer.to_string()),
    }
}

/// The answer to issuing a key: the key, and its token, shown this once.
#[derive(Debug, Serialize)]
pub struct IssuedKeyBody {
    /// The key.
    #[serde(flatten)]
    pub key: KeyBody,
    /// The token. The only time it is shown.
    pub token: String,
}

/// The body of an issued key.
pub fn issued_key_body(issued: &IssuedKey) -> IssuedKeyBody {
    IssuedKeyBody {
        key: key_body(issued.key()),
        token: issued.token().expose(),
    }
}

/// The body of the key list.
#[derive(Debug, Serialize)]
pub struct KeysBody {
    /// The keys.
    pub keys: Vec<KeyBody>,
}

/// The answer to a revoke.
#[derive(Debug, Serialize)]
pub struct RevokedBody {
    /// The key that was revoked.
    pub key_id: String,
    /// When it was revoked: the first time, when it had been revoked before.
    pub revoked_at: String,
}

/// An audit event as a client sees it: every field is there, `null` where the
/// event's kind has none. It holds no token, no hash and no label.
#[derive(Debug, Serialize)]
pub struct AuditEventBody {
    /// The identifier of the event, which rises with every event added.
    pub event_id: i64,
    /// When it happened, by the service's clock.
    pub occurred_at: String,
    /// `authentication`, `authorization`, `key_issue` or `key_revoke`.
    pub kind: &'static str,
    /// What became of it, as the table names it.
    pub outcome: &'static str,
    /// The vault, or null for an unknown token (which an admin key never sees).
    pub vault_id: Option<String>,
    /// `key`, `command` or `unidentified`.
    pub actor: &'static str,
    /// The key that acted, or null.
    pub actor_key_id: Option<String>,
    /// The key that was issued or revoked, or null.
    pub target_key_id: Option<String>,
    /// The scope a refusal is about, or null.
    pub scope: Option<&'static str>,
    /// The scopes an issued key was granted, or null.
    pub granted_scopes: Option<Vec<&'static str>>,
    /// The start of the minute a failure was coalesced in, or null.
    pub window_start: Option<String>,
}

/// The body of an audit event.
pub fn audit_event_body(recorded: &RecordedEvent) -> AuditEventBody {
    let event = recorded.event();
    AuditEventBody {
        event_id: recorded.id().get(),
        occurred_at: time_to_text(event.occurred_at()),
        kind: event.kind().as_str(),
        outcome: event.outcome().as_str(),
        vault_id: event.vault().map(|vault| vault.to_string()),
        actor: event.actor_kind().as_str(),
        actor_key_id: event.actor_key().map(|key| key.to_string()),
        target_key_id: event.target_key().map(|key| key.to_string()),
        scope: event.scope().map(Scope::as_str),
        granted_scopes: event.granted_scopes().map(|scopes| scopes.names()),
        window_start: event.window().map(time_to_text),
    }
}

/// The body of the audit event list.
#[derive(Debug, Serialize)]
pub struct AuditEventsBody {
    /// The events of the page, newest first.
    pub events: Vec<AuditEventBody>,
    /// The identifier to pass as `before` for the next page, or null at the end.
    pub next_before: Option<i64>,
}

/// The request to issue a key. It names no vault: the vault is the key's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueBody {
    /// What a person calls the key.
    pub label: String,
    /// The names of the scopes.
    pub scopes: Vec<String>,
    /// When the key stops working, or null for never.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The `<env>` label of its token, or null for `live`.
    #[serde(default)]
    pub env: Option<String>,
}

impl IssueBody {
    /// The request the body asks for, with each rule applied by its owner: the
    /// label, the scope set, the time and the environment label. A rule that
    /// refuses is a bad request.
    pub fn into_request(self) -> Result<IssueRequest, ApiError> {
        let label = KeyLabel::new(self.label).map_err(|_| {
            ApiError::BadRequest("a label is 1 to 100 characters with no control character")
        })?;
        let scopes = Scopes::from_names(self.scopes.iter().map(String::as_str)).map_err(|_| {
            ApiError::BadRequest("scopes is a non-empty list of ingest, read and admin")
        })?;
        let expires_at: Option<Timestamp> = self
            .expires_at
            .as_deref()
            .map(time_from_text)
            .transpose()
            .map_err(|_| {
                ApiError::BadRequest("expires_at is written YYYY-MM-DDTHH:MM:SS.ffffffZ")
            })?;
        let env = match self.env.as_deref() {
            Some(label) => TokenEnv::new(label)
                .map_err(|_| ApiError::BadRequest("env is 1 to 16 characters of a-z and 0-9"))?,
            None => TokenEnv::default(),
        };
        Ok(IssueRequest {
            label,
            scopes,
            expires_at,
            env,
        })
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::app::PutPlan;
    use sesslog_core::domain::{
        Entry, EntryParts, Host, IngestSeq, Profile, Raw, SchemaVersion, Sequence, SessionId,
        SlotId, Source, StreamId, VaultId,
    };

    use super::*;
    use crate::auth::{KeyId, KeyPrefix, Scope, TokenHash};

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn entry(tag: u8) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("session-a").unwrap(),
            parent_session: None,
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new(format!("slot-{tag}")).unwrap(),
            seq: Sequence::new(0),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: time(0),
            raw: Raw::new(format!("line {tag}").into_bytes()).unwrap(),
        })
    }

    #[test]
    fn the_outcome_of_a_batch_says_stored_already_stored_and_repeated_in_order() {
        let (one, two) = (entry(1), entry(2));
        let (plan, firsts) = PutPlan::from_batch(vec![one.clone(), two.clone(), one.clone()]);
        assert_eq!(firsts.len(), 2);
        let stored = [(one.entry_id(), IngestSeq::new(42).unwrap())];
        let outcome = plan.finish(stored).unwrap();
        let body = serde_json::to_value(puts_body(&outcome)).unwrap();
        let first = binary_to_text(one.entry_id().as_array());
        let second = binary_to_text(two.entry_id().as_array());
        assert_eq!(
            body,
            serde_json::json!({"puts": [
                {"entry_id": first, "result": "stored", "ingest_seq": 42},
                {"entry_id": second, "result": "already_stored"},
                {"entry_id": first, "result": "repeated_in_batch"},
            ]})
        );
    }

    fn key() -> ApiKey {
        ApiKey {
            key_id: KeyId::from_uuid(uuid::Uuid::from_bytes([1; 16])),
            vault: VaultId::from_array([2; VaultId::LEN]),
            prefix: KeyPrefix::from_stored("slk_live_AAAAAAAA".to_owned()),
            secret_hash: TokenHash::from_array([9; 32]),
            label: KeyLabel::new("collector").unwrap(),
            scopes: Scopes::new([Scope::Read, Scope::Ingest]).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: None,
            last_used_at: Some(time(5)),
            issued_by: None,
        }
    }

    #[test]
    fn a_key_body_has_the_fields_of_the_list_and_no_hash() {
        let body = serde_json::to_value(key_body(&key())).unwrap();
        let object = body.as_object().unwrap();
        let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "created_at",
                "expires_at",
                "issued_by",
                "key_id",
                "label",
                "last_used_at",
                "prefix",
                "revoked_at",
                "scopes",
                "vault_id"
            ]
        );
        assert_eq!(body["scopes"], serde_json::json!(["ingest", "read"]));
        assert_eq!(
            body["last_used_at"],
            serde_json::json!(time_to_text(time(5)))
        );
        assert_eq!(body["revoked_at"], serde_json::Value::Null);
        assert_eq!(body["issued_by"], serde_json::Value::Null);
        assert!(
            !body.to_string().contains("CQkJ"),
            "no part of the hash: {body}"
        );
    }

    #[test]
    fn a_session_head_body_has_its_fields_and_the_session_as_plain_text() {
        let head = SessionHead {
            source: Source::OpenCode,
            session: SessionId::new("ses_日本 1").unwrap(),
            host: Host::new("laptop").unwrap(),
            profile: Some(Profile::new("work").unwrap()),
            first_event_time: Some(time(1)),
            last_event_time: None,
            first_ingested_at: time(2),
            last_ingested_at: time(3),
            entry_count: 7,
            raw_bytes_total: 1_024,
            last_ingest_seq: IngestSeq::new(9).unwrap(),
            tags: ["path=/b", "path=/a", "title=x"]
                .into_iter()
                .map(|text| text.parse::<sesslog_core::domain::Tag>().unwrap())
                .collect(),
            tags_omitted: 3,
        };
        let body = serde_json::to_value(session_head_body(&head)).unwrap();
        let object = body.as_object().unwrap();
        let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "entry_count",
                "first_event_time",
                "first_ingested_at",
                "host",
                "last_event_time",
                "last_ingest_seq",
                "last_ingested_at",
                "profile",
                "raw_bytes_total",
                "session",
                "source",
                "tags",
                "tags_omitted"
            ]
        );
        assert_eq!(body["tags_omitted"], 3);
        assert_eq!(
            body["tags"],
            serde_json::json!({"path": ["/a", "/b"], "title": ["x"]})
        );
        assert_eq!(body["source"], "opencode");
        assert_eq!(body["session"], "ses_日本 1");
        assert_eq!(body["host"], "laptop");
        assert_eq!(body["profile"], "work");
        assert_eq!(body["first_event_time"], time_to_text(time(1)));
        assert_eq!(body["last_event_time"], serde_json::Value::Null);
        assert_eq!(body["entry_count"], 7);
        assert_eq!(body["raw_bytes_total"], 1_024);
        assert_eq!(body["last_ingest_seq"], 9);

        let without = SessionHead {
            profile: None,
            ..head
        };
        let body = serde_json::to_value(session_head_body(&without)).unwrap();
        assert_eq!(body["profile"], serde_json::Value::Null);
    }

    #[test]
    fn the_error_body_leaves_out_a_line_and_a_field_it_does_not_have() {
        let plain = serde_json::to_value(ErrorBody {
            error: "not_found",
            message: "nothing is there",
            line: None,
            field: None,
        })
        .unwrap();
        assert_eq!(
            plain,
            serde_json::json!({"error": "not_found", "message": "nothing is there"})
        );
        let full = serde_json::to_value(ErrorBody {
            error: "bad_stream",
            message: "a field breaks its rule",
            line: Some(3),
            field: Some("seq"),
        })
        .unwrap();
        assert_eq!(full["line"], 3);
        assert_eq!(full["field"], "seq");
    }

    fn issue(json: &str) -> Result<IssueRequest, ApiError> {
        serde_json::from_str::<IssueBody>(json)
            .map_err(|_| ApiError::BadRequest("the JSON does not deserialise"))?
            .into_request()
    }

    #[test]
    fn an_issue_request_maps_with_the_defaults() {
        let request = issue(r#"{"label": "ci", "scopes": ["read", "ingest"]}"#).unwrap();
        assert_eq!(request.label.as_str(), "ci");
        assert_eq!(request.scopes.names(), ["ingest", "read"]);
        assert_eq!(request.expires_at, None);
        assert_eq!(request.env, TokenEnv::default());
        let request = issue(
            r#"{"label": "ci", "scopes": ["admin"], "expires_at": "2030-01-01T00:00:00.000000Z", "env": "test"}"#,
        )
        .unwrap();
        assert!(request.expires_at.is_some());
        assert_eq!(request.env.as_str(), "test");
    }

    #[test]
    fn a_bad_label_scope_set_env_or_time_is_a_bad_request() {
        for json in [
            r#"{"label": "", "scopes": ["read"]}"#,
            r#"{"label": "line\nbreak", "scopes": ["read"]}"#,
            r#"{"label": "ci", "scopes": []}"#,
            r#"{"label": "ci", "scopes": ["root"]}"#,
            r#"{"label": "ci", "scopes": ["read"], "env": "Live"}"#,
            r#"{"label": "ci", "scopes": ["read"], "env": ""}"#,
            r#"{"label": "ci", "scopes": ["read"], "expires_at": "tomorrow"}"#,
        ] {
            assert!(
                matches!(issue(json), Err(ApiError::BadRequest(_))),
                "{json}"
            );
        }
    }

    #[test]
    fn an_issue_request_with_a_vault_or_another_unknown_key_does_not_deserialise() {
        let json = r#"{"label": "ci", "scopes": ["read"], "vault": "11111111-1111-1111-1111-111111111111"}"#;
        assert!(serde_json::from_str::<IssueBody>(json).is_err());
        assert!(serde_json::from_str::<IssueBody>(r#"{"scopes": ["read"]}"#).is_err());
    }
}
