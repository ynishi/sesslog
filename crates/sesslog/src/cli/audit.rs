//! `sesslog audit list`: the audit events of the vault of the API key, newest
//! first, through the service's route (DEC-33).
//!
//! The command calls `GET /v1/audit-events` ([`HttpStore::list_audit_events`])
//! with the key the client is configured with, which must have the scope `admin`;
//! the service takes the vault from that key. An event identifier given to
//! `--before` and the number given to `--limit` are passed on, and the service
//! checks them. The events of every vault, and those of an unknown token, which
//! have no vault, are not here: no key reads them, and the operator reads them as
//! a job (`just admin-job`).
//!
//! # Flow
//!
//! ```text
//! audit list [--before <event-id>] [--limit <n>]
//!     GET /v1/audit-events?before=&limit= ──> one JSON line an event, newest first, on standard output
//!     more follow ──> a line on standard error with the `--before` to go on with
//! ```
//!
//! An event's line is `{"event_id", "occurred_at", "kind", "outcome", "vault_id",
//! "actor", "actor_key_id", "target_key_id", "scope", "granted_scopes",
//! "window_start"}`, `null` for what the kind of event has not.
//!
//! # Invariants
//!
//! - Output is JSON on standard output; every message is on standard error.
//! - An event holds no token, no hash and no label (the service's `audit` module
//!   says so), so nothing here does.
//! - The service's refusal is the command's: exit `1`, and when the key lacks the
//!   scope `admin` the message says so.
//!
//! # Errors
//!
//! `listing the audit events failed`, with the client's error as the cause, and
//! the scope `admin` named for a `403 insufficient_scope`.

use std::io::Write;

use serde::Serialize;
use sesslog::client::{AuditEventRecord, HttpStore};
use sesslog::infra::stream::time_to_text;

use super::keys::refused;
use super::store::{BlockingStore, write_json};

/// An audit event as a line of JSON: the fields the service gave, with the times
/// written as the stream format writes them.
#[derive(Debug, Serialize)]
struct EventView<'a> {
    event_id: i64,
    occurred_at: String,
    kind: &'a str,
    outcome: &'a str,
    vault_id: Option<&'a str>,
    actor: &'a str,
    actor_key_id: Option<&'a str>,
    target_key_id: Option<&'a str>,
    scope: Option<&'a str>,
    granted_scopes: Option<&'a [String]>,
    window_start: Option<String>,
}

impl<'a> EventView<'a> {
    fn new(event: &'a AuditEventRecord) -> Self {
        Self {
            event_id: event.event_id,
            occurred_at: time_to_text(event.occurred_at),
            kind: &event.kind,
            outcome: &event.outcome,
            vault_id: event.vault_id.as_deref(),
            actor: &event.actor,
            actor_key_id: event.actor_key_id.as_deref(),
            target_key_id: event.target_key_id.as_deref(),
            scope: event.scope.as_deref(),
            granted_scopes: event.granted_scopes.as_deref(),
            window_start: event.window_start.map(time_to_text),
        }
    }
}

/// The body of `sesslog audit list`: a page of events as JSON lines on `out`, and
/// on `err` how to go on when more follow.
pub(super) fn list(
    store: &BlockingStore<HttpStore>,
    before: Option<&str>,
    limit: Option<u32>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    let page = store
        .block_on(store.store().list_audit_events(before, limit))
        .map_err(|error| refused("listing the audit events", error))?;
    for event in &page.events {
        write_json(out, &EventView::new(event))?;
    }
    out.flush()?;
    if let Some(next) = page.next_before {
        writeln!(err, "more events follow: go on with --before {next}")?;
        err.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use sesslog::domain::Timestamp;

    use super::*;

    fn record() -> AuditEventRecord {
        AuditEventRecord {
            event_id: 9,
            occurred_at: Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap(),
            kind: "key_issue".to_owned(),
            outcome: "issued".to_owned(),
            vault_id: Some("02020202-0202-0202-0202-020202020202".to_owned()),
            actor: "command".to_owned(),
            actor_key_id: None,
            target_key_id: Some("01010101-0101-7101-8101-010101010101".to_owned()),
            scope: None,
            granted_scopes: Some(vec!["admin".to_owned()]),
            window_start: None,
        }
    }

    #[test]
    fn an_event_is_a_line_with_the_eleven_fields_of_the_service() {
        let event = record();
        let line = serde_json::to_string(&EventView::new(&event)).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            value,
            json!({
                "event_id": 9,
                "occurred_at": time_to_text(event.occurred_at),
                "kind": "key_issue",
                "outcome": "issued",
                "vault_id": "02020202-0202-0202-0202-020202020202",
                "actor": "command",
                "actor_key_id": null,
                "target_key_id": "01010101-0101-7101-8101-010101010101",
                "scope": null,
                "granted_scopes": ["admin"],
                "window_start": null
            })
        );
        assert!(!line.contains('\n'));
    }
}
