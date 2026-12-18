//! `sesslog keys issue|list|revoke`: the API keys of the vault of the API key,
//! through the service's routes (DEC-33).
//!
//! Each command calls one route of the service ([`HttpStore::issue_key`],
//! [`HttpStore::list_keys`], [`HttpStore::revoke_key`]) with the key the client
//! is configured with, which must have the scope `admin`; the service takes the
//! vault from that key, so no command names one. A label, a scope, an
//! environment label and a key id are text the command passes on: the service
//! checks them, and its refusal is the command's error. This module holds no
//! second copy of those rules.
//!
//! # Flow
//!
//! ```text
//! keys issue --label <text> [--scope <name>]... [--expires-at <time>] [--env <name>]
//!     POST /v1/keys ──> the token, alone, on standard output ──> the key's record, one JSON line, on standard error
//! keys list
//!     GET /v1/keys ──> one JSON line a key, on standard output, in the order they were made
//! keys revoke <key-id>
//!     POST /v1/keys/<key-id>/revoke ──> the time of revocation (the first, when it was revoked before), one line
//! ```
//!
//! A key's line is `{"key_id", "vault_id", "prefix", "label", "scopes", "created_at",
//! "expires_at", "revoked_at", "last_used_at", "issued_by"}`, the times as the stream
//! format writes them and `null` for what a key has not.
//!
//! # Invariants
//!
//! - The token is on standard output, once, alone on its line, so that it can be
//!   piped into a secret store; everything else is on standard error. No other
//!   output of these commands, and no error, holds a token or a hash: a key's
//!   record has neither.
//! - The service's refusal is the command's: exit `1`, and when the key lacks
//!   the scope `admin` the message says so.
//! - Issuing is sent once, and never again by the client's retry rule, so an
//!   answer lost on the way does not make a second key and drop the token of
//!   the first.
//!
//! # Errors
//!
//! `issuing the key failed`, `listing the keys failed`, `revoking the key
//! failed`: the request failed, with the client's error as the cause (a refusal
//! carries the service's status and code). The same, ending `the API key does
//! not have the scope admin`, for a `403 insufficient_scope`.

use std::io::Write;

use serde::Serialize;
use sesslog::client::{ApiCode, ClientError, HttpStore, IssueKeyRequest, KeyRecord};
use sesslog::infra::stream::time_to_text;

use super::store::{BlockingStore, write_json};

/// A key as a line of JSON: what the service listed, with the times written as
/// the stream format writes them.
#[derive(Debug, Serialize)]
struct KeyView<'a> {
    key_id: &'a str,
    vault_id: &'a str,
    prefix: &'a str,
    label: &'a str,
    scopes: &'a [String],
    created_at: String,
    expires_at: Option<String>,
    revoked_at: Option<String>,
    last_used_at: Option<String>,
    issued_by: Option<&'a str>,
}

impl<'a> KeyView<'a> {
    fn new(key: &'a KeyRecord) -> Self {
        Self {
            key_id: &key.key_id,
            vault_id: &key.vault_id,
            prefix: &key.prefix,
            label: &key.label,
            scopes: &key.scopes,
            created_at: time_to_text(key.created_at),
            expires_at: key.expires_at.map(time_to_text),
            revoked_at: key.revoked_at.map(time_to_text),
            last_used_at: key.last_used_at.map(time_to_text),
            issued_by: key.issued_by.as_deref(),
        }
    }
}

/// The error of a command of these two modules that the service or the
/// connection refused: `what` failed, and when the service said the key lacks
/// the scope `admin`, the message says that.
pub(super) fn refused(what: &str, error: ClientError) -> anyhow::Error {
    let lacks_admin = error.api_code() == Some(ApiCode::InsufficientScope);
    let error = anyhow::Error::new(error);
    if lacks_admin {
        error.context(format!(
            "{what} failed: the API key does not have the scope admin, which this command needs"
        ))
    } else {
        error.context(format!("{what} failed"))
    }
}

/// The body of `sesslog keys issue`: the token alone on `out`, the key's record
/// on `err`.
pub(super) fn issue(
    store: &BlockingStore<HttpStore>,
    request: &IssueKeyRequest,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    let issued = store
        .block_on(store.store().issue_key(request))
        .map_err(|error| refused("issuing the key", error))?;
    writeln!(out, "{}", issued.token())?;
    out.flush()?;
    write_json(err, &KeyView::new(&issued.key))?;
    err.flush()?;
    Ok(())
}

/// The body of `sesslog keys list`: one JSON line a key.
pub(super) fn list(store: &BlockingStore<HttpStore>, out: &mut dyn Write) -> anyhow::Result<()> {
    let keys = store
        .block_on(store.store().list_keys())
        .map_err(|error| refused("listing the keys", error))?;
    for key in &keys {
        write_json(out, &KeyView::new(key))?;
    }
    out.flush()?;
    Ok(())
}

/// The body of `sesslog keys revoke`: the time of the revocation, on one line.
pub(super) fn revoke(
    store: &BlockingStore<HttpStore>,
    key_id: &str,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let revoked = store
        .block_on(store.store().revoke_key(key_id))
        .map_err(|error| refused("revoking the key", error))?;
    writeln!(out, "{}", time_to_text(revoked.revoked_at))?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use sesslog::domain::Timestamp;

    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn record() -> KeyRecord {
        KeyRecord {
            key_id: "01010101-0101-7101-8101-010101010101".to_owned(),
            vault_id: "02020202-0202-0202-0202-020202020202".to_owned(),
            prefix: "slk_live_AAAAAAAA".to_owned(),
            label: "collector".to_owned(),
            scopes: vec!["ingest".to_owned(), "read".to_owned()],
            created_at: time(1_700_000_000_000_000),
            expires_at: None,
            revoked_at: Some(time(1_700_000_000_000_001)),
            last_used_at: None,
            issued_by: Some("03030303-0303-7303-8303-030303030303".to_owned()),
        }
    }

    fn status(status: u16, code: ApiCode) -> ClientError {
        ClientError::Status {
            status,
            code,
            retry_after: None,
        }
    }

    #[test]
    fn a_key_is_a_line_with_the_ten_fields_of_the_service_and_no_token_or_hash() {
        let key = record();
        let line = serde_json::to_string(&KeyView::new(&key)).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            value,
            json!({
                "key_id": "01010101-0101-7101-8101-010101010101",
                "vault_id": "02020202-0202-0202-0202-020202020202",
                "prefix": "slk_live_AAAAAAAA",
                "label": "collector",
                "scopes": ["ingest", "read"],
                "created_at": time_to_text(key.created_at),
                "expires_at": null,
                "revoked_at": time_to_text(time(1_700_000_000_000_001)),
                "last_used_at": null,
                "issued_by": "03030303-0303-7303-8303-030303030303"
            })
        );
        assert!(!line.contains("token") && !line.contains("hash"), "{line}");
        assert!(!line.contains('\n'));
    }

    #[test]
    fn a_refusal_for_the_scope_says_so_and_another_failure_does_not() {
        let scope = refused("listing the keys", status(403, ApiCode::InsufficientScope));
        let shown = format!("{scope:#}");
        assert!(shown.contains("listing the keys failed"), "{shown}");
        assert!(shown.contains("scope admin"), "{shown}");
        assert!(
            shown.contains("403"),
            "the service's status is the cause: {shown}"
        );

        for other in [
            status(401, ApiCode::Unauthorized),
            status(400, ApiCode::BadRequest),
            status(404, ApiCode::NotFound),
        ] {
            let shown = format!("{:#}", refused("revoking the key", other));
            assert!(shown.contains("revoking the key failed"), "{shown}");
            assert!(!shown.contains("scope admin"), "{shown}");
        }
    }
}
