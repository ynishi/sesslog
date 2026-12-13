//! `sesslog schema`: the shape of the stored entries, as one JSON document.
//!
//! The command follows the range scan of the vault from the start to the end,
//! opens each entry with the keyring and gives it to the report of
//! [`super::schema_report`], which is pure. The port is reached through
//! [`BlockingStore::scan_range`], so every call of the port is made in
//! `store.rs`, and the body is generic over the port, so the unit tests below
//! run it over the in-memory store.
//!
//! # Flow
//!
//! ```text
//! key_vault == keyring's vault? ──(no)──> OtherVault, nothing printed   (the caller)
//!   │
//!   ▼
//! scan_range pages, no filter ──> crypto::open each entry ──> report.add(source, version, raw)
//!                                    │                          │
//!                                    │ an entry that does       ▼ the opened entry is dropped
//!                                    ▼ not open: stop, exit 1
//!                                 nothing printed
//! last page ──> report.view() ──> one JSON document on standard output
//! ```
//!
//! # Invariants
//!
//! - **Nothing is printed before the last entry is read.** The document is
//!   written once, at the end, so a failure leaves standard output empty and
//!   exit `1` never means a part of a report.
//! - **Fail closed.** The first entry that does not open ends the command, as
//!   for `get` and `scan`; no entry is counted and skipped.
//! - **One opened entry at a time.** A run holds one page of sealed entries, the
//!   raw bytes of the entry being read, and the report; the opened entry is
//!   dropped once it is fed. The report's own bounds are in its module doc.
//!
//! # Errors
//!
//! `the entry ... does not open`: the entry was sealed under another keyring or
//! was damaged; the message names its identifier. `reading the vault failed`:
//! the store could not give a page; the client's error carries its own fix.

use std::io::Write;
use std::num::NonZeroU32;

use anyhow::Context;
use sesslog::app::{RangeFilter, Store};
use sesslog::crypto::Keyring;
use sesslog::infra::stream::binary_to_text;

use super::schema_report::{KindKey, Limits, SchemaReport};
use super::store::BlockingStore;

/// The body of `sesslog schema`: the report of every entry of the vault, read in
/// pages of `page`, written to `out` as one JSON document on a line.
pub(super) fn schema<S: Store>(
    store: &BlockingStore<S>,
    keyring: &Keyring,
    kind_key: KindKey,
    page: NonZeroU32,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let vault = keyring.vault_id();
    let mut report = SchemaReport::new(kind_key, Limits::DEFAULT);
    let mut after = None;
    loop {
        let batch = store
            .scan_range(vault, RangeFilter::default(), after, page)
            .context("reading the vault failed")?;
        for stored in batch.entries() {
            let envelope = stored.envelope();
            let opened = sesslog::crypto::open(keyring, envelope).with_context(|| {
                format!(
                    "the entry {} does not open",
                    binary_to_text(envelope.entry_id().as_array())
                )
            })?;
            report.add(
                envelope.source(),
                opened.source_version.as_ref(),
                &opened.raw,
            );
        }
        after = batch.next();
        if after.is_none() {
            break;
        }
    }
    serde_json::to_writer(&mut *out, &report.view())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use sesslog::crypto::{EntryHeader, RawEntry, RawSessionId, RawStreamId, SlotId};
    use sesslog::domain::{Ciphertext, Envelope, Sequence, Source, SourceVersion, Timestamp};
    use sesslog::infra::InMemoryStore;
    use sesslog::random::OsRandom;

    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn memory() -> BlockingStore<InMemoryStore> {
        let store = InMemoryStore::new(|| time(1_700_000_000_000_000));
        BlockingStore::new(store).unwrap()
    }

    fn raw_entry(slot: &str, seq: i64, raw: &[u8], version: Option<&str>) -> RawEntry {
        RawEntry {
            header: EntryHeader {
                source: Source::ClaudeCode,
                session: RawSessionId::new("s1".to_owned()).unwrap(),
                stream: RawStreamId::new("main".to_owned()).unwrap(),
                parent_session: None,
                slot: SlotId::new(slot.to_owned()).unwrap(),
                host: "host-a".to_owned(),
                profile: None,
                workspace_hint: None,
                source_updated_at: None,
            },
            raw: raw.to_vec(),
            source_version: version.map(|text| SourceVersion::new(text).unwrap()),
            seq: Sequence::new(seq),
            event_time: None,
            observed_at: time(1_700_000_000_000_001),
        }
    }

    fn keyring() -> Keyring {
        Keyring::create(&mut OsRandom::new()).unwrap()
    }

    fn seal(keyring: &Keyring, entry: &RawEntry) -> Envelope {
        let mut rng = OsRandom::new();
        sesslog::crypto::seal(keyring, entry, &mut rng).unwrap()
    }

    fn put(store: &BlockingStore<InMemoryStore>, keyring: &Keyring, envelopes: Vec<Envelope>) {
        store
            .block_on(store.store().put_batch(keyring.vault_id(), envelopes))
            .unwrap();
    }

    fn kind_key() -> KindKey {
        KindKey::new("type").unwrap()
    }

    fn page(size: u32) -> NonZeroU32 {
        NonZeroU32::new(size).unwrap()
    }

    #[test]
    fn follows_the_range() {
        let keyring = keyring();
        let store = memory();
        let versions = [
            Some("1.0"),
            Some("1.0"),
            None,
            Some("1.1"),
            Some("1.0"),
            None,
            Some("1.1"),
        ];
        let sealed: Vec<Envelope> = versions
            .iter()
            .enumerate()
            .map(|(n, version)| {
                let seq = i64::try_from(n).unwrap() + 1;
                let raw = format!(r#"{{"type":"t","n":{seq}}}"#);
                let entry = raw_entry(&format!("line:{seq}"), seq, raw.as_bytes(), *version);
                seal(&keyring, &entry)
            })
            .collect();
        put(&store, &keyring, sealed);

        let mut out = Vec::new();
        schema(&store, &keyring, kind_key(), page(2), &mut out).unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
        let doc: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["entries"], 7);
        assert_eq!(doc["groups_cut"], 0);
        let groups = doc["groups"].as_array().unwrap();
        // In the order of each group's first entry.
        let seen: Vec<(Value, Value)> = groups
            .iter()
            .map(|group| (group["source_version"].clone(), group["entries"].clone()))
            .collect();
        assert_eq!(
            seen,
            [
                (json!("1.0"), json!(3)),
                (Value::Null, json!(2)),
                (json!("1.1"), json!(2)),
            ]
        );
        for group in groups {
            assert_eq!(group["not_json"], 0);
            assert_eq!(group["kinds"]["t"]["entries"], group["entries"]);
        }
    }

    #[test]
    fn an_empty_vault_is_an_empty_report() {
        let keyring = keyring();
        let store = memory();
        let mut out = Vec::new();
        schema(&store, &keyring, kind_key(), page(2), &mut out).unwrap();
        let doc: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["entries"], 0);
        assert_eq!(doc["groups"], json!([]));
        assert_eq!(doc["changes"], json!([]));
    }

    #[test]
    fn stops_at_an_entry_that_does_not_open() {
        let keyring = keyring();
        let store = memory();
        let good = seal(&keyring, &raw_entry("line:1", 1, br#"{"type":"a"}"#, None));
        // One flipped byte of the ciphertext makes the entry fail to open.
        let mut parts =
            seal(&keyring, &raw_entry("line:2", 2, br#"{"type":"a"}"#, None)).into_parts();
        let mut bytes = parts.ciphertext.into_vec();
        bytes[0] ^= 1;
        parts.ciphertext = Ciphertext::new(bytes);
        let bad = Envelope::new(parts);
        let after = seal(&keyring, &raw_entry("line:3", 3, br#"{"type":"a"}"#, None));
        put(&store, &keyring, vec![good, bad.clone(), after]);

        let mut out = Vec::new();
        let error = schema(&store, &keyring, kind_key(), page(2), &mut out).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(&binary_to_text(bad.entry_id().as_array())),
            "{message}"
        );
        assert!(out.is_empty());
    }
}
