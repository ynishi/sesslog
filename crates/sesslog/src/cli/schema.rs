//! `sesslog schema`: the shape of the stored entries, as one JSON document.
//!
//! The command follows the range scan of the vault from the start to the end
//! and gives each entry to the report of [`super::schema_report`], which is
//! pure. The port is reached through [`BlockingStore::scan_range`], so every
//! call of the port is made in `store.rs`, and the body is generic over the
//! port, so the unit tests below run it over the in-memory store.
//!
//! # Flow
//!
//! ```text
//! scan_range pages, no filter ──> report.add(source, version, raw bytes) for each entry
//! last page ──> report.view() ──> one JSON document on standard output
//! ```
//!
//! # Invariants
//!
//! - **Nothing is printed before the last entry is read.** The document is
//!   written once, at the end, so a failure leaves standard output empty and
//!   exit `1` never means a part of a report.
//! - **One entry at a time.** A run holds one page of entries and the report;
//!   the report's own bounds are in its module doc.
//!
//! # Errors
//!
//! `reading the vault failed`: the store could not give a page; the client's
//! error carries its own fix.

use std::io::Write;
use std::num::NonZeroU32;

use anyhow::Context;
use sesslog::app::{RangeFilter, Store};
use sesslog::domain::VaultId;

use super::schema_report::{KindKey, Limits, SchemaReport};
use super::store::BlockingStore;

/// The body of `sesslog schema`: the report of every entry of the vault, read in
/// pages of `page`, written to `out` as one JSON document on a line.
pub(super) fn schema<S: Store>(
    store: &BlockingStore<S>,
    vault: VaultId,
    kind_key: KindKey,
    page: NonZeroU32,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut report = SchemaReport::new(kind_key, Limits::DEFAULT);
    let mut after = None;
    loop {
        let batch = store
            .scan_range(vault, RangeFilter::default(), after, page)
            .context("reading the vault failed")?;
        for stored in batch.entries() {
            let entry = stored.entry();
            report.add(
                entry.source(),
                entry.source_version(),
                entry.raw().as_bytes(),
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

    use super::super::store::fixtures::{entry, memory, put, vault};
    use super::*;

    fn kind_key() -> KindKey {
        KindKey::new("type").unwrap()
    }

    fn page(size: u32) -> NonZeroU32 {
        NonZeroU32::new(size).unwrap()
    }

    /// An entry of Claude Code in slot `line:<seq>` with this raw text and
    /// source version.
    fn versioned(seq: i64, raw: &str, version: Option<&str>) -> sesslog::domain::Entry {
        let mut parts =
            entry("s1", "main", &format!("line:{seq}"), seq, raw.as_bytes()).into_parts();
        parts.source_version =
            version.map(|text| sesslog::domain::SourceVersion::new(text).unwrap());
        sesslog::domain::Entry::new(parts)
    }

    #[test]
    fn follows_the_range() {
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
        let made: Vec<_> = versions
            .iter()
            .enumerate()
            .map(|(n, version)| {
                let seq = i64::try_from(n).unwrap() + 1;
                let raw = format!(r#"{{"type":"t","n":{seq}}}"#);
                versioned(seq, &raw, *version)
            })
            .collect();
        put(&store, made);

        let mut out = Vec::new();
        schema(&store, vault(), kind_key(), page(2), &mut out).unwrap();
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
        let store = memory();
        let mut out = Vec::new();
        schema(&store, vault(), kind_key(), page(2), &mut out).unwrap();
        let doc: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["entries"], 0);
        assert_eq!(doc["groups"], json!([]));
        assert_eq!(doc["changes"], json!([]));
    }

    #[test]
    fn a_raw_that_is_not_json_is_counted_and_the_run_goes_on() {
        let store = memory();
        put(
            &store,
            vec![
                versioned(1, r#"{"type":"a"}"#, None),
                versioned(2, "not json", None),
                versioned(3, r#"{"type":"a"}"#, None),
            ],
        );
        let mut out = Vec::new();
        schema(&store, vault(), kind_key(), page(2), &mut out).unwrap();
        let doc: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["entries"], 3);
        assert_eq!(doc["groups"][0]["not_json"], 1);
    }
}
