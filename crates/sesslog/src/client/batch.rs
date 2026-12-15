//! How a caller fills batches that fit the service's limit: [`BatchPlan`].
//!
//! `put_batch` sends a batch as one stream in one request, or refuses it before
//! sending, so the port's "whole or not at all" holds over HTTP. A caller that
//! has many entries (an import, a collector catching up) needs to cut them
//! into batches that are accepted. [`BatchPlan`] does it by measuring the whole
//! body a batch would be, and giving the batch back when the next entry
//! would take the whole body past the limit.
//!
//! # Flow
//!
//! ```text
//! push(entry) ──> measure its record line (StreamWriter into a counting sink,
//!       │                                    nothing held)
//!       │  whole body of the batch with it:
//!       │     header + record lines + footer at the new count
//!       │  fits? count 1: at most MAX_SINGLE_RECORD_STREAM_LEN
//!       │        count 2 or more: at most BATCH_LIMIT
//!       ├─ yes ──> held, None
//!       └─ no, and a batch is held ──> Some(the held batch); the entry starts the next
//!                  no batch is held ──> held alone (a batch of its own)
//! finish() ──> the batch held, if any
//! ```
//!
//! # Invariants
//!
//! - The size is the size of the whole body, not of the records: the header
//!   line, every record line with its line feed and the footer line at the
//!   batch's count. A test checks it against what a `StreamWriter` writes.
//! - A batch of two or more entries is at most [`BATCH_LIMIT`] and a batch of
//!   one is at most [`MAX_SINGLE_RECORD_STREAM_LEN`], the two limits of the
//!   service, both read from the core.
//! - An entry that alone is over [`BATCH_LIMIT`] is a batch of its own; one
//!   that alone is over the format's line limit is refused by the writer when
//!   it is measured ([`StreamError::LineTooLong`]).
//! - The plan holds the entries of one batch and nothing else, and sends
//!   nothing: whoever calls it sends each batch it gives back.
//!
//! # Errors
//!
//! [`BatchPlan::push`] returns the writer's [`StreamError`] for an entry it
//! cannot measure, which is one whose record line passes the format's limit.
//! Split or skip that entry; it can be sent by no store.

use std::io::{self, Write};

use sesslog_core::domain::{Entry, VaultId};
use sesslog_core::infra::stream::{
    MAX_SINGLE_RECORD_STREAM_LEN, SINGLE_RECORD_FOOTER_LEN, StreamError, StreamWriter,
};
use sesslog_core::infra::wire::BATCH_LIMIT;

/// A sink that counts the bytes written and keeps none.
#[derive(Default)]
struct Counting(usize);

impl Write for Counting {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The length of the footer line of a stream of `count` records, with its line
/// feed: the length of the line of one record, with a count of as many digits.
pub(super) fn footer_len(count: usize) -> usize {
    let digits = count.checked_ilog10().map_or(1, |log| log as usize + 1);
    SINGLE_RECORD_FOOTER_LEN - 1 + digits
}

/// The most bytes the whole body of a batch of `count` entries may have.
pub(super) fn limit_of(count: usize) -> usize {
    if count == 1 {
        MAX_SINGLE_RECORD_STREAM_LEN
    } else {
        BATCH_LIMIT
    }
}

/// Whether a body of `count` entries and `whole` bytes is within the limit.
pub(super) fn fits(count: usize, whole: usize) -> bool {
    whole <= limit_of(count)
}

/// Fills batches that the service takes. See the module doc.
pub struct BatchPlan {
    vault: VaultId,
    /// The bytes of the header line and of the footer line of an empty stream.
    empty: usize,
    held: Vec<Entry>,
    /// The bytes of the record lines of `held`, each with its line feed.
    record_bytes: usize,
}

impl BatchPlan {
    /// A plan for batches of `vault`.
    ///
    /// # Errors
    ///
    /// The writer's [`StreamError`], which a header does not give.
    pub fn new(vault: VaultId) -> Result<Self, StreamError> {
        let writer = StreamWriter::new(Counting::default(), vault)?;
        let empty = writer.finish()?.0;
        Ok(Self {
            vault,
            empty,
            held: Vec::new(),
            record_bytes: 0,
        })
    }

    /// The bytes of the record line of `entry` with its line feed.
    fn record_len(&self, entry: &Entry) -> Result<usize, StreamError> {
        let mut writer = StreamWriter::new(Counting::default(), self.vault)?;
        writer.write_entry(entry)?;
        let whole = writer.finish()?.0;
        // The stream of one record is the empty stream, with the record line
        // between the header and the footer; the footers of a count of 0 and
        // of 1 are as long.
        Ok(whole.saturating_sub(self.empty))
    }

    /// The bytes of the whole body of a batch of `count` entries whose record
    /// lines take `record_bytes`: the header line, the records and the footer
    /// at the count.
    fn whole(&self, count: usize, record_bytes: usize) -> usize {
        // `empty` is the header and the footer of a count of 0.
        let header = self.empty.saturating_sub(footer_len(0));
        header
            .saturating_add(record_bytes)
            .saturating_add(footer_len(count))
    }

    /// The bytes of the whole body of the batch held.
    pub fn body_len(&self) -> usize {
        self.whole(self.held.len(), self.record_bytes)
    }

    /// How many entries the batch held has.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether no entry is held.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Adds `entry` to the batch. When the whole body with it would pass the
    /// limit, the batch held is returned to be sent and `entry` starts the
    /// next one; otherwise `None`.
    ///
    /// # Errors
    ///
    /// [`StreamError::LineTooLong`] for an entry whose record line passes
    /// the format's limit; the plan is unchanged.
    pub fn push(&mut self, entry: Entry) -> Result<Option<Vec<Entry>>, StreamError> {
        let line = self.record_len(&entry)?;
        let count = self.held.len() + 1;
        let record_bytes = self.record_bytes.saturating_add(line);
        if self.held.is_empty() || fits(count, self.whole(count, record_bytes)) {
            self.held.push(entry);
            self.record_bytes = record_bytes;
            return Ok(None);
        }
        let batch = std::mem::replace(&mut self.held, vec![entry]);
        self.record_bytes = line;
        Ok(Some(batch))
    }

    /// The batch held, if any, ending the plan.
    pub fn finish(self) -> Option<Vec<Entry>> {
        if self.held.is_empty() {
            None
        } else {
            Some(self.held)
        }
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{
        EntryParts, Host, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source, StreamId,
        Timestamp,
    };

    use super::*;

    fn vault() -> VaultId {
        VaultId::from_array([0x33; VaultId::LEN])
    }

    /// An entry of a known shape whose raw is `len` bytes of ASCII, so that
    /// every byte of it is one byte of its record line: a longer raw makes the
    /// line exactly as much longer.
    fn entry(tag: u32, len: usize) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("s1").unwrap(),
            parent_session: None,
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new(format!("line:{tag}")).unwrap(),
            seq: Sequence::new(i64::from(tag)),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: Timestamp::from_unix_micros(1_000_000).unwrap(),
            raw: Raw::new(vec![b'x'; len]).unwrap(),
        })
    }

    /// What a `StreamWriter` writes for this batch.
    fn written_len(batch: &[Entry]) -> usize {
        let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
        for entry in batch {
            writer.write_entry(entry).unwrap();
        }
        writer.finish().unwrap().len()
    }

    #[test]
    fn the_footer_is_as_long_as_the_count_has_digits() {
        for count in [0_u32, 1, 9, 10, 99, 100, 1_000] {
            let mut writer = StreamWriter::new(Vec::new(), vault()).unwrap();
            for tag in 0..count {
                writer.write_entry(&entry(tag, 1)).unwrap();
            }
            let bytes = writer.finish().unwrap();
            let footer = bytes
                .split_inclusive(|&byte| byte == b'\n')
                .next_back()
                .unwrap();
            assert_eq!(footer.len(), footer_len(count as usize), "{count}");
        }
    }

    #[test]
    fn the_body_measured_is_what_a_writer_writes_for_the_batch() {
        let mut plan = BatchPlan::new(vault()).unwrap();
        let mut batch = Vec::new();
        assert_eq!(plan.body_len(), written_len(&[]));
        for tag in 0..12 {
            let entry = entry(tag, 10 + tag as usize * 37);
            batch.push(entry.clone());
            assert!(plan.push(entry).unwrap().is_none());
            assert_eq!(plan.body_len(), written_len(&batch), "{tag}");
            assert_eq!(plan.len(), batch.len());
        }
        assert_eq!(plan.finish().unwrap(), batch);
    }

    #[test]
    fn a_body_of_exactly_the_limit_is_kept_and_one_byte_more_is_given_back() {
        let first = entry(1, 100);
        let two_of = |len: usize| written_len(&[first.clone(), entry(2, len)]);
        // A byte of ASCII raw is one byte of the line, so the raw that makes
        // the two exactly the limit is found by one subtraction.
        let len = 100 + (BATCH_LIMIT - two_of(100));
        let exact = entry(2, len);
        assert_eq!(two_of(len), BATCH_LIMIT);

        let mut plan = BatchPlan::new(vault()).unwrap();
        assert!(plan.push(first.clone()).unwrap().is_none());
        assert!(plan.push(exact.clone()).unwrap().is_none());
        assert_eq!(plan.body_len(), BATCH_LIMIT);
        assert_eq!(plan.finish().unwrap(), vec![first.clone(), exact]);

        // One byte more: the first is given back and the second starts the
        // next batch.
        let over = entry(2, len + 1);
        assert_eq!(two_of(len + 1), BATCH_LIMIT + 1);
        let mut plan = BatchPlan::new(vault()).unwrap();
        assert!(plan.push(first.clone()).unwrap().is_none());
        let given = plan
            .push(over.clone())
            .unwrap()
            .expect("the first is given back");
        assert_eq!(given, vec![first]);
        assert_eq!(plan.finish().unwrap(), vec![over]);
    }

    #[test]
    fn one_large_entry_is_a_batch_of_its_own() {
        // Over the batch limit alone, within the limit of a batch of one.
        let large = entry(1, BATCH_LIMIT);
        assert!(written_len(std::slice::from_ref(&large)) > BATCH_LIMIT);
        assert!(written_len(std::slice::from_ref(&large)) <= MAX_SINGLE_RECORD_STREAM_LEN);
        let small = entry(2, 10);

        let mut plan = BatchPlan::new(vault()).unwrap();
        assert!(plan.push(large.clone()).unwrap().is_none());
        let given = plan
            .push(small.clone())
            .unwrap()
            .expect("the large one is given back");
        assert_eq!(given, vec![large.clone()]);
        assert_eq!(plan.finish().unwrap(), vec![small.clone()]);

        let mut plan = BatchPlan::new(vault()).unwrap();
        assert!(plan.push(small.clone()).unwrap().is_none());
        let given = plan
            .push(large.clone())
            .unwrap()
            .expect("the small one is given back");
        assert_eq!(given, vec![small]);
        assert_eq!(plan.finish().unwrap(), vec![large]);
    }

    #[test]
    fn an_empty_plan_finishes_with_nothing_and_fits_follows_the_two_limits() {
        let plan = BatchPlan::new(vault()).unwrap();
        assert!(plan.is_empty());
        assert!(plan.finish().is_none());
        assert!(fits(1, MAX_SINGLE_RECORD_STREAM_LEN));
        assert!(!fits(1, MAX_SINGLE_RECORD_STREAM_LEN + 1));
        assert!(fits(2, BATCH_LIMIT));
        assert!(!fits(2, BATCH_LIMIT + 1));
        assert!(!fits(2, MAX_SINGLE_RECORD_STREAM_LEN));
    }
}
