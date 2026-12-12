//! The writer of the stream format.
//!
//! The module doc of [`super`] states the format, the flow and the errors; this
//! module adds how a record reaches the writer it is given.

use std::io::{self, Write};

use serde::Serialize;

use crate::app::StoredEntry;
use crate::domain::{Envelope, VaultId};

use super::dto::{FooterDto, HeaderDto, RecordOut};
use super::{MAX_LINE_LEN, STREAM_VERSION, StreamError, widen};

/// A sink that keeps only how many bytes were written to it, so that the
/// length of a line is known before a byte of it reaches the real writer.
struct Counting(u64);

impl Write for Counting {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(widen(bytes.len()));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes a stream: a header, then records in the order they are given, then a
/// footer with their count.
///
/// The writer does not buffer: it writes each piece of a line to the inner
/// writer as it is serialised, so the caller wraps a file or a socket in a
/// [`BufWriter`](std::io::BufWriter). Nothing is held between calls but the
/// count of records.
///
/// Finish a stream with [`StreamWriter::finish`]. A writer that is dropped
/// without it leaves no footer, so a reader refuses what it wrote as cut short:
/// a stream that stopped half way is never taken for a whole one.
pub struct StreamWriter<W: Write> {
    inner: W,
    limit: usize,
    records: u64,
    failed: bool,
}

impl<W: Write> StreamWriter<W> {
    /// Starts a stream for `vault` by writing its header to `inner`.
    ///
    /// # Errors
    ///
    /// [`StreamError::Io`] when `inner` refuses the header.
    pub fn new(inner: W, vault: VaultId) -> Result<Self, StreamError> {
        Self::with_limit(inner, vault, MAX_LINE_LEN)
    }

    /// [`StreamWriter::new`] with a line limit of its own, so that a test
    /// reaches the limit with a small record.
    pub(super) fn with_limit(inner: W, vault: VaultId, limit: usize) -> Result<Self, StreamError> {
        let mut writer = Self {
            inner,
            limit,
            records: 0,
            failed: false,
        };
        let vault = vault.to_string();
        writer.write_line(&HeaderDto {
            sesslog_stream: STREAM_VERSION,
            vault_id: &vault,
        })?;
        Ok(writer)
    }

    /// Writes the record of an entry a store has numbered, with its ingest
    /// sequence and time of ingest.
    ///
    /// # Errors
    ///
    /// [`StreamError::LineTooLong`] when the record's line would be longer than
    /// [`MAX_LINE_LEN`]: nothing of it is written and the writer can be used
    /// again. [`StreamError::Io`] when `inner` fails, after which the writer
    /// is failed. [`StreamError::Failed`] when an earlier call failed.
    pub fn write_stored(&mut self, entry: &StoredEntry) -> Result<(), StreamError> {
        self.write_record(&RecordOut::stored(entry))
    }

    /// Writes the record of an envelope no store has numbered, such as the body
    /// of a request: its two ingest keys are `null`.
    ///
    /// # Errors
    ///
    /// As [`StreamWriter::write_stored`].
    pub fn write_envelope(&mut self, envelope: &Envelope) -> Result<(), StreamError> {
        self.write_record(&RecordOut::unnumbered(envelope))
    }

    /// Ends the stream: writes the footer with the count of records, flushes,
    /// and gives the inner writer back.
    ///
    /// # Errors
    ///
    /// [`StreamError::Io`] when `inner` fails. [`StreamError::Failed`] when an
    /// earlier call failed: no footer follows a line that may be half written.
    pub fn finish(mut self) -> Result<W, StreamError> {
        if self.failed {
            return Err(StreamError::Failed);
        }
        self.write_line(&FooterDto {
            sesslog_stream_end: STREAM_VERSION,
            count: self.records,
        })?;
        self.inner.flush().map_err(StreamError::Io)?;
        Ok(self.inner)
    }

    /// Writes one record: counted first, so a line past the limit is refused
    /// before a byte of it is written, then written.
    fn write_record(&mut self, record: &RecordOut<'_>) -> Result<(), StreamError> {
        if self.failed {
            return Err(StreamError::Failed);
        }
        let mut counting = Counting(0);
        serde_json::to_writer(&mut counting, record).map_err(io::Error::from)?;
        if counting.0 > widen(self.limit) {
            return Err(StreamError::LineTooLong {
                line: self.records.saturating_add(2),
            });
        }
        self.write_line(record)?;
        self.records = self.records.saturating_add(1);
        Ok(())
    }

    /// Writes `value` as JSON and a line feed. An error of the inner writer
    /// leaves a line that may be half written, so it fails the writer.
    fn write_line<T: Serialize>(&mut self, value: &T) -> Result<(), StreamError> {
        let written = serde_json::to_writer(&mut self.inner, value)
            .map_err(io::Error::from)
            .and_then(|()| self.inner.write_all(b"\n"));
        written.map_err(|error| {
            self.failed = true;
            StreamError::Io(error)
        })
    }
}
