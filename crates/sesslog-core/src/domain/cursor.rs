//! Where a scan resumes: one cursor type for each way of reading.

use super::sequence::{IngestSeq, Sequence};
use super::text::StreamId;
use super::time::Timestamp;

/// The position in a scan of one session, after which the scan resumes.
///
/// It is the last entry the scan returned, so the next read starts after it.
/// The start of a scan is the absence of a cursor (`None` in an
/// `Option<SessionCursor>`), not a value of this type. The order of the fields
/// is the order a session scan returns entries in, stream, then sequence, then
/// ingest sequence, and the derived [`Ord`] is that order; streams compare by
/// the bytes of their text. It is a type of its own, with no conversion to
/// [`RangeCursor`] or [`SearchCursor`], so a position in one kind of read
/// cannot be passed to another.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionCursor {
    stream: StreamId,
    seq: Sequence,
    ingest_seq: IngestSeq,
}

impl SessionCursor {
    /// Builds the cursor of the last entry a session scan returned. Each part is
    /// a checked type, so the cursor has no rule of its own to check.
    pub fn new(stream: StreamId, seq: Sequence, ingest_seq: IngestSeq) -> Self {
        Self {
            stream,
            seq,
            ingest_seq,
        }
    }

    /// The stream of the last entry returned.
    pub fn stream(&self) -> &StreamId {
        &self.stream
    }

    /// The sequence of the last entry returned.
    pub fn seq(&self) -> Sequence {
        self.seq
    }

    /// The ingest sequence of the last entry returned.
    pub fn ingest_seq(&self) -> IngestSeq {
        self.ingest_seq
    }
}

/// The position in a scan of a range of ingest sequences, after which the scan
/// resumes.
///
/// It holds the last ingest sequence the scan returned, and the next read
/// continues after it. An ingest sequence starts at 1, so "nothing seen yet" is
/// not a value of this type: it is the absence of a cursor (`None` in an
/// `Option<RangeCursor>`). It is a type of its own, with no conversion to
/// [`SessionCursor`] or [`SearchCursor`], so a position in one kind of read
/// cannot be passed to another.
///
/// How a cursor is written for a client is up to the interface that carries
/// it. A session cursor is opaque there. A range cursor may be carried as the
/// plain ingest sequence it holds: a follower keeps it from one run to the
/// next, and it names no more than the `ingest_seq` of a record the follower
/// has already read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RangeCursor {
    after: IngestSeq,
}

impl RangeCursor {
    /// Builds the cursor of the last ingest sequence a range scan returned.
    pub const fn new(after: IngestSeq) -> Self {
        Self { after }
    }

    /// The last ingest sequence returned.
    pub const fn ingest_seq(&self) -> IngestSeq {
        self.after
    }
}

/// The position in a search, from which the search resumes.
///
/// A search lists entries newest first, so the cursor is the last entry the
/// search returned and the next read holds the entries that arrived before it:
/// those with a lower ingest sequence. The start of a search is the absence of
/// a cursor (`None` in an `Option<SearchCursor>`). It is a type of its own, so
/// that the position in a search and the position in a scan, which run in
/// opposite directions, cannot be taken for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SearchCursor {
    before: IngestSeq,
}

impl SearchCursor {
    /// Builds the cursor of the last ingest sequence a search returned.
    pub const fn new(before: IngestSeq) -> Self {
        Self { before }
    }

    /// The last ingest sequence returned: the next read holds the entries
    /// with a lower one.
    pub const fn ingest_seq(&self) -> IngestSeq {
        self.before
    }
}

/// The position in a search listed by time, from which the search resumes.
///
/// A search by time lists entries newest first by their effective time (the
/// event time, or the observed time when there is none), and among entries of
/// one time by ingest sequence, newest first. The cursor is the last entry the
/// search returned, and the next read holds the entries placed before it: those
/// whose `(time, ingest sequence)` is lower. The derived [`Ord`] is that order.
/// The start of a search is the absence of a cursor. It is a type of its own,
/// with no conversion to [`SearchCursor`], so a position in one order cannot be
/// passed to a search in the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimeCursor {
    time: Timestamp,
    ingest_seq: IngestSeq,
}

impl TimeCursor {
    /// Builds the cursor of the last entry a search by time returned: its
    /// effective time and its ingest sequence.
    pub const fn new(time: Timestamp, ingest_seq: IngestSeq) -> Self {
        Self { time, ingest_seq }
    }

    /// The effective time of the last entry returned.
    pub const fn time(&self) -> Timestamp {
        self.time
    }

    /// The ingest sequence of the last entry returned.
    pub const fn ingest_seq(&self) -> IngestSeq {
        self.ingest_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_cursor_orders_by_time_then_ingest_sequence() {
        let cursor = |time: i64, seq: i64| {
            TimeCursor::new(
                Timestamp::from_unix_micros(time).unwrap(),
                IngestSeq::new(seq).unwrap(),
            )
        };
        assert!(cursor(1, 9) < cursor(2, 1));
        assert!(cursor(2, 1) < cursor(2, 2));
        assert_eq!(cursor(3, 4).time(), Timestamp::from_unix_micros(3).unwrap());
        assert_eq!(cursor(3, 4).ingest_seq(), IngestSeq::new(4).unwrap());
    }

    fn stream(text: &str) -> StreamId {
        StreamId::new(text).unwrap()
    }

    fn cursor(stream_text: &str, seq: i64, ingest: i64) -> SessionCursor {
        SessionCursor::new(
            stream(stream_text),
            Sequence::new(seq),
            IngestSeq::new(ingest).unwrap(),
        )
    }

    #[test]
    fn session_cursor_returns_its_parts() {
        let c = cursor("main", -4, 5);
        assert_eq!(c.stream(), &stream("main"));
        assert_eq!(c.seq(), Sequence::new(-4));
        assert_eq!(c.ingest_seq(), IngestSeq::new(5).unwrap());
    }

    #[test]
    fn session_cursor_orders_by_stream_then_seq_then_ingest() {
        // The stream is first, whatever the other parts say.
        assert!(cursor("a", 99, 99) < cursor("b", 0, 1));
        assert!(cursor("a", 99, 99) < cursor("ab", 0, 1));
        // A negative sequence comes before a positive one.
        assert!(cursor("a", -5, 9) < cursor("a", 5, 1));
        // The ingest sequence breaks a tie in the sequence.
        assert!(cursor("a", 5, 1) < cursor("a", 5, 2));
    }

    #[test]
    fn range_cursor_orders_by_ingest_seq() {
        let a = RangeCursor::new(IngestSeq::new(1).unwrap());
        let b = RangeCursor::new(IngestSeq::new(2).unwrap());
        assert!(a < b);
        assert_eq!(b.ingest_seq(), IngestSeq::new(2).unwrap());
    }

    #[test]
    fn search_cursor_holds_the_ingest_sequence_it_resumes_before() {
        let a = SearchCursor::new(IngestSeq::new(3).unwrap());
        let b = SearchCursor::new(IngestSeq::new(9).unwrap());
        assert!(a < b);
        assert_eq!(b.ingest_seq(), IngestSeq::new(9).unwrap());
    }
}
