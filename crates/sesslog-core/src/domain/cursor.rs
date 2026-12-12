//! Where a scan resumes: one cursor type for each way of scanning.

use super::ids::StreamKey;
use super::sequence::{IngestSeq, Sequence};

/// The position in a scan of one session, after which the scan resumes.
///
/// It is the last entry the scan returned, so the next read starts after it.
/// The start of a scan is the absence of a cursor (`None` in an
/// `Option<SessionCursor>`), not a value of this type. The order of the fields
/// is the order a session scan returns entries in, stream key, then sequence,
/// then ingest sequence, and the derived [`Ord`] is that order. It is a type
/// of its own, with no conversion to [`RangeCursor`], so a position in one kind
/// of scan cannot be passed to the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionCursor {
    stream_key: StreamKey,
    seq: Sequence,
    ingest_seq: IngestSeq,
}

impl SessionCursor {
    /// Builds the cursor of the last entry a session scan returned. Each part is
    /// a checked type, so the cursor has no rule of its own to check.
    pub const fn new(stream_key: StreamKey, seq: Sequence, ingest_seq: IngestSeq) -> Self {
        Self {
            stream_key,
            seq,
            ingest_seq,
        }
    }

    /// The stream of the last entry returned.
    pub const fn stream_key(&self) -> StreamKey {
        self.stream_key
    }

    /// The sequence of the last entry returned.
    pub const fn seq(&self) -> Sequence {
        self.seq
    }

    /// The ingest sequence of the last entry returned.
    pub const fn ingest_seq(&self) -> IngestSeq {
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
/// [`SessionCursor`], so a position in one kind of scan cannot be passed to the
/// other.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(stream: u8, seq: i64, ingest: i64) -> SessionCursor {
        SessionCursor::new(
            StreamKey::from_array([stream; 16]),
            Sequence::new(seq),
            IngestSeq::new(ingest).unwrap(),
        )
    }

    #[test]
    fn session_cursor_returns_its_parts() {
        let c = cursor(3, -4, 5);
        assert_eq!(c.stream_key(), StreamKey::from_array([3; 16]));
        assert_eq!(c.seq(), Sequence::new(-4));
        assert_eq!(c.ingest_seq(), IngestSeq::new(5).unwrap());
    }

    #[test]
    fn session_cursor_orders_by_stream_then_seq_then_ingest() {
        // The stream key is first, whatever the other parts say.
        assert!(cursor(1, 99, 99) < cursor(2, 0, 1));
        // A negative sequence comes before a positive one.
        assert!(cursor(1, -5, 9) < cursor(1, 5, 1));
        // The ingest sequence breaks a tie in the sequence.
        assert!(cursor(1, 5, 1) < cursor(1, 5, 2));
    }

    #[test]
    fn range_cursor_orders_by_ingest_seq() {
        let a = RangeCursor::new(IngestSeq::new(1).unwrap());
        let b = RangeCursor::new(IngestSeq::new(2).unwrap());
        assert!(a < b);
        assert_eq!(b.ingest_seq(), IngestSeq::new(2).unwrap());
    }
}
