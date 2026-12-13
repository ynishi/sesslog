//! The complete lines of a JSON Lines file: [`CompleteLines`].
//!
//! A collector of a harness whose log is a file of lines reads it through this
//! reader, so that the number of a line, the cut at the last line break and the
//! treatment of a line too long to hold are decided once.
//!
//! # Flow
//!
//! ```text
//! reader ──fill_buf──> bytes ──> up to the next `\n` ──> Line::Whole { number, bytes }
//!                        │            │
//!                        │            └ more than `cap` bytes held already
//!                        │                ──> the rest is read through, not held
//!                        │                ──> Line::TooLong { number }
//!                        │
//!                        └ end of input: the bytes after the last `\n` are not a line
//! ```
//!
//! # Invariants
//!
//! - A line is the bytes up to a `\n`, without it, and with every other byte as
//!   it is: a `\r` stays, and an empty line is a line.
//! - Lines are numbered from 0 in the order they end. A line too long keeps its
//!   number, so the numbers of the lines after it do not change.
//! - Bytes after the last `\n` are not a line. A file being written is read to
//!   its last complete line, and the next read of the file finds the line once
//!   it is whole, under the same number.
//! - At most `cap` bytes of a line are held. A longer line is read through
//!   without being held.
//!
//! # Errors
//!
//! An error of the reader is yielded once, as the last item, and ends the
//! reading: the lines before it were yielded and stay valid. An interrupted read
//! is tried again.

use std::io::{self, BufRead, ErrorKind};

/// The most bytes of a line the commands hold: 256 MiB. A longer line is read
/// through, not held, and skipped. A line within it may still be too large for
/// the stream format, which is found when it is sealed and measured.
pub(super) const MAX_LINE: usize = 256 * 1024 * 1024;

/// A line of the input, or the number of one too long to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Line {
    /// A line of at most the cap, without its `\n`.
    Whole {
        /// The 0-based number of the line.
        number: i64,
        /// The bytes of the line.
        bytes: Vec<u8>,
    },
    /// A line of more than the cap, which was read through and not held.
    TooLong {
        /// The 0-based number of the line.
        number: i64,
    },
}

/// The complete lines of a reader, as an iterator. See the module doc.
pub(super) struct CompleteLines<R: BufRead> {
    reader: R,
    cap: usize,
    next_number: i64,
    ended: bool,
}

impl<R: BufRead> CompleteLines<R> {
    /// The lines of `reader`, holding at most `cap` bytes of any one.
    pub(super) fn new(reader: R, cap: usize) -> Self {
        Self {
            reader,
            cap,
            next_number: 0,
            ended: false,
        }
    }

    /// The number the line that just ended has; the next line has one more.
    fn take_number(&mut self) -> i64 {
        let number = self.next_number;
        self.next_number = self.next_number.saturating_add(1);
        number
    }
}

impl<R: BufRead> Iterator for CompleteLines<R> {
    type Item = io::Result<Line>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let mut held: Vec<u8> = Vec::new();
        let mut too_long = false;
        loop {
            let available = match self.reader.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.ended = true;
                    return Some(Err(error));
                }
            };
            if available.is_empty() {
                // The bytes held are after the last line break: not a line.
                self.ended = true;
                return None;
            }
            let end = available.iter().position(|&byte| byte == b'\n');
            // arch-lint: allow(no-silent-result-drop) reason="an Option, not a Result: with no line break among the bytes held, all of them are part of the line"
            let part = end.unwrap_or(available.len());
            if !too_long {
                if held.len().saturating_add(part) > self.cap {
                    too_long = true;
                    held = Vec::new();
                } else {
                    held.extend_from_slice(&available[..part]);
                }
            }
            match end {
                Some(_) => {
                    self.reader.consume(part + 1);
                    let number = self.take_number();
                    return Some(Ok(if too_long {
                        Line::TooLong { number }
                    } else {
                        Line::Whole {
                            number,
                            bytes: held,
                        }
                    }));
                }
                None => self.reader.consume(part),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};

    use super::*;

    fn whole(number: i64, bytes: &[u8]) -> Line {
        Line::Whole {
            number,
            bytes: bytes.to_vec(),
        }
    }

    fn read_all(input: &[u8], cap: usize) -> Vec<Line> {
        CompleteLines::new(input, cap)
            .collect::<io::Result<Vec<_>>>()
            .unwrap()
    }

    #[test]
    fn complete_lines_are_numbered_from_zero_without_their_line_break() {
        assert_eq!(
            read_all(b"one\ntwo\nthree\n", 100),
            vec![whole(0, b"one"), whole(1, b"two"), whole(2, b"three")]
        );
    }

    #[test]
    fn bytes_after_the_last_line_break_are_not_a_line() {
        assert_eq!(
            read_all(b"one\ntwo\nthr", 100),
            vec![whole(0, b"one"), whole(1, b"two")]
        );
        assert_eq!(read_all(b"no break at all", 100), Vec::<Line>::new());
        assert_eq!(read_all(b"", 100), Vec::<Line>::new());
    }

    #[test]
    fn the_line_that_was_cut_has_the_same_number_once_it_is_whole() {
        let cut = read_all(b"one\ntwo\nthr", 100);
        let whole_file = read_all(b"one\ntwo\nthree\n", 100);
        assert_eq!(cut, whole_file[..2]);
        assert_eq!(whole_file[2], whole(2, b"three"));
    }

    #[test]
    fn an_empty_line_is_a_line_and_a_carriage_return_stays() {
        assert_eq!(
            read_all(b"\n\r\na\r\n\n", 100),
            vec![
                whole(0, b""),
                whole(1, b"\r"),
                whole(2, b"a\r"),
                whole(3, b"")
            ]
        );
    }

    #[test]
    fn a_line_over_the_cap_is_yielded_as_too_long_and_the_next_number_is_unchanged() {
        assert_eq!(
            read_all(b"ab\nabcdefgh\ncd\n", 4),
            vec![
                whole(0, b"ab"),
                Line::TooLong { number: 1 },
                whole(2, b"cd")
            ]
        );
        // A line of exactly the cap is held.
        assert_eq!(read_all(b"abcd\n", 4), vec![whole(0, b"abcd")]);
        assert_eq!(read_all(b"abcde\n", 4), vec![Line::TooLong { number: 0 }]);
    }

    #[test]
    fn a_line_spanning_many_reads_is_the_same_as_one_read_at_once() {
        let input = b"first line\n\nsecond, and longer, line\nx\n";
        for capacity in [1, 2, 3, 7] {
            let reader = BufReader::with_capacity(capacity, Cursor::new(input.to_vec()));
            let lines = CompleteLines::new(reader, 100)
                .collect::<io::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(lines, read_all(input, 100), "capacity {capacity}");
        }
        let reader = BufReader::with_capacity(2, Cursor::new(b"ab\nabcdefgh\ncd\n".to_vec()));
        let lines = CompleteLines::new(reader, 4)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            lines,
            vec![
                whole(0, b"ab"),
                Line::TooLong { number: 1 },
                whole(2, b"cd")
            ]
        );
    }

    /// A reader that gives its bytes, then fails.
    struct Failing {
        bytes: Cursor<Vec<u8>>,
    }

    impl io::Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.bytes.read(buf)? {
                0 => Err(io::Error::other("the disk went away")),
                n => Ok(n),
            }
        }
    }

    #[test]
    fn a_failure_of_the_reader_ends_the_lines_after_the_ones_before_it() {
        let reader = BufReader::new(Failing {
            bytes: Cursor::new(b"one\ntwo\nth".to_vec()),
        });
        let mut lines = CompleteLines::new(reader, 100);
        assert_eq!(lines.next().unwrap().unwrap(), whole(0, b"one"));
        assert_eq!(lines.next().unwrap().unwrap(), whole(1, b"two"));
        assert!(lines.next().unwrap().is_err());
        assert!(lines.next().is_none());
    }
}
