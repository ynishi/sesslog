//! The errors of the stream format. The module doc of [`super`] says what each
//! one means and how to fix it.

use std::io;

use crate::domain::DomainError;

/// The JSON of a line was refused: it is not UTF-8, not one JSON object, or not
/// of the expected shape (a missing, unknown or duplicate key, a value of the
/// wrong JSON type, an escaped string where the format allows none).
///
/// It wraps the JSON library's error and shows its message, so that the public
/// API of the core does not carry the type of a library outside it.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct JsonError(serde_json::Error);

impl JsonError {
    /// Wraps the library's error. Not public: no caller outside the format has
    /// one to wrap.
    pub(super) fn new(error: serde_json::Error) -> Self {
        Self(error)
    }
}

/// A value of a header or a record breaks the rule of its field.
///
/// The variants say which rule; [`StreamError::Field`] says which field and
/// which line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FieldError {
    /// The text is not canonical unpadded base64url; the
    /// [format](super#format) says what that refuses.
    #[error("not canonical unpadded base64url")]
    Base64,
    /// The text is not a time in the one form of the [format](super#format), or
    /// names a date or a time that does not exist.
    #[error(
        "not a time in the form YYYY-MM-DDTHH:MM:SS.ffffffZ, or a date or time that does not exist"
    )]
    Time,
    /// The domain refused the value: a wrong length, an unknown code or name,
    /// an empty or over-long label, an out-of-range number.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// The raw bytes of a record are not carried in the one form the
    /// [format](super#format) has for them: both `raw` and `raw_b64`, neither,
    /// or `raw_b64` for bytes that are valid UTF-8.
    #[error("the raw bytes are not carried in exactly one of the forms raw and raw_b64")]
    RawForm,
    /// The `entry_id` of a record is not the identifier of the entry the
    /// record holds. The record was changed after the identifier was made, or
    /// was written by something that does not keep the format.
    #[error("the entry identifier is not that of the entry the record holds")]
    EntryIdMismatch,
}

/// Why reading or writing a stream failed.
///
/// A line number counts from 1 and is the number of the line in the stream, the
/// header being line 1.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StreamError {
    /// Reading or writing failed.
    #[error("reading or writing the stream failed: {0}")]
    Io(#[from] io::Error),
    /// An earlier call of this reader or writer failed, so it is not used
    /// again.
    #[error("an earlier call failed, so this reader or writer is not used again")]
    Failed,
    /// The input starts with a UTF-8 byte order mark.
    #[error("the input starts with a byte order mark")]
    Bom,
    /// A line is longer than the line limit: the line it is, when reading, and
    /// the line a record would have been, when writing.
    #[error("line {line} is longer than the line limit")]
    LineTooLong {
        /// The line number.
        line: u64,
    },
    /// A line is empty.
    #[error("line {line} is blank")]
    BlankLine {
        /// The line number.
        line: u64,
    },
    /// A line has a carriage return in it, as the end of a `\r\n` line.
    #[error("line {line} has a carriage return")]
    CarriageReturn {
        /// The line number.
        line: u64,
    },
    /// The first line has no `sesslog_stream` key, so it is not a header.
    #[error("the first line is not a stream header")]
    NotHeader,
    /// A line is not UTF-8, not one JSON object, or not of the expected shape.
    #[error("line {line} is not a JSON object of the expected shape: {source}")]
    Json {
        /// The line number.
        line: u64,
        /// What the JSON reader found.
        source: JsonError,
    },
    /// The header or the footer names a format version this reader does not
    /// know.
    #[error("the stream names the format version {found}, which this reader does not know")]
    UnknownVersion {
        /// The version the stream names.
        found: u64,
    },
    /// A value of the header or of a record breaks the rule of its field.
    #[error("line {line}: field {field} is refused: {cause}")]
    Field {
        /// The line number.
        line: u64,
        /// The key of the field, as it is written in the stream.
        field: &'static str,
        /// Which rule the value breaks.
        cause: FieldError,
    },
    /// A record has no stored values: an ingest key is absent or `null`, in a
    /// stream read with [`StreamReader::next_stored`](super::StreamReader::next_stored).
    #[error("line {line}: field {field} is absent or null, so the record is not a stored entry")]
    NotStored {
        /// The line number.
        line: u64,
        /// The key of the ingest field that is missing.
        field: &'static str,
    },
    /// The input ended before the footer, or the footer has no final line
    /// feed.
    #[error("the stream was cut short after {records} records")]
    CutShort {
        /// The records read before the input ended.
        records: u64,
    },
    /// The footer's count is not the number of records read.
    #[error("the footer declares {declared} records but {read} were read")]
    CountMismatch {
        /// The count the footer gives.
        declared: u64,
        /// The records read.
        read: u64,
    },
    /// A line follows the footer.
    #[error("line {line} follows the footer")]
    AfterFooter {
        /// The line number.
        line: u64,
    },
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::domain::ValueKind;

    use super::*;

    fn json_error() -> JsonError {
        JsonError::new(serde_json::from_str::<u8>("x").unwrap_err())
    }

    #[test]
    fn every_stream_error_has_its_own_message() {
        let errors = [
            StreamError::Io(io::Error::other("disk")),
            StreamError::Failed,
            StreamError::Bom,
            StreamError::LineTooLong { line: 7 },
            StreamError::BlankLine { line: 7 },
            StreamError::CarriageReturn { line: 7 },
            StreamError::NotHeader,
            StreamError::Json {
                line: 7,
                source: json_error(),
            },
            StreamError::UnknownVersion { found: 2 },
            StreamError::Field {
                line: 7,
                field: "seq",
                cause: FieldError::Base64,
            },
            StreamError::NotStored {
                line: 7,
                field: "ingest_seq",
            },
            StreamError::CutShort { records: 3 },
            StreamError::CountMismatch {
                declared: 4,
                read: 3,
            },
            StreamError::AfterFooter { line: 7 },
        ];
        let messages: HashSet<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), errors.len(), "{messages:?}");
        assert!(messages.iter().all(|message| !message.is_empty()));
    }

    #[test]
    fn a_message_names_what_it_carries() {
        assert!(
            StreamError::LineTooLong { line: 7 }
                .to_string()
                .contains('7')
        );
        assert!(
            StreamError::UnknownVersion { found: 2 }
                .to_string()
                .contains('2')
        );
        let field = StreamError::Field {
            line: 7,
            field: "observed_at",
            cause: FieldError::Time,
        }
        .to_string();
        assert!(
            field.contains("observed_at") && field.contains('7'),
            "{field}"
        );
        let not_stored = StreamError::NotStored {
            line: 7,
            field: "ingested_at",
        }
        .to_string();
        assert!(
            not_stored.contains("ingested_at") && not_stored.contains('7'),
            "{not_stored}"
        );
        let mismatch = StreamError::CountMismatch {
            declared: 41,
            read: 39,
        }
        .to_string();
        assert!(
            mismatch.contains("41") && mismatch.contains("39"),
            "{mismatch}"
        );
    }

    #[test]
    fn every_field_error_has_its_own_message() {
        let errors = [
            FieldError::Base64,
            FieldError::Time,
            FieldError::Domain(DomainError::Empty {
                what: ValueKind::SourceVersion,
            }),
            FieldError::RawForm,
            FieldError::EntryIdMismatch,
        ];
        let messages: HashSet<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), errors.len(), "{messages:?}");
        assert!(messages.iter().all(|message| !message.is_empty()));
    }

    #[test]
    fn a_domain_error_converts_into_a_field_error() {
        let domain = DomainError::Empty {
            what: ValueKind::SourceVersion,
        };
        assert_eq!(FieldError::from(domain.clone()), FieldError::Domain(domain));
    }

    #[test]
    fn a_json_error_shows_the_library_message() {
        let inner = serde_json::from_str::<u8>("x").unwrap_err();
        assert_eq!(JsonError::new(inner).to_string(), json_error().to_string());
    }
}
