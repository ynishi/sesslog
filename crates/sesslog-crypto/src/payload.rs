//! The inner payload: the header and the raw bytes of an entry in one buffer,
//! and the compression around it.
//!
//! This module writes and reads the payload layout, the header's contents, the
//! header limit and the time unit that the crate doc's "Flow" states.
//!
//! The header's JSON is a private serde type, so the domain types stay free of
//! it. Its fields, in the order they are written:
//!
//! | field | holds |
//! |---|---|
//! | `v` | the version of the header, 1 |
//! | `source` | the canonical name of the source |
//! | `raw_session_id`, `raw_stream_id` | the raw identifiers |
//! | `parent_session_id` | the raw identifier of the parent session, if any |
//! | `slot_id` | the raw slot identifier |
//! | `host_id`, `profile`, `workspace_hint` | the host, and the profile and the hint if any |
//! | `source_updated_at` | the time the source updated the entry, if it says |
//! | `source_version`, `event_time`, `observed_at` | copies of the outer fields, which bind them |
//!
//! A field that is absent is left out when written; on reading, absent and
//! `null` both mean none.
//!
//! # Flow
//!
//! ```text
//! seal:  header, copies, raw ──encode──> payload ──compress──> zstd level 3
//!
//! open:  zstd data ──decompress (limit)──> payload ──decode──> header, copies, raw
//!                                                  |
//!                           length prefix, header JSON, version, ranges checked
//! ```
//!
//! # Invariants
//!
//! - A header has at most [`MAX_HEADER_LEN`] bytes of JSON, on writing and on
//!   reading.
//! - Reading refuses what it does not know: a field that is not in the table, a
//!   version other than 1, a value outside the range of its type.
//! - Decompression reads through a limit of the length prefix, the largest
//!   header and the raw size the envelope says. The raw size is the store's to
//!   write and is not trusted to size a buffer, so the output never exceeds the
//!   limit plus one byte, whatever the compressed data holds. The decoder's
//!   window is capped as well, at a size above what level 3 writes.
//!
//! # Errors
//!
//! - [`EnvelopeError::TooLarge`] with [`PayloadPart::Header`]: the header's JSON
//!   is longer than the limit.
//! - [`EnvelopeError::Malformed`]: the payload is not one this module wrote,
//!   and the [`PayloadPart`] says where: `Length` (a prefix that is cut off, runs
//!   past the end or past the limit), `Header` (not the JSON of the table, or a
//!   value out of range), `Version`, `Compressed` (not zstd, or longer than the
//!   limit).
//! - [`EnvelopeError::Primitive`]: the compressor or the JSON writer refused;
//!   neither should with these inputs.

use std::io::Read;

use serde::{Deserialize, Serialize};
use sesslog_core::domain::{Source, SourceVersion, Timestamp};

use crate::entry::{EntryHeader, RawSessionId, RawStreamId, SlotId};
use crate::error::{EnvelopeError, PayloadPart};

/// The most bytes of header JSON a payload holds: 64 KiB.
pub(crate) const MAX_HEADER_LEN: usize = 64 * 1024;

/// The bytes of the length prefix.
const PREFIX_LEN: usize = 4;

/// The version of the header that this module writes and reads.
const VERSION: u64 = 1;

/// The zstd level of the codec.
const LEVEL: i32 = 3;

/// The largest window, as a power of two, that the decoder accepts. Level 3
/// writes a window of at most 2^21, so 2^22 leaves room and caps what a forged
/// frame can ask the decoder to allocate.
const WINDOW_LOG_MAX: u32 = 22;

/// The copies of the outer fields that the header carries.
///
/// The source, the keys and the sequence are bound by the associated data; these
/// three are not, so the header holds them and opening checks them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copies {
    /// The source version.
    pub(crate) source_version: Option<SourceVersion>,
    /// The event time.
    pub(crate) event_time: Option<Timestamp>,
    /// The time the entry was observed.
    pub(crate) observed_at: Timestamp,
}

/// What a payload holds, taken apart.
pub(crate) struct Inner {
    /// The header.
    pub(crate) header: EntryHeader,
    /// The copies of the outer fields.
    pub(crate) copies: Copies,
    /// The raw bytes.
    pub(crate) raw: Vec<u8>,
}

/// The header as JSON. Private: the field names and their order are the format.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderDto {
    v: u64,
    source: String,
    raw_session_id: String,
    raw_stream_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_session_id: Option<String>,
    slot_id: String,
    host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_time: Option<i64>,
    observed_at: i64,
}

/// The inner payload of an entry: the length prefix, the header and the raw
/// bytes.
pub(crate) fn encode(
    header: &EntryHeader,
    copies: &Copies,
    raw: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let dto = HeaderDto {
        v: VERSION,
        source: header.source.as_str().to_owned(),
        raw_session_id: header.session.as_str().to_owned(),
        raw_stream_id: header.stream.as_str().to_owned(),
        parent_session_id: header
            .parent_session
            .as_ref()
            .map(|parent| parent.as_str().to_owned()),
        slot_id: header.slot.as_str().to_owned(),
        host_id: header.host.clone(),
        profile: header.profile.clone(),
        workspace_hint: header.workspace_hint.clone(),
        source_updated_at: header.source_updated_at.map(Timestamp::unix_micros),
        source_version: copies
            .source_version
            .as_ref()
            .map(|version| version.as_str().to_owned()),
        event_time: copies.event_time.map(Timestamp::unix_micros),
        observed_at: copies.observed_at.unix_micros(),
    };
    let json = serde_json::to_vec(&dto).map_err(|_| EnvelopeError::Primitive)?;
    let too_large = EnvelopeError::TooLarge {
        what: PayloadPart::Header,
    };
    if json.len() > MAX_HEADER_LEN {
        return Err(too_large);
    }
    let prefix = u32::try_from(json.len()).map_err(|_| too_large)?;
    let mut out = Vec::with_capacity(PREFIX_LEN + json.len() + raw.len());
    out.extend_from_slice(&prefix.to_be_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(raw);
    Ok(out)
}

/// Takes an inner payload apart, checking the prefix, the header and its
/// version.
pub(crate) fn decode(bytes: &[u8]) -> Result<Inner, EnvelopeError> {
    let bad_length = EnvelopeError::Malformed {
        what: PayloadPart::Length,
    };
    let bad_header = EnvelopeError::Malformed {
        what: PayloadPart::Header,
    };

    let prefix = bytes.get(..PREFIX_LEN).ok_or(bad_length)?;
    let prefix = <[u8; PREFIX_LEN]>::try_from(prefix).map_err(|_| bad_length)?;
    let header_len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| bad_length)?;
    if header_len > MAX_HEADER_LEN {
        return Err(bad_length);
    }
    let end = PREFIX_LEN + header_len;
    let json = bytes.get(PREFIX_LEN..end).ok_or(bad_length)?;
    let raw = bytes.get(end..).ok_or(bad_length)?;

    let dto: HeaderDto = serde_json::from_slice(json).map_err(|_| bad_header)?;
    if dto.v != VERSION {
        return Err(EnvelopeError::Malformed {
            what: PayloadPart::Version,
        });
    }

    let time = |micros: i64| Timestamp::from_unix_micros(micros).map_err(|_| bad_header);
    let header = EntryHeader {
        source: dto.source.parse::<Source>().map_err(|_| bad_header)?,
        session: RawSessionId::new(dto.raw_session_id).map_err(|_| bad_header)?,
        stream: RawStreamId::new(dto.raw_stream_id).map_err(|_| bad_header)?,
        parent_session: dto
            .parent_session_id
            .map(RawSessionId::new_parent)
            .transpose()
            .map_err(|_| bad_header)?,
        slot: SlotId::new(dto.slot_id).map_err(|_| bad_header)?,
        host: dto.host_id,
        profile: dto.profile,
        workspace_hint: dto.workspace_hint,
        source_updated_at: dto.source_updated_at.map(time).transpose()?,
    };
    let copies = Copies {
        source_version: dto
            .source_version
            .map(SourceVersion::new)
            .transpose()
            .map_err(|_| bad_header)?,
        event_time: dto.event_time.map(time).transpose()?,
        observed_at: time(dto.observed_at)?,
    };
    Ok(Inner {
        header,
        copies,
        raw: raw.to_vec(),
    })
}

/// The most bytes a payload of `raw_size` raw bytes can have: the length
/// prefix, the largest header and the raw bytes.
pub(crate) fn payload_limit(raw_size: usize) -> usize {
    PREFIX_LEN
        .saturating_add(MAX_HEADER_LEN)
        .saturating_add(raw_size)
}

/// Compresses with zstd at level 3.
pub(crate) fn compress(payload: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    zstd::bulk::compress(payload, LEVEL).map_err(|_| EnvelopeError::Primitive)
}

/// Decompresses zstd data, reading at most `limit` bytes of output. Data that
/// would decompress to more is refused, having read one byte past the limit and
/// no more. A frame that declares a window larger than [`WINDOW_LOG_MAX`] is
/// refused too, so the decoder's window is capped.
pub(crate) fn decompress(compressed: &[u8], limit: usize) -> Result<Vec<u8>, EnvelopeError> {
    let malformed = EnvelopeError::Malformed {
        what: PayloadPart::Compressed,
    };
    let mut decoder = zstd::stream::read::Decoder::new(compressed).map_err(|_| malformed)?;
    decoder
        .window_log_max(WINDOW_LOG_MAX)
        .map_err(|_| malformed)?;
    let cap = u64::try_from(limit)
        .map_err(|_| malformed)?
        .saturating_add(1);
    let mut out = Vec::new();
    decoder
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|_| malformed)?;
    if out.len() > limit {
        return Err(malformed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::fixtures::{SESSION, entry, header};

    const MINIMAL: &str = r#"{"v":1,"source":"opencode","raw_session_id":"s","raw_stream_id":"m","slot_id":"l","host_id":"h","observed_at":5}"#;

    fn copies(entry: &crate::entry::RawEntry) -> Copies {
        Copies {
            source_version: entry.source_version.clone(),
            event_time: entry.event_time,
            observed_at: entry.observed_at,
        }
    }

    fn bare_header() -> EntryHeader {
        EntryHeader {
            source: Source::OpenCode,
            session: RawSessionId::new("s".to_owned()).unwrap(),
            stream: RawStreamId::new("m".to_owned()).unwrap(),
            parent_session: None,
            slot: SlotId::new("l".to_owned()).unwrap(),
            host: "h".to_owned(),
            profile: None,
            workspace_hint: None,
            source_updated_at: None,
        }
    }

    fn bare_copies() -> Copies {
        Copies {
            source_version: None,
            event_time: None,
            observed_at: Timestamp::from_unix_micros(5).unwrap(),
        }
    }

    fn frame(json: &str, raw: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(json.as_bytes());
        out.extend_from_slice(raw);
        out
    }

    fn refusal(bytes: &[u8]) -> EnvelopeError {
        decode(bytes).err().unwrap()
    }

    fn malformed(what: PayloadPart) -> EnvelopeError {
        EnvelopeError::Malformed { what }
    }

    #[test]
    fn the_payload_has_the_documented_layout() {
        let entry = entry();
        let payload = encode(&entry.header, &copies(&entry), &entry.raw).unwrap();
        let json = format!(
            concat!(
                r#"{{"v":1,"source":"claude-code","raw_session_id":"{}","raw_stream_id":"main","#,
                r#""slot_id":"line:7","host_id":"host-1","profile":"personal","#,
                r#""workspace_hint":"/work/demo/project","source_updated_at":1700000000000001,"#,
                r#""source_version":"2.0.1","event_time":1700000000123456,"#,
                r#""observed_at":1700000001654321}}"#
            ),
            SESSION
        );
        let mut expected = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
        expected.extend_from_slice(json.as_bytes());
        expected.extend_from_slice(&entry.raw);
        assert_eq!(payload, expected);
    }

    #[test]
    fn absent_optional_fields_are_left_out() {
        let payload = encode(&bare_header(), &bare_copies(), b"x").unwrap();
        assert_eq!(payload, frame(MINIMAL, b"x"));
    }

    #[test]
    fn a_payload_round_trips_with_every_optional_field_present() {
        let mut full = header();
        full.parent_session = Some(RawSessionId::new_parent("parent".to_owned()).unwrap());
        let entry = entry();
        let inner = decode(&encode(&full, &copies(&entry), &entry.raw).unwrap()).unwrap();
        assert_eq!(inner.header, full);
        assert_eq!(inner.copies, copies(&entry));
        assert_eq!(inner.raw, entry.raw);
    }

    #[test]
    fn a_payload_round_trips_with_every_optional_field_absent() {
        let inner = decode(&encode(&bare_header(), &bare_copies(), b"").unwrap()).unwrap();
        assert_eq!(inner.header, bare_header());
        assert_eq!(inner.copies, bare_copies());
        assert!(inner.raw.is_empty());
    }

    #[test]
    fn raw_bytes_that_are_not_utf_8_are_carried_as_they_are() {
        let raw = [0xff, 0xfe, 0x00, 0x80, b'{', 0xc3];
        let inner = decode(&encode(&bare_header(), &bare_copies(), &raw).unwrap()).unwrap();
        assert_eq!(inner.raw, raw);
    }

    #[test]
    fn null_and_absent_optional_fields_read_the_same() {
        let nulls = MINIMAL.replace(
            r#""observed_at":5"#,
            r#""observed_at":5,"profile":null,"event_time":null,"parent_session_id":null"#,
        );
        let inner = decode(&frame(&nulls, b"")).unwrap();
        assert_eq!(inner.header, bare_header());
        assert_eq!(inner.copies, bare_copies());
    }

    #[test]
    fn an_input_shorter_than_the_prefix_is_refused() {
        for len in 0..PREFIX_LEN {
            assert_eq!(refusal(&vec![0_u8; len]), malformed(PayloadPart::Length));
        }
    }

    #[test]
    fn a_header_length_that_runs_past_the_end_is_refused() {
        let mut bytes = frame(MINIMAL, b"");
        bytes.pop();
        assert_eq!(refusal(&bytes), malformed(PayloadPart::Length));
    }

    #[test]
    fn a_header_length_over_the_limit_is_refused() {
        let over = u32::try_from(MAX_HEADER_LEN + 1).unwrap();
        let mut bytes = over.to_be_bytes().to_vec();
        bytes.resize(PREFIX_LEN + MAX_HEADER_LEN + 1, b' ');
        assert_eq!(refusal(&bytes), malformed(PayloadPart::Length));
        assert_eq!(
            refusal(&u32::MAX.to_be_bytes()),
            malformed(PayloadPart::Length)
        );
    }

    #[test]
    fn a_header_over_the_limit_is_refused_on_writing() {
        let mut long = bare_header();
        long.host = "a".repeat(MAX_HEADER_LEN);
        assert_eq!(
            encode(&long, &bare_copies(), b""),
            Err(EnvelopeError::TooLarge {
                what: PayloadPart::Header,
            })
        );
    }

    #[test]
    fn a_header_at_the_limit_is_accepted() {
        let mut probe = bare_header();
        probe.host = String::new();
        let base = encode(&probe, &bare_copies(), b"").unwrap().len() - PREFIX_LEN;
        let mut exact = bare_header();
        exact.host = "a".repeat(MAX_HEADER_LEN - base);
        let payload = encode(&exact, &bare_copies(), b"").unwrap();
        assert_eq!(payload.len(), PREFIX_LEN + MAX_HEADER_LEN);
        assert_eq!(decode(&payload).unwrap().header, exact);
    }

    #[test]
    fn a_header_that_is_not_json_is_refused() {
        assert_eq!(
            refusal(&frame("not json", b"")),
            malformed(PayloadPart::Header)
        );
        assert_eq!(refusal(&frame("", b"")), malformed(PayloadPart::Header));
        assert_eq!(
            refusal(&frame(&MINIMAL.replace("\"v\":1,", ""), b"")),
            malformed(PayloadPart::Header),
            "a required field is missing"
        );
    }

    #[test]
    fn an_unknown_field_is_refused() {
        let unknown = MINIMAL.replace('}', r#","extra":1}"#);
        assert_eq!(
            refusal(&frame(&unknown, b"")),
            malformed(PayloadPart::Header)
        );
    }

    #[test]
    fn another_version_is_refused() {
        let other = MINIMAL.replace(r#""v":1"#, r#""v":2"#);
        assert_eq!(
            refusal(&frame(&other, b"")),
            malformed(PayloadPart::Version)
        );
    }

    #[test]
    fn a_value_out_of_range_is_refused() {
        for changed in [
            MINIMAL.replace(r#""observed_at":5"#, r#""observed_at":9223372036854775807"#),
            MINIMAL.replace(r#""raw_session_id":"s""#, r#""raw_session_id":"""#),
            MINIMAL.replace(r#""slot_id":"l""#, r#""slot_id":"a\u0000b""#),
            MINIMAL.replace(r#""source":"opencode""#, r#""source":"gemini""#),
            MINIMAL.replace(
                r#""observed_at":5"#,
                r#""observed_at":5,"source_version":"""#,
            ),
            MINIMAL.replace(
                r#""observed_at":5"#,
                r#""observed_at":5,"source_updated_at":-9223372036854775808"#,
            ),
        ] {
            assert_eq!(
                refusal(&frame(&changed, b"")),
                malformed(PayloadPart::Header),
                "{changed}"
            );
        }
    }

    #[test]
    fn compression_round_trips() {
        let data: Vec<u8> = (0..20_000_u32)
            .flat_map(|n| (n % 251).to_be_bytes())
            .collect();
        let compressed = compress(&data).unwrap();
        assert!(compressed.len() < data.len());
        assert_eq!(decompress(&compressed, data.len()).unwrap(), data);
        assert_eq!(decompress(&compressed, data.len() + 1000).unwrap(), data);
    }

    #[test]
    fn decompression_past_the_limit_is_refused() {
        let data = vec![7_u8; 10_000];
        let compressed = compress(&data).unwrap();
        assert_eq!(
            decompress(&compressed, data.len() - 1),
            Err(malformed(PayloadPart::Compressed))
        );
        assert_eq!(
            decompress(&compressed, 0),
            Err(malformed(PayloadPart::Compressed))
        );
    }

    #[test]
    fn a_compression_bomb_is_refused_at_the_limit() {
        let bomb = compress(&vec![0_u8; 8_000_000]).unwrap();
        assert!(bomb.len() < 10_000);
        assert_eq!(
            decompress(&bomb, 1000),
            Err(malformed(PayloadPart::Compressed))
        );
    }

    #[test]
    fn a_frame_that_declares_a_window_past_the_cap_is_refused() {
        use std::io::Write as _;
        // No pledged size, so the frame keeps the window it was given.
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), LEVEL).unwrap();
        encoder.window_log(WINDOW_LOG_MAX + 1).unwrap();
        encoder.write_all(&[7_u8; 1000]).unwrap();
        let frame = encoder.finish().unwrap();
        assert_eq!(
            decompress(&frame, 1_000_000),
            Err(malformed(PayloadPart::Compressed))
        );
    }

    #[test]
    fn data_that_is_not_zstd_is_refused() {
        assert_eq!(
            decompress(b"this is not zstd data", 1000),
            Err(malformed(PayloadPart::Compressed))
        );
    }

    #[test]
    fn the_limit_adds_the_prefix_and_the_largest_header_to_the_raw_size() {
        assert_eq!(payload_limit(0), PREFIX_LEN + MAX_HEADER_LEN);
        assert_eq!(payload_limit(10), PREFIX_LEN + MAX_HEADER_LEN + 10);
        assert_eq!(payload_limit(usize::MAX), usize::MAX);
    }
}
