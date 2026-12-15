//! The raw entry: the bytes of a harness's log line as it wrote them.

use std::borrow::Cow;
use std::fmt;

use super::error::DomainError;
use super::sequence::RawSize;

/// The raw bytes of an entry, as the harness wrote them.
///
/// Nothing here parses, re-encodes or trims them: a store keeps them and a
/// reader gets them back byte for byte. They are usually UTF-8 text (a JSON
/// line), and [`Raw::as_text`] says whether they are. The one rule is that the
/// length fits a [`RawSize`], so the size an entry reports is always a number
/// the stored form holds.
///
/// The `Debug` form shows the length only, so a log line or a failed assertion
/// does not carry a session's content.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Raw {
    bytes: Vec<u8>,
    size: RawSize,
}

impl Raw {
    /// The one place bytes become a raw entry. A length above [`RawSize`]'s
    /// range is refused with [`DomainError::TooLarge`], which keeps the length
    /// as it was.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DomainError> {
        let size = RawSize::try_from(bytes.len())?;
        Ok(Self { bytes, size })
    }

    /// The bytes, borrowed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes as text, when they are valid UTF-8, and `None` when they are
    /// not. A caller that stores or sends the entry as text uses this to tell
    /// the two cases apart.
    pub fn as_text(&self) -> Option<&str> {
        // arch-lint: allow(no-silent-result-drop) reason="bytes that are not UTF-8 are not text: None says so, and the caller reads them as bytes"
        std::str::from_utf8(&self.bytes).ok()
    }

    /// The text a search reads: the bytes read as UTF-8 with each invalid
    /// sequence replaced by U+FFFD ([`String::from_utf8_lossy`]), and then
    /// every NUL character removed. It is the one statement of what "the raw
    /// text" of an entry is; it borrows the bytes when they are valid UTF-8
    /// without a NUL.
    pub fn search_text(&self) -> Cow<'_, str> {
        let lossy = String::from_utf8_lossy(&self.bytes);
        if lossy.contains('\0') {
            Cow::Owned(lossy.replace('\0', ""))
        } else {
            lossy
        }
    }

    /// The bytes, taken, for a caller that stores or sends them without a
    /// copy.
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The length as the size the stored form holds.
    pub fn size(&self) -> RawSize {
        self.size
    }
}

impl fmt::Debug for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Raw({} bytes)", self.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_keeps_its_bytes_and_says_whether_they_are_text() {
        let text = Raw::new("{\"a\":\"日本\"}".as_bytes().to_vec()).unwrap();
        assert_eq!(text.as_text(), Some("{\"a\":\"日本\"}"));
        assert_eq!(text.len(), 14);
        assert!(!text.is_empty());
        assert_eq!(text.size(), RawSize::try_from(14_i64).unwrap());
        assert_eq!(text.search_text(), "{\"a\":\"日本\"}");
        assert_eq!(text.as_bytes().len(), 14);
        assert_eq!(text.into_vec().len(), 14);

        let binary = Raw::new(vec![b'a', 0xFF, 0x00, b'b']).unwrap();
        assert_eq!(binary.as_text(), None);
        assert_eq!(binary.search_text(), "a\u{FFFD}b");
        let nul = Raw::new(b"a\0b\0".to_vec()).unwrap();
        assert_eq!(nul.search_text(), "ab");
        assert!(matches!(
            Raw::new(b"plain".to_vec()).unwrap().search_text(),
            Cow::Borrowed("plain")
        ));
        assert_eq!(binary.as_bytes(), [b'a', 0xFF, 0x00, b'b']);
    }

    #[test]
    fn raw_may_be_empty_and_may_hold_a_nul_in_valid_text() {
        let empty = Raw::new(Vec::new()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.as_text(), Some(""));
        let nul = Raw::new(b"a\0b".to_vec()).unwrap();
        assert_eq!(nul.as_text(), Some("a\0b"));
    }

    #[test]
    fn debug_shows_the_length_only() {
        let raw = Raw::new(b"secret content".to_vec()).unwrap();
        assert_eq!(format!("{raw:?}"), "Raw(14 bytes)");
        assert_eq!(format!("{raw:#?}"), "Raw(14 bytes)");
    }
}
