//! The one place binary fields are written and read as text: base64url without
//! padding (RFC 4648, section 5).
//!
//! The one engine of the format is named here, so a byte string has one text
//! and a text has one byte string. What the decoder refuses is stated in the
//! Format section of the module doc of `stream`; this module is where the
//! engine is configured to refuse it.

use std::fmt;

use base64::Engine as _;
use base64::display::Base64Display;
use base64::engine::general_purpose::{GeneralPurpose, URL_SAFE_NO_PAD};

use super::FieldError;

/// The engine: the URL-safe alphabet, no padding written, none accepted, and
/// trailing bits that are not zero refused.
static ENGINE: GeneralPurpose = URL_SAFE_NO_PAD;

/// The text of `bytes`.
pub(super) fn encode(bytes: &[u8]) -> String {
    ENGINE.encode(bytes)
}

/// The text of `bytes` as a value that writes itself, so a large field is
/// written to its destination in pieces and no copy of its text is built.
pub(super) fn display(bytes: &[u8]) -> impl fmt::Display {
    Base64Display::new(bytes, &ENGINE)
}

/// The bytes of `text`, or [`FieldError::Base64`] when `text` is not the one
/// text of some byte string.
pub(super) fn decode(text: &str) -> Result<Vec<u8>, FieldError> {
    ENGINE.decode(text).map_err(|_| FieldError::Base64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors of RFC 4648, section 10, in the URL-safe alphabet without
    /// padding.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn rfc_vectors_encode_and_decode() {
        for (plain, text) in VECTORS {
            assert_eq!(encode(plain.as_bytes()), text);
            assert_eq!(display(plain.as_bytes()).to_string(), text);
            assert_eq!(decode(text), Ok(plain.as_bytes().to_vec()));
        }
    }

    #[test]
    fn the_url_safe_characters_replace_plus_and_slash() {
        assert_eq!(encode(&[0xFB, 0xFF]), "-_8");
        assert_eq!(encode(&[0xFF, 0xFF, 0xFF]), "____");
        assert_eq!(decode("-_8"), Ok(vec![0xFB, 0xFF]));
        assert_eq!(decode("____"), Ok(vec![0xFF, 0xFF, 0xFF]));
    }

    #[test]
    fn padding_is_refused() {
        for text in ["Zg==", "Zm8=", "Zm9v=", "Zg="] {
            assert_eq!(decode(text), Err(FieldError::Base64), "{text:?}");
        }
    }

    #[test]
    fn trailing_bits_that_are_not_zero_are_refused() {
        // `Zg` is `f`; `Zh` carries the same byte and a set bit after it.
        assert_eq!(decode("Zg"), Ok(vec![b'f']));
        for text in ["Zh", "Zm9", "Zm9vYh"] {
            assert_eq!(decode(text), Err(FieldError::Base64), "{text:?}");
        }
    }

    #[test]
    fn the_standard_alphabet_is_refused() {
        for text in ["+", "/", "Zm+v", "Zm/v", "+/8"] {
            assert_eq!(decode(text), Err(FieldError::Base64), "{text:?}");
        }
    }

    #[test]
    fn a_length_no_encoding_has_is_refused() {
        for text in ["Z", "Zm9vY", "Zm9vYmFyZ"] {
            assert_eq!(decode(text), Err(FieldError::Base64), "{text:?}");
        }
    }

    #[test]
    fn whitespace_and_other_characters_are_refused() {
        for text in [
            " Zm9v",
            "Zm9v ",
            "Zm 9v",
            "Zm9v\n",
            "Zm9v\r\n",
            "Zm9v\u{e9}",
            "*",
        ] {
            assert_eq!(decode(text), Err(FieldError::Base64), "{text:?}");
        }
    }
}
