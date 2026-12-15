//! Text labels: the host, the profile, the session, the stream, the slot and the
//! workspace hint, each a type of its own.
//!
//! A label is what an entry says in words about where it came from. The rule is
//! one for all of them and is written once, in [`check_label`]: the text is not
//! empty, holds no NUL character and is at most [`LABEL_MAX_LEN`] bytes (the
//! workspace hint, a path, [`WorkspaceHint::MAX_LEN`]). A text in Rust is valid
//! UTF-8 already, so that is not checked again. The entry identifier joins the
//! session, the stream and the slot with a NUL byte, which is why none of them
//! may hold one: two different triples would otherwise hash to the same input.

use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha256};

use super::error::{DomainError, ValueKind};

/// The most bytes of a label: 512. The workspace hint has more.
pub const LABEL_MAX_LEN: usize = 512;

/// The most bytes of a workspace hint: 4096.
const HINT_MAX_LEN: usize = 4096;

/// The one statement of the label rule: not empty, at most `max` bytes, no NUL
/// character. The refusals are [`DomainError::Empty`], [`DomainError::TooLong`]
/// and [`DomainError::ContainsNul`], in that order.
pub(crate) fn check_label(what: ValueKind, text: &str, max: usize) -> Result<(), DomainError> {
    if text.is_empty() {
        return Err(DomainError::Empty { what });
    }
    if text.len() > max {
        return Err(DomainError::TooLong {
            what,
            len: text.len(),
            max,
        });
    }
    match text.find('\0') {
        Some(offset) => Err(DomainError::ContainsNul { what, offset }),
        None => Ok(()),
    }
}

/// Makes a label type, so the rule and the API that carries it are written
/// once.
macro_rules! text_label {
    ($(#[$meta:meta])* $name:ident, $kind:ident, $max:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// The most bytes this label holds.
            pub const MAX_LEN: usize = $max;

            /// The one place a text becomes this label. An empty text, one
            /// with a NUL character or one over [`Self::MAX_LEN`] bytes is
            /// refused with [`DomainError::Empty`], [`DomainError::ContainsNul`]
            /// or [`DomainError::TooLong`].
            pub fn new(text: impl Into<String>) -> Result<Self, DomainError> {
                let text = text.into();
                check_label(ValueKind::$kind, &text, Self::MAX_LEN)?;
                Ok(Self(text))
            }

            /// The text, as it was given.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Takes the text out, for a caller that stores or sends it
            /// without a copy.
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = DomainError;

            /// The same check as [`Self::new`].
            fn try_from(text: String) -> Result<Self, DomainError> {
                Self::new(text)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            /// The same check as [`Self::new`].
            fn from_str(text: &str) -> Result<Self, DomainError> {
                Self::new(text)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

/// The label of text a harness wrote that may be longer than a label holds:
/// the text itself within `max` bytes, and above that `sha256:` and the
/// lower-case hex SHA-256 of its bytes. Empty text and text with a NUL
/// character are refused as [`check_label`] refuses them.
fn harness_label(what: ValueKind, text: &str, max: usize) -> Result<String, DomainError> {
    if text.len() <= max {
        check_label(what, text, max)?;
        return Ok(text.to_owned());
    }
    if let Some(offset) = text.find('\0') {
        return Err(DomainError::ContainsNul { what, offset });
    }
    let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    let mut label = String::from("sha256:");
    for byte in digest {
        label.push_str(&format!("{byte:02x}"));
    }
    Ok(label)
}

/// Adds `from_harness` to a label type that names what a harness wrote.
macro_rules! harness_named {
    ($name:ident, $kind:ident) => {
        impl $name {
            /// A label for what a harness wrote. Text within [`Self::MAX_LEN`]
            /// bytes is taken as it is. Longer text is labelled `sha256:` and
            /// the lower-case hex SHA-256 of its bytes, so two different long
            /// texts get two labels and the same text always gets the same
            /// one. Empty text and text with a NUL character are refused as
            /// [`Self::new`] refuses them.
            pub fn from_harness(text: &str) -> Result<Self, DomainError> {
                harness_label(ValueKind::$kind, text, Self::MAX_LEN).map(Self)
            }
        }
    };
}

harness_named!(SessionId, SessionId);
harness_named!(StreamId, StreamId);
harness_named!(SlotId, SlotId);

text_label! {
    /// The machine an entry was read on.
    Host, Host, LABEL_MAX_LEN
}

text_label! {
    /// The account or profile of the harness an entry was read under.
    Profile, Profile, LABEL_MAX_LEN
}

text_label! {
    /// What the harness calls a session, as it wrote it.
    ///
    /// Two harnesses may write the same text, so a session is told apart by its
    /// [`Source`](crate::domain::Source) as well.
    SessionId, SessionId, LABEL_MAX_LEN
}

text_label! {
    /// A stream within a session, as the harness wrote it: the main thread of a
    /// session, or a side stream of it.
    StreamId, StreamId, LABEL_MAX_LEN
}

text_label! {
    /// A slot within a stream, as the harness wrote it: the position that a
    /// later revision of an entry takes the place of.
    SlotId, SlotId, LABEL_MAX_LEN
}

text_label! {
    /// A hint at the workspace a session ran in, usually a path.
    WorkspaceHint, WorkspaceHint, HINT_MAX_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_keeps_its_text() {
        for text in [
            "host-1",
            "line:7\n\u{1}é",
            "日本語の名前",
            " spaces ",
            "\u{1F600}",
        ] {
            let host = Host::new(text).unwrap();
            assert_eq!(host.as_str(), text);
            assert_eq!(host.to_string(), text);
            assert_eq!(host.as_ref(), text);
            assert_eq!(text.parse::<Host>(), Ok(host.clone()));
            assert_eq!(Host::try_from(text.to_owned()), Ok(host.clone()));
            assert_eq!(host.into_string(), text);
        }
    }

    #[test]
    fn an_empty_label_is_refused_per_kind() {
        assert_eq!(
            Host::new(""),
            Err(DomainError::Empty {
                what: ValueKind::Host
            })
        );
        assert_eq!(
            Profile::new(""),
            Err(DomainError::Empty {
                what: ValueKind::Profile
            })
        );
        assert_eq!(
            SessionId::new(""),
            Err(DomainError::Empty {
                what: ValueKind::SessionId
            })
        );
        assert_eq!(
            StreamId::new(""),
            Err(DomainError::Empty {
                what: ValueKind::StreamId
            })
        );
        assert_eq!(
            SlotId::new(""),
            Err(DomainError::Empty {
                what: ValueKind::SlotId
            })
        );
        assert_eq!(
            WorkspaceHint::new(""),
            Err(DomainError::Empty {
                what: ValueKind::WorkspaceHint
            })
        );
    }

    #[test]
    fn a_label_with_a_nul_character_is_refused_with_its_offset() {
        assert_eq!(
            SessionId::new("a\0b"),
            Err(DomainError::ContainsNul {
                what: ValueKind::SessionId,
                offset: 1,
            })
        );
        assert_eq!(
            SlotId::new("\0"),
            Err(DomainError::ContainsNul {
                what: ValueKind::SlotId,
                offset: 0,
            })
        );
        assert_eq!(
            WorkspaceHint::new("/work\0"),
            Err(DomainError::ContainsNul {
                what: ValueKind::WorkspaceHint,
                offset: 5,
            })
        );
    }

    #[test]
    fn a_label_is_at_most_512_bytes_and_a_hint_at_most_4096() {
        assert!(Host::new("h".repeat(512)).is_ok());
        assert_eq!(
            Host::new("h".repeat(513)),
            Err(DomainError::TooLong {
                what: ValueKind::Host,
                len: 513,
                max: 512,
            })
        );
        // The cap counts bytes, not characters: 171 three-byte characters are
        // 513 bytes.
        assert_eq!(
            StreamId::new("あ".repeat(171)),
            Err(DomainError::TooLong {
                what: ValueKind::StreamId,
                len: 513,
                max: 512,
            })
        );
        assert!(StreamId::new("あ".repeat(170)).is_ok());
        assert!(WorkspaceHint::new("p".repeat(4096)).is_ok());
        assert_eq!(
            WorkspaceHint::new("p".repeat(4097)),
            Err(DomainError::TooLong {
                what: ValueKind::WorkspaceHint,
                len: 4097,
                max: 4096,
            })
        );
        assert_eq!(Host::MAX_LEN, LABEL_MAX_LEN);
        assert_eq!(WorkspaceHint::MAX_LEN, 4096);
    }

    #[test]
    fn a_harness_label_is_the_text_or_the_hash_of_a_long_one() {
        let long = "abc".repeat(171);
        assert_eq!(SessionId::from_harness("short").unwrap().as_str(), "short");
        assert_eq!(
            SessionId::from_harness(&"x".repeat(512)).unwrap().as_str(),
            "x".repeat(512)
        );
        let hashed = SlotId::from_harness(&long).unwrap();
        assert_eq!(hashed.as_str().len(), 71);
        assert!(hashed.as_str().starts_with("sha256:"));
        assert_eq!(hashed, SlotId::from_harness(&long).unwrap());
        assert_ne!(
            hashed,
            SlotId::from_harness(&format!("{long}d")).unwrap(),
            "another long text, another label"
        );
        // The sum of 513 letters `a`, as `sha256sum` reads them.
        assert_eq!(
            SessionId::from_harness(&"a".repeat(513)).unwrap().as_str(),
            "sha256:02425c0f5b0dabf3d2b9115f3f7723a02ad8bcfb1534a0d231614fd42b8188f6"
        );
        // The limit counts bytes: 300 two-byte characters are 600.
        let accents = StreamId::from_harness(&"é".repeat(300)).unwrap();
        assert!(accents.as_str().starts_with("sha256:"));
    }

    #[test]
    fn a_harness_label_refuses_empty_text_and_a_nul_character() {
        assert_eq!(
            StreamId::from_harness(""),
            Err(DomainError::Empty {
                what: ValueKind::StreamId
            })
        );
        assert_eq!(
            SessionId::from_harness("a\0b"),
            Err(DomainError::ContainsNul {
                what: ValueKind::SessionId,
                offset: 1,
            })
        );
        let long_with_nul = format!("{}\0", "x".repeat(600));
        assert_eq!(
            SlotId::from_harness(&long_with_nul),
            Err(DomainError::ContainsNul {
                what: ValueKind::SlotId,
                offset: 600,
            })
        );
    }

    #[test]
    fn labels_order_by_their_bytes() {
        let a = StreamId::new("a").unwrap();
        let b = StreamId::new("b").unwrap();
        let ab = StreamId::new("ab").unwrap();
        assert!(a < ab && ab < b);
        // A character above U+007F sorts after every ASCII one.
        assert!(StreamId::new("z").unwrap() < StreamId::new("é").unwrap());
    }
}
