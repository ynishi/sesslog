//! Where an entry came from: the harness, and the version it wrote.

use std::fmt;
use std::str::FromStr;

use super::error::{DomainError, ValueKind};
use super::text::{LABEL_MAX_LEN, check_label};

/// The harness an entry came from.
///
/// A closed set, so that a name no one reads cannot be stored and a reader
/// can match on every source. The canonical name of each is [`Source::as_str`]:
/// it is what is stored, hashed into the entry identifier and written in the
/// stream format, and [`FromStr`] reads it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// Claude Code.
    ClaudeCode,
    /// Antigravity CLI.
    AntigravityCli,
    /// OpenCode.
    OpenCode,
}

impl Source {
    /// Every source, the list that names and parsing are looked up in, so a
    /// name is written once.
    pub const ALL: [Source; 3] = [Self::ClaudeCode, Self::AntigravityCli, Self::OpenCode];

    /// The canonical name, which is part of what is stored and hashed into the
    /// entry identifier and so never changes for a source.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::AntigravityCli => "antigravity-cli",
            Self::OpenCode => "opencode",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Source {
    type Err = DomainError;

    /// The one place a text becomes a source. The match is exact, case
    /// included, so a source has one spelling; any other text is refused with
    /// [`DomainError::UnknownName`].
    fn from_str(name: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|source| source.as_str() == name)
            .ok_or_else(|| DomainError::UnknownName {
                what: ValueKind::Source,
                name: name.to_owned(),
            })
    }
}

/// The version string a harness wrote, kept as written.
///
/// The rule is the one of a text label: not empty, no NUL character and at
/// most [`SourceVersion::MAX_LEN`] bytes. An empty version means there is no
/// version, and that is said by `None` in an `Option<SourceVersion>`, never by
/// an empty value. Two entries decide that the same way, by the two
/// constructors: [`SourceVersion::from_harness`] for a collector that reads a
/// harness, [`SourceVersion::new`] for a reader of a stored record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceVersion(String);

impl SourceVersion {
    /// The most bytes a version holds: 512.
    pub const MAX_LEN: usize = LABEL_MAX_LEN;

    /// Wraps a version read from a record that was stored or sent. An empty
    /// text there is a broken record, since "no version" is a field that is
    /// absent, so it is refused with [`DomainError::Empty`]; a NUL character
    /// and a text over [`SourceVersion::MAX_LEN`] bytes are refused with
    /// [`DomainError::ContainsNul`] and [`DomainError::TooLong`].
    pub fn new(version: impl Into<String>) -> Result<Self, DomainError> {
        let version = version.into();
        check_label(ValueKind::SourceVersion, &version, Self::MAX_LEN)?;
        Ok(Self(version))
    }

    /// Wraps a version a harness wrote, for a collector. A harness may write an
    /// empty version, which means the same as none, so this returns `None`
    /// there and a collector need not tell the two apart. A version that is
    /// over-long or holds a NUL character is no version a record can carry, and
    /// is `None` too.
    pub fn from_harness(version: &str) -> Option<Self> {
        // arch-lint: allow(no-silent-result-drop) reason="a version that is empty, over-long or holds a NUL is taken as none, by design; the doc says so"
        Self::new(version).ok()
    }

    /// The version as written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_names_round_trip() {
        for (source, name) in [
            (Source::ClaudeCode, "claude-code"),
            (Source::AntigravityCli, "antigravity-cli"),
            (Source::OpenCode, "opencode"),
        ] {
            assert_eq!(source.as_str(), name);
            assert_eq!(source.to_string(), name);
            assert_eq!(name.parse::<Source>(), Ok(source));
        }
    }

    #[test]
    fn source_refuses_unknown_names() {
        for name in ["gemini", "Claude-Code", ""] {
            assert_eq!(
                name.parse::<Source>(),
                Err(DomainError::UnknownName {
                    what: ValueKind::Source,
                    name: name.to_owned(),
                })
            );
        }
    }

    #[test]
    fn source_version_new_refuses_empty() {
        assert_eq!(
            SourceVersion::new(""),
            Err(DomainError::Empty {
                what: ValueKind::SourceVersion,
            })
        );
        assert_eq!(SourceVersion::new("1.0").unwrap().as_str(), "1.0");
    }

    #[test]
    fn source_version_refuses_a_nul_character_and_over_long_text() {
        assert_eq!(
            SourceVersion::new("1\0"),
            Err(DomainError::ContainsNul {
                what: ValueKind::SourceVersion,
                offset: 1,
            })
        );
        assert!(SourceVersion::new("v".repeat(512)).is_ok());
        assert_eq!(
            SourceVersion::new("v".repeat(513)),
            Err(DomainError::TooLong {
                what: ValueKind::SourceVersion,
                len: 513,
                max: 512,
            })
        );
        assert_eq!(SourceVersion::from_harness("1\0"), None);
        assert_eq!(SourceVersion::from_harness(&"v".repeat(513)), None);
    }

    #[test]
    fn source_version_from_harness_takes_empty_as_none() {
        assert_eq!(SourceVersion::from_harness(""), None);
        assert_eq!(SourceVersion::from_harness("1.0").unwrap().as_str(), "1.0");
    }
}
