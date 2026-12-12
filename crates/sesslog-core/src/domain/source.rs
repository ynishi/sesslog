//! Where an entry came from: the harness, and the version it wrote.

use std::fmt;
use std::str::FromStr;

use super::error::{DomainError, ValueKind};

/// The harness an entry came from.
///
/// A closed set, so that a name no one reads cannot be stored and a reader
/// can match on every source. The canonical name of each is [`Source::as_str`]:
/// it is what is stored, bound into the associated data of a seal and written
/// in the stream format, and [`FromStr`] reads it back.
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

    /// The canonical name, which is part of what is stored and sealed and so
    /// never changes for a source.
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
/// The one rule is that it is not empty: an empty version means there is no
/// version, and that is said by `None` in an `Option<SourceVersion>`, never by
/// an empty value. Two entries decide that the same way, by the two
/// constructors: [`SourceVersion::from_harness`] for a collector that reads a
/// harness, [`SourceVersion::new`] for a reader of a stored record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceVersion(String);

impl SourceVersion {
    /// Wraps a version read from a record that was stored or sent. An empty
    /// text there is a broken record, since "no version" is a field that is
    /// absent, so it is refused with [`DomainError::Empty`].
    pub fn new(version: impl Into<String>) -> Result<Self, DomainError> {
        let version = version.into();
        if version.is_empty() {
            return Err(DomainError::Empty {
                what: ValueKind::SourceVersion,
            });
        }
        Ok(Self(version))
    }

    /// Wraps a version a harness wrote, for a collector. A harness may write an
    /// empty version, which means the same as none, so this returns `None`
    /// there and a collector need not tell the two apart.
    pub fn from_harness(version: &str) -> Option<Self> {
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
    fn source_version_from_harness_takes_empty_as_none() {
        assert_eq!(SourceVersion::from_harness(""), None);
        assert_eq!(SourceVersion::from_harness("1.0").unwrap().as_str(), "1.0");
    }
}
