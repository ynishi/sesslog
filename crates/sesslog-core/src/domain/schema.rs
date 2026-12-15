//! The schema version of an entry.

use super::error::{DomainError, ValueKind};

/// The schema version of an entry.
///
/// A closed set with a stored number, so an entry written in a form this code
/// does not know is refused where it is read and does not travel on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemaVersion {
    /// The first schema.
    V1,
}

impl SchemaVersion {
    /// Every schema version, the list that [`SchemaVersion::from_code`] looks
    /// the number up in, so a number is written once.
    pub const ALL: [SchemaVersion; 1] = [Self::V1];

    /// The stored number. It is part of the stored form and never changes for
    /// a version.
    pub const fn code(self) -> u16 {
        match self {
            Self::V1 => 1,
        }
    }

    /// The one place a stored or sent number becomes a schema version. It takes
    /// an `i64` so that a signed column or a JSON integer is passed as it is
    /// (`i64::from`). Any number that is not a code is refused with
    /// [`DomainError::UnknownCode`], which says what counts as one.
    pub fn from_code(code: i64) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|version| i64::from(version.code()) == code)
            .ok_or(DomainError::UnknownCode {
                what: ValueKind::SchemaVersion,
                code,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_codes() {
        assert_eq!(SchemaVersion::V1.code(), 1);
        assert_eq!(SchemaVersion::from_code(1), Ok(SchemaVersion::V1));
        for code in [0, 2, -1, 65536, i64::MIN] {
            assert_eq!(
                SchemaVersion::from_code(code),
                Err(DomainError::UnknownCode {
                    what: ValueKind::SchemaVersion,
                    code,
                })
            );
        }
        for version in SchemaVersion::ALL {
            assert_eq!(
                SchemaVersion::from_code(i64::from(version.code())),
                Ok(version)
            );
        }
    }
}
