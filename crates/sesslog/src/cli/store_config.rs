//! Where the service's URL, the API key and the vault come from.
//!
//! The environment is read in `src/main.rs` and given to the commands as values
//! ([`Env`](super::Env)); clap's `env` attribute is not used, so each order is
//! decided in one function here and tested without a variable.
//!
//! # Flow
//!
//! ```text
//! --store-url, SESSLOG_STORE_URL ──> StoreUrl::resolve ──> ServiceUrl
//!     flag, else variable (empty is unset), else NoUrl
//!
//! --vault, SESSLOG_VAULT ──> VaultSetting::resolve ──> VaultId
//!     flag, else variable (empty is unset), else NoVault
//!
//! --api-key-file, SESSLOG_API_KEY_FILE, SESSLOG_API_KEY ──> ApiKeySource::resolve
//!     flag's file, else the variable's file, else SESSLOG_API_KEY, else NoKey
//!         │ File(path) ──> read_owner_only(path, 4 KiB) ──> UTF-8 in place ──> one final
//!         │                line break removed ──────────────────────────────────┐
//!         │ Variable(text) ───────────────────────────────────────────────────┤
//!         ▼                                                                   ▼
//!       ApiKeySource::load ───────────────────────────────────────> ApiToken::new
//! ```
//!
//! # Invariants
//!
//! - The order of each is decided by one function, [`StoreUrl::resolve`],
//!   [`VaultSetting::resolve`] and [`ApiKeySource::resolve`], over values. An
//!   empty variable is unset. A file named by the flag or `SESSLOG_API_KEY_FILE`
//!   is used before the key in `SESSLOG_API_KEY`: a person who set both meant the
//!   file, which is the safer form.
//! - The vault is the one the operator named when the API key was issued. The
//!   service decides the vault of a request from the key and checks the vault
//!   of a batch against it; the client checks the vault of every answer against
//!   the one configured here, so a key of another vault is an error and not an
//!   empty result. The identifier is not a secret.
//! - The API key file is read as an owner-only file (`O_NOFOLLOW | O_NONBLOCK`,
//!   a regular file, no permission bit for the group or others), with a cap of
//!   4 KiB.
//! - The token is a [`Zeroizing`] text from the moment it is read, and
//!   [`ApiToken::new`] wipes it. No error holds it: an error names the flag or
//!   the variable it came from, and the file's path, never the token.
//! - The source of a key is kept ([`ApiKeySource::origin`]) so that a `401` or
//!   a `403` can say which variable or file was used.
//!
//! # Errors
//!
//! - `NoUrl`: no store URL. Pass `--store-url` or set `SESSLOG_STORE_URL`.
//! - `UrlNotText`: the variable is not UTF-8.
//! - `Url`: the URL is refused; the cause says why (for example plain `http` to
//!   a name, which only an IP loopback address may use).
//! - `NoVault`: no vault. Pass `--vault` or set `SESSLOG_VAULT`; the operator
//!   gives the identifier with the API key.
//! - `VaultNotText`: the variable is not UTF-8.
//! - `Vault`: the text is not a vault identifier, which is a UUID written as 36
//!   characters of hex digits and hyphens (8-4-4-4-12).
//! - `NoKey`: no API key. Pass `--api-key-file` or set `SESSLOG_API_KEY_FILE`
//!   or `SESSLOG_API_KEY`.
//! - `KeyNotText`: the variable or file of the key is not UTF-8.
//! - `File`: the key file could not be read, or is not owner-only (`chmod 600`
//!   it), or is over 4 KiB.
//! - `Token`: the key is empty, too long, or has a character that is not
//!   visible ASCII.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

use sesslog::client::{ApiToken, ServiceUrl, TokenRefused, UrlError};
use sesslog::domain::{DomainError, VaultId};
use zeroize::Zeroizing;

use super::owner_file::{OwnerFileError, read_owner_only};

/// The most bytes an API key file may hold.
const MAX_API_KEY_FILE: u64 = 4096;

/// Where the store URL came from, to name it in a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlOrigin {
    /// `--store-url`.
    Flag,
    /// `SESSLOG_STORE_URL`.
    Variable,
}

impl fmt::Display for UrlOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flag => "--store-url",
            Self::Variable => "SESSLOG_STORE_URL",
        })
    }
}

/// Where the vault identifier came from, to name it in a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultOrigin {
    /// `--vault`.
    Flag,
    /// `SESSLOG_VAULT`.
    Variable,
}

impl fmt::Display for VaultOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flag => "--vault",
            Self::Variable => "SESSLOG_VAULT",
        })
    }
}

/// Where the API key came from, to say which one a refusal is about. It never
/// holds the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyOrigin {
    /// A file named by `--api-key-file`.
    FlagFile(PathBuf),
    /// A file named by `SESSLOG_API_KEY_FILE`.
    VariableFile(PathBuf),
    /// The variable `SESSLOG_API_KEY`.
    Variable,
}

impl fmt::Display for KeyOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FlagFile(path) => write!(f, "--api-key-file {}", path.display()),
            Self::VariableFile(path) => {
                write!(f, "SESSLOG_API_KEY_FILE {}", path.display())
            }
            Self::Variable => f.write_str("SESSLOG_API_KEY"),
        }
    }
}

/// Why the store URL or the API key could not be settled. No variant holds a
/// token.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreConfigError {
    #[error("no store URL: pass --store-url, or set SESSLOG_STORE_URL")]
    NoUrl,
    #[error("the store URL in SESSLOG_STORE_URL is not text")]
    UrlNotText,
    #[error("the store URL from {origin} is refused: {cause}")]
    Url { origin: UrlOrigin, cause: UrlError },
    #[error(
        "no vault: pass --vault, or set SESSLOG_VAULT (the operator gives it with the API key)"
    )]
    NoVault,
    #[error("the vault in SESSLOG_VAULT is not text")]
    VaultNotText,
    #[error("the vault from {origin} is refused: {cause}")]
    Vault {
        origin: VaultOrigin,
        cause: DomainError,
    },
    #[error("no API key: pass --api-key-file, or set SESSLOG_API_KEY_FILE or SESSLOG_API_KEY")]
    NoKey,
    #[error("the API key from {0} is not text")]
    KeyNotText(KeyOrigin),
    #[error("the API key from {origin} could not be read")]
    File {
        origin: KeyOrigin,
        #[source]
        source: OwnerFileError,
    },
    #[error("the API key from {origin} is refused: {cause}")]
    Token {
        origin: KeyOrigin,
        cause: TokenRefused,
    },
}

/// The store URL, from the flag or the variable.
pub(crate) struct StoreUrl;

impl StoreUrl {
    /// The flag; else `SESSLOG_STORE_URL` when it is not empty; else an error
    /// that asks for it. The text is then parsed and checked.
    pub(crate) fn resolve(
        flag: Option<&str>,
        variable: Option<&OsStr>,
    ) -> Result<ServiceUrl, StoreConfigError> {
        let (text, origin) = if let Some(flag) = flag {
            (flag, UrlOrigin::Flag)
        } else if let Some(variable) = variable.filter(|variable| !variable.is_empty()) {
            let text = variable.to_str().ok_or(StoreConfigError::UrlNotText)?;
            (text, UrlOrigin::Variable)
        } else {
            return Err(StoreConfigError::NoUrl);
        };
        ServiceUrl::parse(text).map_err(|cause| StoreConfigError::Url { origin, cause })
    }
}

/// The vault the commands work on, from the flag or the variable.
pub(crate) struct VaultSetting;

impl VaultSetting {
    /// The flag; else `SESSLOG_VAULT` when it is not empty; else an error that
    /// asks for it. The text is then read as a vault identifier.
    pub(crate) fn resolve(
        flag: Option<&str>,
        variable: Option<&OsStr>,
    ) -> Result<VaultId, StoreConfigError> {
        let (text, origin) = if let Some(flag) = flag {
            (flag, VaultOrigin::Flag)
        } else if let Some(variable) = variable.filter(|variable| !variable.is_empty()) {
            let text = variable.to_str().ok_or(StoreConfigError::VaultNotText)?;
            (text, VaultOrigin::Variable)
        } else {
            return Err(StoreConfigError::NoVault);
        };
        text.parse::<VaultId>()
            .map_err(|cause| StoreConfigError::Vault { origin, cause })
    }
}

/// Where the API key is read from, decided and not yet read.
pub(crate) enum ApiKeySource {
    /// A file, from the flag or the variable.
    File { path: PathBuf, origin: KeyOrigin },
    /// The text of `SESSLOG_API_KEY`.
    Variable(Zeroizing<String>),
}

impl fmt::Debug for ApiKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiKeySource({})", self.origin())
    }
}

impl ApiKeySource {
    /// The flag's file; else `SESSLOG_API_KEY_FILE` when it is not empty; else
    /// `SESSLOG_API_KEY` when it is not empty; else an error that names both
    /// variables.
    pub(crate) fn resolve(
        flag_file: Option<PathBuf>,
        variable_file: Option<OsString>,
        variable_key: Option<OsString>,
    ) -> Result<Self, StoreConfigError> {
        if let Some(path) = flag_file {
            let origin = KeyOrigin::FlagFile(path.clone());
            return Ok(Self::File { path, origin });
        }
        if let Some(file) = variable_file.filter(|file| !file.is_empty()) {
            let path = PathBuf::from(file);
            let origin = KeyOrigin::VariableFile(path.clone());
            return Ok(Self::File { path, origin });
        }
        if let Some(key) = variable_key.filter(|key| !key.is_empty()) {
            return match key.into_string() {
                Ok(text) => Ok(Self::Variable(Zeroizing::new(text))),
                Err(_) => Err(StoreConfigError::KeyNotText(KeyOrigin::Variable)),
            };
        }
        Err(StoreConfigError::NoKey)
    }

    /// Where the key comes from.
    pub(crate) fn origin(&self) -> KeyOrigin {
        match self {
            Self::File { origin, .. } => origin.clone(),
            Self::Variable(_) => KeyOrigin::Variable,
        }
    }

    /// Reads the key, if it is in a file, and checks it.
    pub(crate) fn load(self) -> Result<ApiToken, StoreConfigError> {
        let origin = self.origin();
        let text = match self {
            Self::Variable(text) => text,
            Self::File { path, .. } => read_api_key_file(&path, &origin)?,
        };
        ApiToken::new(text).map_err(|cause| StoreConfigError::Token { origin, cause })
    }
}

/// The text of an API key file: read owner-only, UTF-8 checked in place, and
/// its one final line break removed.
fn read_api_key_file(
    path: &Path,
    origin: &KeyOrigin,
) -> Result<Zeroizing<String>, StoreConfigError> {
    let bytes = Zeroizing::new(read_owner_only(path, MAX_API_KEY_FILE).map_err(|source| {
        StoreConfigError::File {
            origin: origin.clone(),
            source,
        }
    })?);
    let text =
        std::str::from_utf8(&bytes).map_err(|_| StoreConfigError::KeyNotText(origin.clone()))?;
    let text = if let Some(without) = text.strip_suffix("\r\n") {
        without
    } else if let Some(without) = text.strip_suffix('\n') {
        without
    } else {
        text
    };
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> OsString {
        OsString::from(text)
    }

    fn url(flag: Option<&str>, variable: Option<&str>) -> Result<ServiceUrl, StoreConfigError> {
        let variable = variable.map(os);
        StoreUrl::resolve(flag, variable.as_deref())
    }

    #[test]
    fn the_url_flag_wins_over_the_variable() {
        let resolved = url(
            Some("https://flag.example"),
            Some("https://variable.example"),
        )
        .unwrap();
        assert_eq!(resolved.to_string(), "https://flag.example");
    }

    #[test]
    fn the_variable_is_used_without_a_flag() {
        let resolved = url(None, Some("https://variable.example")).unwrap();
        assert_eq!(resolved.to_string(), "https://variable.example");
    }

    #[test]
    fn no_flag_and_an_unset_or_empty_variable_ask_for_the_variable() {
        for variable in [None, Some("")] {
            let error = url(None, variable).unwrap_err();
            assert!(matches!(error, StoreConfigError::NoUrl), "{variable:?}");
            assert!(error.to_string().contains("SESSLOG_STORE_URL"));
        }
    }

    #[test]
    fn an_empty_variable_is_unset_so_the_flag_still_wins() {
        let resolved = url(Some("https://flag.example"), Some("")).unwrap();
        assert_eq!(resolved.to_string(), "https://flag.example");
    }

    #[test]
    fn a_refused_url_names_where_it_came_from() {
        let from_flag = url(Some("http://localhost:1"), Some("https://ok.example")).unwrap_err();
        assert!(from_flag.to_string().contains("--store-url"), "{from_flag}");
        let from_variable = url(None, Some("ftp://x")).unwrap_err();
        assert!(
            from_variable.to_string().contains("SESSLOG_STORE_URL"),
            "{from_variable}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_variable_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let variable = OsString::from_vec(vec![0x68, 0xFF, 0x74]);
        let error = StoreUrl::resolve(None, Some(variable.as_os_str())).unwrap_err();
        assert!(matches!(error, StoreConfigError::UrlNotText));
    }

    const VAULT: &str = "2f0c9e1a-77b4-4c1d-9a3e-5b6d8f102c47";

    fn vault(flag: Option<&str>, variable: Option<&str>) -> Result<VaultId, StoreConfigError> {
        let variable = variable.map(os);
        VaultSetting::resolve(flag, variable.as_deref())
    }

    #[test]
    fn the_vault_flag_wins_over_the_variable() {
        let other = "11111111-1111-4111-8111-111111111111";
        assert_eq!(vault(Some(VAULT), Some(other)).unwrap().to_string(), VAULT);
        assert_eq!(vault(None, Some(other)).unwrap().to_string(), other);
        // An empty variable is unset, so the flag still wins.
        assert_eq!(vault(Some(VAULT), Some("")).unwrap().to_string(), VAULT);
    }

    #[test]
    fn upper_case_hex_is_the_same_vault() {
        let upper = VAULT.to_uppercase();
        assert_eq!(
            vault(Some(&upper), None).unwrap(),
            vault(Some(VAULT), None).unwrap()
        );
    }

    #[test]
    fn no_flag_and_an_unset_or_empty_variable_ask_for_the_vault() {
        for variable in [None, Some("")] {
            let error = vault(None, variable).unwrap_err();
            assert!(matches!(error, StoreConfigError::NoVault), "{variable:?}");
            let message = error.to_string();
            assert!(
                message.contains("--vault") && message.contains("SESSLOG_VAULT"),
                "{message}"
            );
        }
    }

    #[test]
    fn a_refused_vault_names_where_it_came_from() {
        let from_flag = vault(Some("not-a-uuid"), Some(VAULT)).unwrap_err();
        assert!(from_flag.to_string().contains("--vault"), "{from_flag}");
        let braced = "{2f0c9e1a-77b4-4c1d-9a3e-5b6d8f102c47}";
        let from_variable = vault(None, Some(braced)).unwrap_err();
        assert!(
            from_variable.to_string().contains("SESSLOG_VAULT"),
            "{from_variable}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_variable_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let variable = OsString::from_vec(vec![0x68, 0xFF, 0x74]);
        let error = VaultSetting::resolve(None, Some(variable.as_os_str())).unwrap_err();
        assert!(matches!(error, StoreConfigError::VaultNotText));
    }

    fn source(
        flag_file: Option<&str>,
        variable_file: Option<&str>,
        variable_key: Option<&str>,
    ) -> Result<ApiKeySource, StoreConfigError> {
        ApiKeySource::resolve(
            flag_file.map(PathBuf::from),
            variable_file.map(os),
            variable_key.map(os),
        )
    }

    #[test]
    fn the_flags_file_comes_before_the_variables_file_and_the_variable_key() {
        let resolved = source(Some("flag"), Some("file-var"), Some("key-var")).unwrap();
        assert_eq!(
            resolved.origin(),
            KeyOrigin::FlagFile(PathBuf::from("flag"))
        );
    }

    #[test]
    fn the_variables_file_comes_before_the_variable_key() {
        let resolved = source(None, Some("file-var"), Some("key-var")).unwrap();
        assert_eq!(
            resolved.origin(),
            KeyOrigin::VariableFile(PathBuf::from("file-var"))
        );
    }

    #[test]
    fn the_variable_key_is_the_last_resort() {
        let resolved = source(None, None, Some("key-var")).unwrap();
        assert_eq!(resolved.origin(), KeyOrigin::Variable);
    }

    #[test]
    fn an_empty_variable_is_unset() {
        let resolved = source(None, Some(""), Some("key-var")).unwrap();
        assert_eq!(resolved.origin(), KeyOrigin::Variable);
        let resolved = source(Some("flag"), Some(""), Some("")).unwrap();
        assert_eq!(
            resolved.origin(),
            KeyOrigin::FlagFile(PathBuf::from("flag"))
        );
        for (file, key) in [
            (None, None),
            (Some(""), None),
            (None, Some("")),
            (Some(""), Some("")),
        ] {
            let error = source(None, file, key).unwrap_err();
            assert!(matches!(error, StoreConfigError::NoKey));
            let message = error.to_string();
            assert!(
                message.contains("SESSLOG_API_KEY_FILE") && message.contains("SESSLOG_API_KEY"),
                "{message}"
            );
        }
    }

    #[test]
    fn a_key_from_the_variable_is_checked_and_a_refusal_names_the_variable_not_the_key() {
        let token = source(None, None, Some("sl_good_token")).unwrap().load();
        assert!(token.is_ok());
        let error = source(None, None, Some("has space inside"))
            .unwrap()
            .load()
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("SESSLOG_API_KEY"), "{message}");
        assert!(!message.contains("space inside"), "{message}");
    }

    #[test]
    fn a_missing_key_file_names_the_flag_and_its_path() {
        let error = source(Some("/no/such/file"), None, None)
            .unwrap()
            .load()
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("--api-key-file"), "{message}");
        assert!(message.contains("/no/such/file"), "{message}");
    }
}
