//! The token a client presents, and what the service keeps of it.
//!
//! A token is `slk_<env>_<secret>`: `<env>` is 1 to 16 characters of `a-z` and
//! `0-9` (the deployment's label, `live` by default, so a key of a test
//! deployment is told apart at a glance and secret scanners can match `slk_`),
//! and `<secret>` is the core's one text of 32 random bytes (43 characters of
//! base64url, which may hold `_`, so the parser splits at the first `_` after
//! `slk_`). The service keeps only the SHA-256 of the whole text ([`TokenHash`])
//! and the first 8 characters of the secret with the label ([`KeyPrefix`]).
//!
//! # Flow
//!
//! ```text
//! issue:    32 random bytes + TokenEnv ──> Token::generate ──> Token
//!                                              │ hash()            │ prefix()            │ expose()
//!                                              ▼                   ▼                     ▼
//!                                          TokenHash (stored)  KeyPrefix (stored)   the text, once, to the client
//!
//! present:  the text from the header ──> Token::parse ──> Token ──> hash() ──> lookup by hash
//! ```
//!
//! # Invariants
//!
//! - One token has one text: the base64url is canonical, so hashing the text is
//!   hashing the token, and a second spelling is refused by [`Token::parse`].
//! - A token is never shown by accident. [`Token`] and [`TokenHash`] have no
//!   `Display` and no serde, and their `Debug` prints the prefix or `TokenHash(..)`.
//!   The one way to the whole text is [`Token::expose`], and the one place that
//!   calls it for a client is issuing a key.
//! - The randomness is an argument: nothing here draws a byte.
//! - Two hashes are compared in constant time.
//!
//! # Errors
//!
//! [`TokenError`] says which part of a presented text is wrong (the scheme, the
//! environment label or the secret) and holds none of the text. [`EnvError`]
//! says an environment label breaks its rule.

use std::fmt;

use ring::digest;
use sesslog_core::infra::stream::{binary_from_text, binary_to_text};
use subtle::ConstantTimeEq;

/// The scheme every token starts with.
const SCHEME: &str = "slk_";

/// The longest `<env>` label.
const MAX_ENV_LEN: usize = 16;

/// The bytes of a secret.
const SECRET_LEN: usize = 32;

/// The characters of a secret's text: 32 bytes in base64url without padding.
const SECRET_TEXT_LEN: usize = 43;

/// How many characters of the secret the prefix shows: 48 of its 256 bits.
const PREFIX_SECRET_CHARS: usize = 8;

/// The `<env>` label of a token does not follow the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvError {
    /// The label is empty or longer than 16 characters.
    #[error("an environment label is 1 to 16 characters")]
    Length,
    /// The label has a character other than `a-z` and `0-9`.
    #[error("an environment label has only the characters a-z and 0-9")]
    Character,
}

/// The `<env>` label of a token: 1 to 16 characters of `a-z` and `0-9`.
///
/// It has no meaning to the service beyond being part of the hashed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenEnv(String);

impl TokenEnv {
    /// The one place a text becomes an environment label.
    pub fn new(label: &str) -> Result<Self, EnvError> {
        if label.is_empty() || label.len() > MAX_ENV_LEN {
            return Err(EnvError::Length);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return Err(EnvError::Character);
        }
        Ok(Self(label.to_owned()))
    }

    /// The label.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for TokenEnv {
    /// The label `live`.
    fn default() -> Self {
        Self("live".to_owned())
    }
}

impl fmt::Display for TokenEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A presented text is not a token. It holds no part of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// The text does not start with `slk_`.
    #[error("the token does not start with the scheme slk_")]
    Prefix,
    /// The environment label is missing or breaks its rule.
    #[error("the token has no valid environment label")]
    Environment,
    /// The secret is not the one text of 32 bytes.
    #[error("the token's secret is not 32 bytes in canonical base64url")]
    Secret,
}

/// A token: the label and the 256 bits that make it a credential.
#[derive(Clone)]
pub struct Token {
    env: TokenEnv,
    secret: [u8; SECRET_LEN],
}

impl Token {
    /// Builds the token of this label and these 32 random bytes. The bytes come
    /// from the caller, so that nothing here draws randomness.
    pub fn generate(env: &TokenEnv, secret: [u8; 32]) -> Self {
        Self {
            env: env.clone(),
            secret,
        }
    }

    /// Reads a token from the text a client presented. A malformed text costs
    /// no database call; the error holds no part of it.
    pub fn parse(text: &str) -> Result<Self, TokenError> {
        let rest = text.strip_prefix(SCHEME).ok_or(TokenError::Prefix)?;
        let (env, secret_text) = rest.split_once('_').ok_or(TokenError::Environment)?;
        let env = TokenEnv::new(env).map_err(|_| TokenError::Environment)?;
        if secret_text.len() != SECRET_TEXT_LEN {
            return Err(TokenError::Secret);
        }
        let bytes = binary_from_text(secret_text).map_err(|_| TokenError::Secret)?;
        let secret =
            <[u8; SECRET_LEN]>::try_from(bytes.as_slice()).map_err(|_| TokenError::Secret)?;
        Ok(Self { env, secret })
    }

    /// The whole text of the token. It is the one way to it: use it to show a
    /// token once, to the client that was just issued it.
    pub fn expose(&self) -> String {
        format!("{SCHEME}{}_{}", self.env, binary_to_text(&self.secret))
    }

    /// The SHA-256 of the whole text of the token: what the service keeps and
    /// looks a key up by.
    pub fn hash(&self) -> TokenHash {
        sha256(self.expose().as_bytes())
    }

    /// What is shown to tell keys apart: `slk_<env>_` and the first 8
    /// characters of the secret.
    pub fn prefix(&self) -> KeyPrefix {
        let shown: String = binary_to_text(&self.secret)
            .chars()
            .take(PREFIX_SECRET_CHARS)
            .collect();
        KeyPrefix(format!("{SCHEME}{}_{shown}", self.env))
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Token({})", self.prefix())
    }
}

/// The SHA-256 of a token's text: the form in which a token is stored and
/// looked up. It cannot be turned back into the token.
#[derive(Clone, Copy)]
pub struct TokenHash([u8; 32]);

/// A stored hash is not 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a token hash is 32 bytes")]
pub struct TokenHashError;

impl TokenHash {
    /// Wraps the 32 bytes of a hash.
    pub const fn from_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads a stored hash: any length but 32 is refused.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, TokenHashError> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| TokenHashError)
    }

    /// The bytes, for a store that keeps and looks up by them.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for TokenHash {
    /// Compares in constant time.
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for TokenHash {}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHash(..)")
    }
}

/// The text a key is told apart by: the scheme, the label and the first
/// characters of the secret. It is not unique and is never used for a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPrefix(String);

impl KeyPrefix {
    /// Wraps the prefix a store holds for a key.
    pub fn from_stored(prefix: String) -> Self {
        Self(prefix)
    }

    /// The prefix.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// SHA-256 of `bytes`.
fn sha256(bytes: &[u8]) -> TokenHash {
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(digest.as_ref()) {
        *slot = *byte;
    }
    TokenHash(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret of 32 zero bytes: 43 `A`.
    const ZERO_SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// The secret of 32 bytes of `0xFF`: 42 `_` and an `8` (the last two bytes
    /// make three characters, the last with two zero bits).
    const FULL_SECRET: &str = "__________________________________________8";

    /// Why a text is not a token. `Token` has no equality, so a test compares
    /// the error and not the result.
    fn refusal_of(text: &str) -> Result<(), TokenError> {
        Token::parse(text).map(|_| ())
    }

    fn live_zero() -> Token {
        Token::generate(&TokenEnv::default(), [0; 32])
    }

    #[test]
    fn the_environment_label_follows_its_rule_and_defaults_to_live() {
        assert_eq!(TokenEnv::default().as_str(), "live");
        for good in ["a", "live", "test2", "0123456789abcdef"] {
            assert_eq!(TokenEnv::new(good).unwrap().as_str(), good);
        }
        for empty_or_long in ["", "0123456789abcdefg"] {
            assert_eq!(TokenEnv::new(empty_or_long), Err(EnvError::Length));
        }
        for bad in ["Live", "li_ve", "li-ve", "live ", "liv\u{e9}"] {
            assert!(TokenEnv::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_token_reads_back_to_what_was_generated() {
        let env = TokenEnv::new("test").unwrap();
        for secret in [[0_u8; 32], [0xFF; 32], [0x5A; 32]] {
            let token = Token::generate(&env, secret);
            let read = Token::parse(&token.expose()).unwrap();
            assert_eq!(read.expose(), token.expose());
            assert_eq!(read.hash(), token.hash());
        }
        assert_eq!(live_zero().expose(), format!("slk_live_{ZERO_SECRET}"));
        assert_eq!(ZERO_SECRET.len(), SECRET_TEXT_LEN);
        assert_eq!(FULL_SECRET.len(), SECRET_TEXT_LEN);
    }

    #[test]
    fn a_secret_may_hold_the_underscore_and_the_label_is_split_at_the_first() {
        let text = format!("slk_live_{FULL_SECRET}");
        let token = Token::parse(&text).unwrap();
        let generated = Token::generate(&TokenEnv::default(), [0xFF; 32]);
        assert_eq!(token.hash(), generated.hash());
        assert_eq!(token.expose(), text);
    }

    #[test]
    fn a_text_that_is_not_a_token_is_refused_by_the_part_that_is_wrong() {
        let good = format!("slk_live_{ZERO_SECRET}");
        assert!(Token::parse(&good).is_ok());
        assert_eq!(refusal_of(""), Err(TokenError::Prefix));
        assert_eq!(refusal_of("sk_live_x"), Err(TokenError::Prefix));
        assert_eq!(refusal_of(&good.to_uppercase()), Err(TokenError::Prefix));
        assert_eq!(refusal_of("slk_live"), Err(TokenError::Environment));
        assert_eq!(
            refusal_of(&format!("slk__{ZERO_SECRET}")),
            Err(TokenError::Environment)
        );
        assert_eq!(
            refusal_of(&format!("slk_Live_{ZERO_SECRET}")),
            Err(TokenError::Environment)
        );
        assert_eq!(
            refusal_of(&format!("slk_0123456789abcdefg_{ZERO_SECRET}")),
            Err(TokenError::Environment)
        );
        // Too short, too long, padded, the standard alphabet, trailing bits
        // that are not zero, and a character that is no base64url.
        let short = &ZERO_SECRET[..42];
        let long = format!("{ZERO_SECRET}A");
        let padded = format!("{short}=");
        let standard = format!("{}+", &ZERO_SECRET[..42]);
        let trailing_bits = format!("{short}B");
        let stray = format!("{short}!");
        let refused = [
            short,
            long.as_str(),
            padded.as_str(),
            standard.as_str(),
            trailing_bits.as_str(),
            stray.as_str(),
        ];
        for secret in refused {
            assert_eq!(
                refusal_of(&format!("slk_live_{secret}")),
                Err(TokenError::Secret),
                "{secret:?}"
            );
        }
    }

    #[test]
    fn the_hash_is_sha256_and_of_the_whole_text() {
        // The known answer of the engine: FIPS 180-4's "abc".
        let abc = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(abc.as_bytes(), &expected);
        let token = live_zero();
        assert_eq!(token.hash(), sha256(token.expose().as_bytes()));
        let other = Token::generate(&TokenEnv::new("test").unwrap(), [0; 32]);
        assert_ne!(
            token.hash(),
            other.hash(),
            "the label is part of the hashed text"
        );
    }

    #[test]
    fn the_prefix_is_the_label_and_eight_characters_of_the_secret() {
        assert_eq!(live_zero().prefix().as_str(), "slk_live_AAAAAAAA");
        let full = Token::generate(&TokenEnv::new("t1").unwrap(), [0xFF; 32]);
        assert_eq!(full.prefix().to_string(), "slk_t1_________");
    }

    #[test]
    fn nothing_shows_the_secret_of_a_token() {
        let token = Token::generate(&TokenEnv::default(), [0x5A; 32]);
        let secret = binary_to_text(&[0x5A; 32]);
        for shown in [format!("{token:?}"), format!("{:?}", token.hash())] {
            assert!(!shown.contains(&secret), "{shown}");
            assert!(!shown.contains(&secret[PREFIX_SECRET_CHARS..]), "{shown}");
        }
        assert_eq!(format!("{:?}", token.hash()), "TokenHash(..)");
        assert!(format!("{token:?}").contains(token.prefix().as_str()));
    }

    #[test]
    fn a_stored_hash_is_32_bytes() {
        let hash = live_zero().hash();
        assert_eq!(TokenHash::from_slice(hash.as_bytes()), Ok(hash));
        assert_eq!(TokenHash::from_slice(&[0; 31]), Err(TokenHashError));
        assert_eq!(TokenHash::from_slice(&[0; 33]), Err(TokenHashError));
        assert_eq!(TokenHash::from_array([1; 32]).as_bytes(), &[1; 32]);
    }
}
