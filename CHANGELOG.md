# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `sesslog-core::domain`: the outer envelope (`Envelope`, built from
  `EnvelopeParts`), a newtype for each identifier that checks its length
  (entry identifier, session, stream and slot key, nonce, vault
  identifier), `Source` as the closed set of the three harnesses, the
  ingest sequence, and the session and range cursors as distinct types.
  A value that breaks a rule is refused with a `DomainError`. (#2)
- `sesslog-crypto`: the keyring of a vault (`Keyring`), with an identity
  key that is never rotated and an encryption key per generation; the
  dedup, meta, generation and session data keys derived from them by
  HKDF-SHA256; the protected key file (Argon2id and XChaCha20-Poly1305)
  and the Bech32m recovery string, both read back to the same keys;
  `RandomSource`, the port all randomness comes through; and
  `KeyringError`. A keyring holds at most `MAX_GENERATIONS` generations.
  (#5)
