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
