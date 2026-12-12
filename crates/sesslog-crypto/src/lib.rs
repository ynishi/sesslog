//! Codec and crypto layer of sesslog: turns one raw entry into a sealed
//! envelope on the client, and back.
//!
//! This layer sits outside the storage port of `sesslog-core`. The port moves
//! opaque bytes, so the choice of cipher and the choice of store do not touch
//! each other, and a store never needs a key.
//!
//! # Flow
//!
//! ```text
//! seal:  raw entry ──> inner payload ──> compress ──> AEAD seal ──> ciphertext
//!                           │                            ▲
//!                           └── blind identifiers ───────┘ (bound as associated data)
//!
//! open:  ciphertext ──> AEAD open ──> decompress ──> inner payload ──> raw entry
//! ```
//!
//! The inner payload is `[header_len: u32 BE][header JSON][raw bytes]`. The raw
//! bytes of the entry are carried as they were read, without parsing or
//! re-encoding.
//!
//! # Keys
//!
//! A keyring holds two kinds of secret, both independent random values that
//! never leave the client:
//!
//! - the identity key, one per vault and never rotated. The entry identifier
//!   and the session, stream and slot keys are keyed hashes under it, so they
//!   stay the same on every machine and across every rotation.
//! - the encryption keys, one per generation. A new generation is added to
//!   rotate; the old ones stay to open what they sealed.
//!
//! # Invariants
//!
//! - The same raw entry in the same slot yields the same entry identifier, on
//!   any machine holding the keyring, however often it is sealed.
//! - Every field of the outer envelope that the store can see is bound to the
//!   ciphertext as associated data. Opening fails when a row was swapped,
//!   reordered or relabelled.
//! - Each seal draws a fresh random nonce.
#![warn(missing_docs)]
