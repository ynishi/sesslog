//! The envelope, the identifiers and the cursors, in the project's own words.
//!
//! Pure: nothing here touches the file system, a process, the environment, the
//! network, the clock or a random source. A value that comes from outside
//! (an identifier computed under a key, the time an entry was observed) is
//! passed in by the caller.
//! A value with rules is a type, not a `String` or a byte vector: an enum for a
//! closed set, a newtype that checks its input for anything else.
//!
//! # Invariants
//!
//! - An identifier has a fixed length, and its type checks it: an entry
//!   identifier is 32 bytes; a session, stream or slot key is 16.
//! - The sealed payload of an envelope is opaque. Nothing here parses it,
//!   changes it or needs a key.
//! - An envelope is never altered after it is built. A change at the source is
//!   a new envelope in the same slot.
//! - A cursor is a value of its own type. A session cursor and a range cursor
//!   cannot be passed for each other.
