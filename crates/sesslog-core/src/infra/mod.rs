//! Adapters: the storage port of [`crate::app`] implemented without a service.
//!
//! The in-memory store lives here. It keeps every invariant of the port, so a
//! test written against it holds against any other store.
//!
//! An adapter that needs a dependency of its own weight (a database driver, an
//! HTTP stack) is a crate of its own.
