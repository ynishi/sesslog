//! The `sesslog` command: parses arguments, calls the library,
//! prints the result. It is built only with the `cli` feature (on by default).
//!
//! The argument parser's definition is the only description of the commands:
//! help, the command list and validation come from it, not from a second
//! hand-kept table. Structured input is read from a file argument, not pasted
//! into the command line. A secret is never an argument: the keyring and the
//! API key are read from a file or the environment.
//!
//! How the command is used is the "Command line" section of the crate doc in
//! `src/lib.rs`. A long-running process of the same user (the collector that
//! watches a harness's log) is a subcommand of this command. The service that
//! someone hosts for others is a package of its own, `sesslog-server`, with its
//! own binary.

fn main() {}
