---
id: "01a26db5-7659-7741-be38-fe2ea9a962dc"
key: "REQ-16"
grounds: ["F-16"]
title: "Five key commands that take no secret as an argument, keep the key file owner-only at a named or default path, never leave it half written, and say when the recovery string changes"
---
The `sesslog` command manages the keyring with five commands under `key`:

- `key init` creates the keyring of a new vault, writes it to the key file under a new passphrase, and prints its recovery string once. It refuses when the key file exists.
- `key import` creates the key file from a recovery string, under a new passphrase. It refuses when the key file exists.
- `key export` prints the recovery string of the keyring in the key file.
- `key rotate` adds a generation, the one new entries are sealed with, writes the key file again, and says that the recovery string has changed.
- `key show` prints the vault identifier and the generations, and no secret.

The constraints:

- **No secret as an argument.** The passphrase and the recovery string are read from a prompt that does not echo, a file or standard input; never from an argument or the environment. A new passphrase given at a prompt is asked twice. With no terminal and no other source named, the command fails at once and never waits.
- **Owner-only key file.** The key file is created readable and writable by its owner only, from the moment it exists, and is never left half written: a failure leaves the previous file, or none. A key file that others can read or write is refused before it is read, and so is a path that is not a regular file. Two commands never change one key file at once: a rotation reads, changes and writes it as one step.
- **Where it lives.** The key file is at the path an environment variable names, or at a default path under the user's configuration directory. Which path is used is decided in one place.
- **Output.** A recovery string is printed alone on standard output, so that it can be piped; every message is on standard error. The exit codes are few and documented: success, failure, usage error.
- **No store.** None of the five commands reaches a store.
- **Documentation.** The crate doc's "Command line" section has the commands with an example each, the output, the key file's place and mode, and the exit codes.
- **Tests** run the binary with an emptied environment in a temporary directory, setting only what each needs, and depend on no other test, no variable and no home directory of the machine that runs them: init then show; export then import into a second directory gives the same vault identifier and generations; rotate keeps the vault identifier and adds a generation; a key file that others can read is refused. No test checks log output.
