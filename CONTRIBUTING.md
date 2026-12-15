# Contributing

Shared conventions for changes to this repository, for humans and coding agents
alike. The disclosure policy in [PUBLIC_DEVELOPMENT.md](PUBLIC_DEVELOPMENT.md)
outranks this file.

Three kinds of statement share this file, and the boundary between them is a
rule of its own. What the repository decides binds everyone who contributes:
never on `main`, the commit format, what a gate is and when it runs. What
installed tooling decides travels with the tool: a plugin's agents behave the
same in every repository that installs them, and this file does not restate
them. What one setup decides — which directory holds a second
checkout — binds nobody, and a file contributors read as policy does not state
it as policy. Where a recipe here fixes one of those choices, this file says so
as a fact about the recipe, next to the rule the recipe is serving. What belongs
to your own setup goes somewhere the tree does not track — for Claude Code, a
`CLAUDE*.md` of your own, which `.gitignore` keeps out of the tree.

## Issue conventions

### Labels

Four categories. Assign at least one when you open an issue.

| Label         | The change                                           |
| ------------- | ---------------------------------------------------- |
| `bug`         | behaviour contradicts what it promises               |
| `enhancement` | behaviour that does not exist yet                    |
| `refactor`    | behaviour unchanged                                  |
| `chore`       | production code untouched — CI, tests, tooling, docs |

### Milestones

The repository's GitHub milestones cut the work by outcome, and they are worked
in order. Work that is not part of the current plan goes to the milestone
`Later`. Every issue has a milestone, except an umbrella (parent) issue.

What is found while working is not fixed on the current branch; it becomes an
issue, placed by what it does to the plan:

- it blocks the end of the current milestone: the current milestone;
- it does not: the later milestone it belongs to, or `Later`;
- it changes a settled design, an approved decision: stop and hand it to the
  maintainer.

A milestone is closed once no open issue is left in it, and only then is the
next one started.

## Branches

Never work on `main`. One branch per issue, cut from `origin/main` after a fetch
and named `<type>/<slug>`, where `<type>` is `ci`, `fix`, `feat` or `docs`.

Whether that branch lives in a second worktree or in the checkout you already
have is your setup's decision. If the second checkout sits inside this tree, it
sits where `.gitignore` already covers, so the checkout containing it stays
clean.

Here a recipe makes that choice, and this is what it chooses:

```bash
just worktree-new <type> <slug>
```

That is `git fetch origin`, then a `git worktree add` of a new `<type>/<slug>`
branch cut from `origin/main` — one worktree per issue, in a directory
`.gitignore` covers (the `Justfile` names it) — with `just hooks-install`
before it, so that git checks the message of every commit
([Commits](#commits) says what the check asks), and `just branch-check` after
it, to verify the base before you build on it. Run it from the main checkout, and
remove the worktree once the branch is merged. In a checkout made another way,
run `just hooks-install` once.

## Verification

What each recipe runs:

- `just check` is green while working: `cargo fmt --check`, clippy with
  warnings denied, the tests, the docs built with warnings denied, `cargo deny`,
  and `just books-check`; clippy and the docs run once with the default
  features and once with all features. `books-check` asks that the books are
  sound and in form and that every finding's `issues` are each of the form
  `#<n>`. It does not ask for approvals: an approved document is stale right
  after every edit until a person approves it again, so a check on that would
  be red during ordinary work. It is red on a new file under `crates/` or
  `scripts/` (crate manifests apart) until a verification names the file or the
  maintainer exempts it, so name the files in the verification as the change
  adds them.
- `just check` also runs the tests against PostgreSQL
  (`just rust-test-postgres`) when `SESSLOG_TEST_DATABASE_URL` names a
  database. When it does not, `check` still passes and prints that the store was
  not tested: that line is the report, and a green `check` without a database
  is not a claim about the store.
- `just books-gate` is what a branch owes before a hand-over: it is tied to
  approved documents and to an open issue ([The books](#the-books) says how).
  It reads the issues with `gh`, which must be installed and authenticated
  (`gh auth status`); with no `gh` it fails and does not skip.
- `just ci` is `check` with the database required, then `books-gate`: it fails
  when `SESSLOG_TEST_DATABASE_URL` is not set. It is what CI runs, against a
  PostgreSQL 17 service container.
- `just test-postgres-docker` starts PostgreSQL 17 in Docker, runs the tests
  against PostgreSQL on it, and stops it. It needs Docker and is not part of
  `check`; it is the way to a database for `ci` when you have none.
- `just test-postgres-tls-docker` starts PostgreSQL 17 in Docker with TLS, after
  `scripts/postgres-tls-certs.sh` has made a throwaway CA and certificates in a
  temporary directory, and runs the tests of the TLS to the database on it. It
  needs Docker and `openssl`, and is not part of `check` or `ci`; CI runs it as a
  step of its own.
- `just pre-push` is `branch-check`, `commit-msg-check`, then `ci`, so it
  needs a database too.

The whyshelf version is pinned once, as `whyshelf_version` in the `Justfile`;
the recipes refuse any other version and CI installs that one.

Report what was actually run; "I did not verify X" is a usable report, a green
claim resting on a recipe nobody ran is not.

## The books

A change goes through the documents under `books/` in the order below. The
declaration is `.whyshelf/books.toml`; `whyshelf guide write` says how to write
a document.

```text
issue
  -> A  intake      F (with `issues`), REQ grounds F, DEC serves REQ,
                    V checks DEC; all pending; `whyshelf check` clean;
                    commit the documents first
  -> maintainer approves F, REQ, DEC
  -> B  implement   inside the approved DEC; each commit carries
                    `Whyshelf-Within` and `Refs`
  -> C  verify      name the files under the V's `tests`;
                    `whyshelf stale` is empty
  -> maintainer approves V
  -> D  `just pre-push`, the same gate as CI
  -> E  pull request, CI, merge, close the issue
```

- **Intake (A).** The documents are written pending. A finding lists in
  `issues` each issue that works on it, as `#<n>`. One issue may need several
  decisions. An issue that existing documents already meet names them and adds
  its number to the finding's `issues`, which makes that finding's approval
  stale; the maintainer approves it again.
- **Implement (B).** A commit names the documents its change is within with a
  `Whyshelf-Within: <doc>, <doc>` trailer, and the issue with a `Refs #<n>` line.
  The issue must be open, and a finding of the named documents, of what they
  stand on, or of the verifications that check a decision among them, must list
  it in `issues`. Every document of that chain must be approved and hold; one
  the maintainer has retired, or set aside for a successor, is settled by that
  judgement and owes no approval.
- **Verify (C).** A verification names in `tests` the tests it runs or, for
  `method = "review"`, the source it reads. A file under `crates/` or `scripts/`
  (crate manifests apart) that no verification names fails `whyshelf check`. A
  change to a file that another verification names names that verification too
  and has it approved again.
- **Main** is entered only by a pull request. On a push, CI checks the pushed
  range as a tree; the ties to documents and to an issue are checked on the pull
  request.

A change that touches only paths that need no document needs no trailer. The
paths are `NO_DOCUMENT_PATHS` at the top of `scripts/books-gate.sh`, the one
place that lists them.

A file under the cover that cannot be named yet is exempted by the maintainer,
which is a record in `.whyshelf/ledger/`:
`whyshelf judge exempt --artifact <file> --from verification.tests --reason '<why>'`.
The exemption survives edits of the file and is reported as no longer needed once
a verification names it. The gate fails a change to an exempt file until a
verification names it, because no document reaches it and the trailer cannot
say what the change touches.

### Approval

The maintainer approves, exempts and withdraws. The rule used to be that an
agent does not approve; it is changed, and the change stays written here so that
nobody reverts it unseen. An agent that the maintainer has put in charge of a
whole issue may run the approval command in the maintainer's name, with
`--ran-by <agent>`, and only when the document is as the issue and the settled
decisions say; anything outside that goes to the maintainer. The agent that
implements, and its sub agents, never approve. Approve a document only once it
was read, with a reason that says why it holds.

## Documentation

The documentation is the rustdoc, and nothing else: there is no `docs/`
directory, and a reader needs `cargo doc` and the code, no more. When two texts
disagree the code wins, and after that the doc comment: a comment contradicting
an issue is a finding about the issue. `just check` builds the docs with
warnings denied, so a broken link fails it.

The reasons are kept apart from it: what was found, what is required, what was
decided and how it is checked are whyshelf documents under `books/`, declared
in `.whyshelf/books.toml`. The rustdoc states the contract as it is; a book
states why. [The books](#the-books) says how a change goes through them.

What goes where:

- **Crate doc** of the umbrella crate (`crates/sesslog/src/lib.rs`, the one
  users depend on): what the project is, a glossary of its words, one worked
  example of use from start to end, a map of which crate and module holds which
  topic, a diagram of the layers and of the dependencies between the crates,
  and the sections Security (the trust boundary, what is read from the
  environment), Compatibility (what a version promises) and Limitations (what
  it does not do, and what is known not to work).
- **Module doc** (`//!` at the top of each module): what the module is for, a
  diagram of the flow through it (the write path and the read path when they
  differ), the invariants it keeps, and what each of its errors means and how
  to fix it.
- **Command line** (a section of the umbrella crate's doc): the commands with
  an example each, the output format, and the exit codes and what each one
  promises. The command is the umbrella package's own binary (`src/main.rs`,
  behind the default `cli` feature), named as the library is, so `cargo doc`
  leaves the binary out (`doc = false`) and this section is where its use is
  read.

The command lives in the umbrella package so that users have one name, for
the library and for `cargo install`. What only the command needs is an
optional dependency of the `cli` feature (Cargo has no per-target
dependencies), and a library user writes `default-features = false`. A daemon
of the same user is a subcommand; a server that someone hosts for others is a
package of its own, `sesslog-server`, with its own binary.

Diagrams are ASCII in a ` ```text ` block, so they read the same in the
source and in `cargo doc`. Write about this project only: no state of a task in
progress, no names or details of other projects, no private context. Those go
in the issue or the commit message.

Four rules for writing that prose.

**State a rule once, where the thing it constrains is defined.** Everywhere
else, link to that statement and write only what this site adds — why it is an
instance of the rule, and what follows here. A second full statement is the copy
nobody edits the day the rule moves.

**Do not write the state of the tree where nothing maintains it.** "Not yet",
"neither has one", "the only caller" are true when written and go false in
silence. Keep the rule and cut the clause about today.

**A number describing a list belongs in the file holding the list, or nowhere.**
The list is the answer and the number is a copy of it. Point at the list
instead.

**A sentence recording that a rule changed stays.** It is a constraint written
in the past tense, and it is what stands between the next reader and undoing the
rule. The test is whether deleting it lets somebody repeat the mistake. If
deleting it costs nothing it is a report on how a change went, and that belongs
in the commit message.

A decision that outlives a single change is written in the doc of the code it
constrains, with the measurement that settled it.

## Preferred commit format

```text
<subject: what changed, one line>

<prose: the problem, why this fix and not the alternative, what it
cost. This is where the reasoning lives.>

Verified: <the recipes actually run, and their outcome>

Refs #<issue>

Whyshelf-Within: <doc>, <doc>
```

- The `Whyshelf-Within` line names the documents the change is within. It is the
  last paragraph of the message, alone, because git reads a trailer only there
  and `books-gate` fails on a line git does not read. It is left out only where
  [The books](#the-books) says no document is needed.

- No AI attribution of any kind — no `Co-Authored-By`, no "Generated with", no
  `Signed-off-by`. `just commit-msg-check` looks for them.
- A message is checked before its commit exists, not on the finished branch:
  the hook of `just hooks-install` runs `just commit-msg-file-check <file>` on
  every commit, and the recipe can be run on a message file by hand. It asks
  for a subject of one line, the `Refs #<n>` line, no attribution, no CI skip
  keyword, and a `Whyshelf-Within` trailer when a staged path needs a
  document. A merge or a revert that git words itself is asked only for the
  two things no message may carry. Whether the named documents are approved is
  `books-gate`'s to say, on the branch.
- `cargo fmt` output and clippy fixes go in their own commits, separate from
  behaviour changes.
- Update `CHANGELOG.md` under `## [Unreleased]` as its own commit.
- Never commit working notes, another checkout, or local agent state; `.gitignore` names them. If a commit needs `git add -f`, stop:
  something is filed wrong.
- A pull request title reaches `main`'s merge commit, and GitHub reads a CI skip
  keyword there the same way it reads one in a message: the run is skipped, its
  checks stay _pending_ rather than failing, and nothing looks wrong. Write "the
  skip keyword" instead, or name the mechanism. `just title-check '<title>'`
  looks for one; run it on the title before `gh pr create`.

## Working with coding agents — the recommended pattern

What this repository tells an agent is `AGENTS.md`, at the root, in the open and
under the name other coding agents already read. What an agent session leaves
behind — personal instructions, local settings — is not tracked; `.gitignore`
takes it.

If you develop here with a coding agent, the loop that works is:

```text
issue -> just worktree-new -> intake: write the documents
      -> maintainer approves F, REQ, DEC
      -> implement
      -> name the files in V -> just check, whyshelf stale is empty
      -> maintainer approves V
      -> review locally
      -> commit
      -> git fetch origin -> just pre-push
      -> write the PR body to a file -> hand over push/PR
```

The stages with the documents are described in [The books](#the-books).

Review the change locally before it goes up, by a person or by an AI agent —
whichever you have. Three questions are worth asking of every diff: does it do
what its issue asked, may everything in it be published
([PUBLIC_DEVELOPMENT.md](PUBLIC_DEVELOPMENT.md#agent-publication-check)), and
are the comments beside the code still true. Say in the PR body who or what
reviewed it, or that nobody did.

Releases and publishes (crates, the repository's own settings) are performed by
a human hand.

## Pull requests

An agent's part ends with everything that does not write to anything remote, and
that includes the gate:

1. `git fetch origin`, then `just pre-push` — the agent runs both
   ([Verification](#verification) says what it runs). None of it writes to
   anything remote, so being denied `git push` is no reason to skip it. Report
   the result.
2. **Write the PR body to a file** outside the tree, and say where it is — so
   that the command handed over can be `--body-file <path>` and the human reads
   the same bytes that will be posted. Where the file lives is your setup's
   choice; that it is a file, and not a summary in the chat, is the rule.
3. Hand over the literal commands. These two are the only ones that write to
   anything remote:

   ```bash
   git push -u origin <branch>
   gh pr create --base main --head <branch> \
     --title "<subject>" --body-file <path>
   ```

The PR body records what changed, what was verified — or a statement that
it was not — and what it
deliberately does not cover, under the same disclosure policy as everything
else.
