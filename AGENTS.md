# sesslog — pointers for coding agents

- What the project is and promises, and the crate layout: [README.md](README.md)
- Disclosure policy — read before anything ships:
  [PUBLIC_DEVELOPMENT.md](PUBLIC_DEVELOPMENT.md)
- Issue, branch, commit and PR conventions:
  [CONTRIBUTING.md](CONTRIBUTING.md)
- Security reports: [SECURITY.md](SECURITY.md)
- Findings, requirements, decisions and verifications: whyshelf, under
  `books/` (declared in `.whyshelf/books.toml`, approvals in
  `.whyshelf/ledger/`). A change goes through them in the order
  [CONTRIBUTING.md](CONTRIBUTING.md#the-books) gives, and who approves is
  [there](CONTRIBUTING.md#approval); the implementing agent never does.
- Everything else is RustDoc (`cargo doc`), with no `docs/` directory:
  concepts, design, flow diagrams, configuration and file formats, command
  usage and known limits are in the crate and module docs. Code documentation
  outranks stale issue text.
  [CONTRIBUTING.md](CONTRIBUTING.md#documentation) says what goes where.
- Never work on `main`; one branch per issue, cut from `origin/main` after a
  fetch. `just worktree-new <type> <slug>` from the main checkout does that and
  runs `just branch-check`.
- `just check` is green while working and `just pre-push` before a hand-over.
  [CONTRIBUTING.md](CONTRIBUTING.md#verification) says what each runs.
- Review a change locally before it goes up — by a person or an AI agent — and
  say in the PR body who or what reviewed it.
  [CONTRIBUTING.md](CONTRIBUTING.md#working-with-coding-agents--the-recommended-pattern)
  lists the questions a review answers.
