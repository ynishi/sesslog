
# `check` is green while working; `ci` is `check` plus the branch gate, and CI
# and `pre-push` both run `ci`, so a gate added to `check` or `ci` is picked up
# by both without a second edit.
#
# The tests against PostgreSQL (the store's and the service's) need a database,
# which SESSLOG_TEST_DATABASE_URL names. `check` runs them when it is set, and
# otherwise says the store was not tested and goes on; `ci` runs `check` with
# `require_database` set to "yes", so it fails without a database. A database
# is one `just test-postgres-docker` away.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The one place the whyshelf version is pinned; CI reads it from here.
whyshelf_version := "0.5.0"

# Whether `rust-test-postgres` fails when no database is named: "no" while
# working, "yes" for the gate before a hand-over (set by `ci`).
require_database := "no"

default:
    @just --list

# Green while working: everything that does not depend on the branch's history.
check: rust-fmt-check rust-clippy rust-test rust-test-postgres rust-doc deny books-check

# What CI runs: `check` with the database required, then the branch's ties to
# documents and an issue.
ci:
    just require_database=yes check
    just books-gate

rust-fmt-check:
    cargo fmt --all -- --check

# Clippy and rustdoc run with the default features and with all features, so a
# feature added later is in the second set without an edit. This assumes
# features are additive; the default run is kept for code under
# `cfg(not(feature = ...))`. With the default features clippy leaves out the
# test targets: building them merges in the features that dev-dependencies ask
# for, and the run would no longer be the default set.
rust-clippy:
    cargo clippy --workspace -- -D warnings
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# The rustdoc is the documentation, so a warning in it (a broken link) fails.
# The default set runs last, so the docs left behind are those docs.rs builds.
rust-doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

rust-test:
    cargo test --workspace

# The tests against PostgreSQL (the store's and the service's), which `cargo test`
# lists as ignored. They run against the database SESSLOG_TEST_DATABASE_URL
# names. Without it this says the store was not tested, and fails only when
# `require_database` is "yes".
rust-test-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${SESSLOG_TEST_DATABASE_URL:-}" ]; then
        echo "rust-test-postgres: SESSLOG_TEST_DATABASE_URL is not set; the PostgreSQL store was not tested" >&2
        if [ "{{require_database}}" = "yes" ]; then
            echo "rust-test-postgres: run 'just test-postgres-docker', or point SESSLOG_TEST_DATABASE_URL at a PostgreSQL server" >&2
            exit 1
        fi
        exit 0
    fi
    cargo test -p sesslog-server --test postgres_contract --test postgres_service -- --ignored

# Starts PostgreSQL 17 in Docker, runs the tests against PostgreSQL (the store's
# and the service's) on it, and stops it when they end. Needs Docker; `check` does not run it.
test-postgres-docker:
    #!/usr/bin/env bash
    set -euo pipefail
    container="$(docker run --rm -d -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1::5432 postgres:17)"
    trap 'docker stop "$container" >/dev/null' EXIT
    # Over TCP: the server that starts while the image initialises listens on a
    # socket only, and a check over the socket would pass too early.
    ready=no
    for _ in $(seq 1 60); do
        if docker exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
            ready=yes
            break
        fi
        sleep 1
    done
    if [ "$ready" != yes ]; then
        echo "test-postgres-docker: PostgreSQL did not become ready" >&2
        exit 1
    fi
    port="$(docker port "$container" 5432/tcp | head -n 1 | sed 's/.*://')"
    SESSLOG_TEST_DATABASE_URL="postgres://postgres@127.0.0.1:${port}/postgres" \
        just require_database=yes rust-test-postgres

deny:
    cargo deny check

# The shelf is sound and in form; an approval gone stale is not asked here.
books-check:
    bash scripts/books-gate.sh check {{whyshelf_version}}

# The branch is tied to approved documents and to an open issue; needs `gh` signed in.
books-gate:
    bash scripts/books-gate.sh branch {{whyshelf_version}}

# One worktree per issue, cut from a freshly fetched origin/main.
worktree-new type slug:
    git fetch origin
    git worktree add .worktrees/{{slug}} -b {{type}}/{{slug}} origin/main
    cd .worktrees/{{slug}} && just branch-check

# Refuses main, and a branch that does not contain origin/main.
branch-check:
    #!/usr/bin/env bash
    set -euo pipefail
    branch="$(git rev-parse --abbrev-ref HEAD)"
    if [ "$branch" = "main" ]; then
        echo "branch-check: on main; cut a branch with 'just worktree-new'" >&2
        exit 1
    fi
    if git rev-parse --verify --quiet origin/main >/dev/null; then
        git merge-base --is-ancestor origin/main HEAD || {
            echo "branch-check: $branch does not contain origin/main; rebase or recut" >&2
            exit 1
        }
    fi
    echo "branch-check: $branch ok"

# Commit messages on this branch carry no AI attribution (CONTRIBUTING.md).
commit-msg-check:
    #!/usr/bin/env bash
    set -euo pipefail
    range="origin/main..HEAD"
    git rev-parse --verify --quiet origin/main >/dev/null || range="HEAD"
    if git log --format=%B "$range" | grep -inE '^(co-authored-by|signed-off-by):|generated with'; then
        echo "commit-msg-check: attribution lines found in $range" >&2
        exit 1
    fi
    echo "commit-msg-check: $range ok"

# The gate before a hand-over: run it after the last commit, over the tree
# that is actually handed over.
pre-push: branch-check commit-msg-check ci

