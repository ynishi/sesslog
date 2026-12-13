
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

# The tests against PostgreSQL (the store's and the service's, and the binary's
# against a server without TLS), which `cargo test` lists as ignored. They run
# against the database SESSLOG_TEST_DATABASE_URL names. Without it this says the
# store was not tested, and fails only when `require_database` is "yes". The
# `tls_server_` tests of `postgres_tls` need a server with TLS and are skipped
# here: `test-postgres-tls-docker` runs them.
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
    cargo test -p sesslog-server --test postgres_contract --test postgres_service --test postgres_tls -- --ignored --skip tls_server_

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

# Starts PostgreSQL 17 in Docker with TLS and runs the `tls_server_` tests of the
# binary against it, then stops it. `scripts/postgres-tls-certs.sh` makes a
# throwaway CA, a certificate for `localhost` and an expired one of the same CA
# in a temporary directory, which is removed at the end; nothing is committed.
# The tests run twice: all but the expired-certificate one, then, after the
# server is reloaded with the expired certificate, that one alone. Needs Docker
# and openssl; `check` does not run it, CI does.
test-postgres-tls-docker:
    #!/usr/bin/env bash
    set -euo pipefail
    expired=tls_server_an_expired_certificate_is_refused
    certs="$(mktemp -d)"
    container=""
    cleanup() {
        rm -rf "$certs"
        if [ -n "$container" ]; then
            docker stop "$container" >/dev/null
        fi
    }
    trap cleanup EXIT
    bash scripts/postgres-tls-certs.sh "$certs"
    # A key must belong to the user the server runs as and be readable by it
    # alone, which a mounted file is not: the container's root copies the files
    # first, then starts the server as the image does.
    container="$(docker run --rm -d \
        -e POSTGRES_HOST_AUTH_METHOD=trust \
        -v "$certs:/certs:ro" \
        -p 127.0.0.1::5432 \
        --entrypoint bash postgres:17 -c '
            set -e
            install -d -o postgres -g postgres -m 700 /etc/sesslog-tls
            install -o postgres -g postgres -m 600 \
                /certs/server.crt /certs/server.key /certs/expired.crt /certs/expired.key \
                /etc/sesslog-tls/
            exec docker-entrypoint.sh postgres \
                -c ssl=on \
                -c ssl_cert_file=/etc/sesslog-tls/server.crt \
                -c ssl_key_file=/etc/sesslog-tls/server.key
        ')"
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
        echo "test-postgres-tls-docker: PostgreSQL did not become ready" >&2
        exit 1
    fi
    port="$(docker port "$container" 5432/tcp | head -n 1 | sed 's/.*://')"
    export SESSLOG_TEST_TLS_DATABASE_URL="postgres://postgres@localhost:${port}/postgres"
    export SESSLOG_TEST_TLS_CA_FILE="$certs/ca.crt"
    cargo test -p sesslog-server --test postgres_tls -- --ignored tls_server_ --skip "$expired"
    # The expired pair replaces the files the server was started with, and the
    # server reloads them without a restart. The paths cannot be changed instead:
    # they were given on the command line, which outranks `ALTER SYSTEM`. The
    # server has taken the new files once a new session sees a later load time:
    # the postmaster reads its configuration, then its TLS files, before it
    # starts another backend.
    before="$(docker exec "$container" psql -h 127.0.0.1 -U postgres -Atc 'SELECT pg_conf_load_time()')"
    docker exec -u postgres "$container" cp /etc/sesslog-tls/expired.crt /etc/sesslog-tls/server.crt
    docker exec -u postgres "$container" cp /etc/sesslog-tls/expired.key /etc/sesslog-tls/server.key
    docker exec "$container" psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -Atc 'SELECT pg_reload_conf()' >/dev/null
    reloaded=no
    for _ in $(seq 1 30); do
        later="$(docker exec "$container" psql -h 127.0.0.1 -U postgres -Atc \
            "SELECT pg_conf_load_time() > '$before'::timestamptz" || true)"
        if [ "$later" = t ]; then
            reloaded=yes
            break
        fi
        sleep 1
    done
    if [ "$reloaded" != yes ]; then
        echo "test-postgres-tls-docker: PostgreSQL did not reload the expired certificate" >&2
        exit 1
    fi
    # A reload that refuses the new files keeps the old ones and says so in the
    # server's log; the load time moves on all the same.
    # Read whole, not piped: under pipefail a `grep -q` that stops early would
    # make the pipe fail and hide the match.
    server_log="$(docker logs "$container" 2>&1)"
    if [[ "$server_log" == *"SSL configuration was not reloaded"* ]]; then
        echo "test-postgres-tls-docker: PostgreSQL refused the expired certificate's files" >&2
        exit 1
    fi
    cargo test -p sesslog-server --test postgres_tls -- --ignored --exact "$expired"

# The deployment: the image, the migration, the grants and `fly deploy`. The
# crate doc of sesslog-server, section Deployment, is the walk-through (a first
# deployment, the provider's URL, an upgrade). These recipes read the owner's
# connection from the libpq variables PGHOST, PGPORT, PGUSER, PGPASSWORD and
# PGDATABASE in the shell, as shell variables and never through `just`'s
# interpolation, so no secret is on a command line or in a trace.

# Builds the image of the service once, for linux/amd64, and runs its binary
# with `--version`. The Rust version is the channel of rust-toolchain.toml, the
# one place it is written; the Dockerfile takes it as a build argument. Does not
# push. CI runs this recipe.
image-build tag="sesslog-server:local":
    #!/usr/bin/env bash
    set -euo pipefail
    tag="{{tag}}"
    rust_version="$(grep -E '^channel[[:space:]]*=' rust-toolchain.toml | sed -E 's/^[^"]*"([^"]*)".*/\1/' || true)"
    if [ -z "$rust_version" ]; then
        echo "image-build: no channel found in rust-toolchain.toml" >&2
        exit 1
    fi
    docker build --platform linux/amd64 --build-arg "RUST_VERSION=$rust_version" -t "$tag" .
    docker run --rm --platform linux/amd64 "$tag" --version

# Runs `migrate` in the image, as the owner. The URL is bare, so the connection
# comes from the owner's libpq variables, which are passed by name and so never
# appear on a command line. PGPORT is optional: unset on the host, it passes
# nothing.
deploy-migrate tag:
    #!/usr/bin/env bash
    set -euo pipefail
    missing=""
    for v in PGHOST PGUSER PGPASSWORD PGDATABASE; do
        if [ -z "${!v:-}" ]; then
            missing="$missing $v"
        fi
    done
    if [ -n "$missing" ]; then
        echo "deploy-migrate: the owner's connection is not set; missing:$missing" >&2
        exit 1
    fi
    SESSLOG_SERVER_DATABASE_URL=postgres:// docker run --rm --platform linux/amd64 \
        -e SESSLOG_SERVER_DATABASE_URL -e PGHOST -e PGPORT -e PGUSER -e PGPASSWORD -e PGDATABASE \
        "{{tag}}" migrate

# Gives the runtime role its grants, as the owner; the script is idempotent, so
# it runs after every migration. It stops on the first error and is one
# transaction. psql 16 or later: `verify-full` against the system's roots,
# which are set for psql's process alone and never exported.
deploy-grants:
    #!/usr/bin/env bash
    set -euo pipefail
    missing=""
    for v in PGHOST PGUSER PGPASSWORD PGDATABASE; do
        if [ -z "${!v:-}" ]; then
            missing="$missing $v"
        fi
    done
    if [ -n "$missing" ]; then
        echo "deploy-grants: the owner's connection is not set; missing:$missing" >&2
        exit 1
    fi
    PGSSLMODE=verify-full PGSSLROOTCERT=system psql -X -v ON_ERROR_STOP=1 --single-transaction \
        -f crates/sesslog-server/sql/runtime_grants.sql

# Build, migrate, grants, push and deploy, back to back, from a clean tree: the
# image is tagged with the commit, so what is deployed is what is committed.
# Needs the owner's variables (see above) and `fly` signed in.
deploy app:
    #!/usr/bin/env bash
    set -euo pipefail
    app="{{app}}"
    if ! [[ "$app" =~ ^[a-z0-9-]+$ ]]; then
        echo "deploy: the app name must match ^[a-z0-9-]+\$" >&2
        exit 1
    fi
    if [ -n "$(git status --porcelain)" ]; then
        echo "deploy: the working tree is not clean; commit or stash first" >&2
        exit 1
    fi
    tag="registry.fly.io/$app:$(git rev-parse HEAD)"
    migrated=no
    # The migrated database refuses the previous image, so a failure after the
    # migration is not rolled back: it is fixed forward.
    on_exit() {
        status=$?
        if [ "$status" -ne 0 ] && [ "$migrated" = yes ]; then
            echo "deploy: failed after the migration; the database is migrated and refuses the previous image, so fix forward and run 'just deploy $app' again" >&2
        fi
    }
    trap on_exit EXIT
    just image-build "$tag"
    just deploy-migrate "$tag"
    migrated=yes
    just deploy-grants
    fly auth docker
    docker push "$tag"
    fly deploy --app "$app" --config fly.toml --image "$tag" --ha=false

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

