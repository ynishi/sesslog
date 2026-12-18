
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

# What a commit message must not carry, as `grep -E` patterns read without
# regard to case: an AI attribution, and a keyword that makes GitHub skip the
# CI run. One place, read by every recipe that checks a message or a title.
attribution_pattern := '^(co-authored-by|signed-off-by):|generated with'
skip_keyword_pattern := '\[(skip ci|ci skip|no ci|skip actions|actions skip)\]|^skip-checks:[[:space:]]*true'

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
# deployment, the provider's URL, an upgrade). What needs the owner's role (the
# migration, the grants, the pruning of audit events) runs as a one-off machine
# of a second app, the job's app, whose secrets are the owner's connection
# (DEC-32); `scripts/fly-job.sh` starts it, waits for it and reads its exit code.
# These recipes hold no database credential and connect to no database: the
# operator's machine calls `fly` and `docker`, and nothing else.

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

# Checks that the job's app is there and holds the owner's connection: the names
# of its secrets (never their values) must include the five this needs, which
# `migrate`, `grant` and `admin audit prune` read (a bare URL, and libpq's
# variables for the parts). PGPORT is optional. Prints nothing but what is
# missing. `fly secrets list --json` spells the field `name` (older flyctl:
# `Name`).
[private]
check-job-app job_app:
    #!/usr/bin/env bash
    set -euo pipefail
    job_app="{{job_app}}"
    listed="$(fly secrets list --app "$job_app" --json)"
    names="$(jq -r '.[] | (.name // .Name)' <<<"$listed")"
    missing=""
    for v in SESSLOG_SERVER_DATABASE_URL PGHOST PGUSER PGPASSWORD PGDATABASE; do
        if ! grep -qx "$v" <<<"$names"; then
            missing="$missing $v"
        fi
    done
    if [ -n "$missing" ]; then
        echo "the job's app $job_app does not hold the owner's connection; its secrets lack:$missing" >&2
        echo "give it once, as the crate doc of sesslog-server says (A first deployment)" >&2
        exit 1
    fi

# Everything that can fail without touching the database, then the database:
# from a clean tree, the image is tagged with the commit, so what is deployed is
# what is committed. `<app>` is the service's app and `<job-app>` the app whose
# secrets are the owner's connection and which has no machine of its own. In
# this order (DEC-31, DEC-32):
#
#   1. the tree is clean and both app names are in form;
#   2. `fly auth whoami`, `fly status` of the service's app, and the secret names
#      of the job's app (what the jobs need);
#   3. the image is built;
#   4. the image is pushed to the registry (deployed nowhere);
#   5. `migrate`, then `grant`, each as a job on the platform from that image
#      (scripts/fly-job.sh), in the region of the service's machine, or the
#      `primary_region` of fly.toml before the service has one;
#   6. `fly deploy`.
#
# A failure in 1 to 4 has changed no database. The push is before the migration
# because it is where an expired login is met. A failure in 5 or 6 leaves the
# previous image running, and able to start again: a service starts on a
# database with later migrations (the doc of sesslog-server, An upgrade), so the
# recipe is run again, or the previous image is deployed again. Needs `fly`
# signed in, `docker`, `jq` and `git`; holds no database credential.
deploy app job-app:
    #!/usr/bin/env bash
    set -euo pipefail
    app="{{app}}"
    job_app="{{job-app}}"
    for name in "$app" "$job_app"; do
        if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
            echo "deploy: an app name must match ^[a-z0-9-]+\$ ($name)" >&2
            exit 1
        fi
    done
    if [ -n "$(git status --porcelain)" ]; then
        echo "deploy: the working tree is not clean; commit or stash first" >&2
        exit 1
    fi
    fly auth whoami
    fly status --app "$app"
    just check-job-app "$job_app"
    # The region of the jobs: where the service's machine is, so they are near
    # the database it is near. Before the first deployment the service has no
    # machine, and the region is the one fly.toml names.
    region="$(fly machine list --app "$app" --json | jq -r '(. // []) | map(.region) | .[0] // empty')"
    if [ -z "$region" ]; then
        region="$(sed -nE 's/^primary_region[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' fly.toml | head -n 1)"
        if [ -z "$region" ] || [ "$region" = "your-region" ]; then
            echo "deploy: the service has no machine yet and fly.toml names no region (primary_region is '${region:-unset}'); set it to the region of the database" >&2
            exit 1
        fi
    fi
    tag="registry.fly.io/$app:$(git rev-parse HEAD)"
    migrated=no
    # A failure after the migration leaves the database migrated and the running
    # service as it was: the service starts on a database with later migrations.
    on_exit() {
        status=$?
        if [ "$status" -ne 0 ] && [ "$migrated" = yes ]; then
            echo "deploy: failed after the migration; the database is migrated, the running service goes on and can start again, and the image is pushed: run 'just deploy $app $job_app' again" >&2
        fi
    }
    trap on_exit EXIT
    just image-build "$tag"
    fly auth docker
    docker push "$tag"
    bash scripts/fly-job.sh "$job_app" "$tag" migrate "$region" -- migrate
    migrated=yes
    bash scripts/fly-job.sh "$job_app" "$tag" grant "$region" -- grant
    fly deploy --app "$app" --config fly.toml --image "$tag" --ha=false

# Deletes the audit events older than `keep-days` days (the binary's default,
# 365, when it is not given), as a job on the platform with the owner's role,
# from the image the service runs now: the pruning is the version that is
# deployed, in its region. Nothing prunes on its own. Refuses when the service
# has no machine or its machines do not all run one image (a deploy is under
# way). The count it deletes is in the log it prints.
audit-prune app job-app keep-days="":
    #!/usr/bin/env bash
    set -euo pipefail
    app="{{app}}"
    job_app="{{job-app}}"
    keep_days="{{keep-days}}"
    for name in "$app" "$job_app"; do
        if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
            echo "audit-prune: an app name must match ^[a-z0-9-]+\$ ($name)" >&2
            exit 1
        fi
    done
    if [ -n "$keep_days" ] && ! [[ "$keep_days" =~ ^[0-9]+$ ]]; then
        echo "audit-prune: keep-days must be a whole number of days" >&2
        exit 1
    fi
    fly auth whoami
    just check-job-app "$job_app"
    machines="$(fly machine list --app "$app" --json)"
    images="$(jq -r '(. // []) | map(.config.image) | unique | .[]' <<<"$machines")"
    if [ -z "$images" ]; then
        echo "audit-prune: $app has no machine, so there is no image to run" >&2
        exit 1
    fi
    if [ "$(wc -l <<<"$images")" -ne 1 ]; then
        echo "audit-prune: the machines of $app do not all run one image (a deploy may be under way); try again when it has ended:" >&2
        echo "$images" >&2
        exit 1
    fi
    region="$(jq -r '(. // []) | map(.region) | .[0]' <<<"$machines")"
    arguments=(admin audit prune)
    if [ -n "$keep_days" ]; then
        arguments+=(--keep-days "$keep_days")
    fi
    bash scripts/fly-job.sh "$job_app" "$images" audit-prune "$region" -- "${arguments[@]}"

# The image a job runs from and the region it runs in, as `<image> <region>` on
# one line, for `first-key` and `admin-job` (DEC-33). The image is the one named,
# or else the one the service's machines all run: it refuses when there is no
# machine, or the machines do not all run one image (a deploy is under way). The
# region is the service's machine's, or the `primary_region` of fly.toml before
# the service has one. It starts nothing and prints nothing else.
[private]
job-target app image="":
    #!/usr/bin/env bash
    set -euo pipefail
    app="{{app}}"
    image="{{image}}"
    machines="$(fly machine list --app "$app" --json)"
    region="$(jq -r '(. // []) | map(.region) | .[0] // empty' <<<"$machines")"
    if [ -z "$region" ]; then
        region="$(sed -nE 's/^primary_region[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' fly.toml | head -n 1)"
        if [ -z "$region" ] || [ "$region" = "your-region" ]; then
            echo "the service $app has no machine yet and fly.toml names no region (primary_region is '${region:-unset}'); set it to the region of the database" >&2
            exit 1
        fi
    fi
    if [ -z "$image" ]; then
        images="$(jq -r '(. // []) | map(.config.image) | unique | .[]' <<<"$machines")"
        if [ -z "$images" ]; then
            echo "$app has no machine, so there is no image to run: name the image to run" >&2
            exit 1
        fi
        if [ "$(wc -l <<<"$images")" -ne 1 ]; then
            echo "the machines of $app do not all run one image (a deploy may be under way); try again when it has ended:" >&2
            echo "$images" >&2
            exit 1
        fi
        image="$images"
    fi
    echo "$image $region"

# Runs `sesslog-server admin <arguments>` as a job on the platform with the
# owner's role, from the image the service runs now (DEC-33): what reaches
# beyond one vault or needs no key. For instance
#
#   just admin-job <app> <job-app> key list [--vault <uuid>]
#   just admin-job <app> <job-app> key revoke <key-id>
#   just admin-job <app> <job-app> audit list [--vault <uuid>] [--before <id>] [--limit <n>]
#
# The job prints what the command printed, which is in the platform's log:
# key ids, labels, prefixes, times and events, and never a token or a hash. It
# refuses `key first`, which `first-key` runs with the checks of its own, and
# `audit prune`, which `audit-prune` runs. Holds no database credential; the
# operator's machine calls `fly` and nothing else.
[positional-arguments]
admin-job app job-app *arguments:
    #!/usr/bin/env bash
    set -euo pipefail
    app="$1"
    job_app="$2"
    shift 2
    for name in "$app" "$job_app"; do
        if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
            echo "admin-job: an app name must match ^[a-z0-9-]+\$ ($name)" >&2
            exit 1
        fi
    done
    if [ "$#" -eq 0 ]; then
        echo "admin-job: no command: give the arguments of 'sesslog-server admin', such as 'key list'" >&2
        exit 1
    fi
    # Whether the word `after` comes later in the arguments than the word `first`.
    comes_after() {
        local first="$1" after="$2" seen=no word
        shift 2
        for word in "$@"; do
            if [ "$seen" = yes ] && [ "$word" = "$after" ]; then
                return 0
            fi
            if [ "$word" = "$first" ]; then
                seen=yes
            fi
        done
        return 1
    }
    if comes_after key first "$@"; then
        echo "admin-job: 'key first' is run by 'just first-key', which draws the token and keeps it off the platform" >&2
        exit 1
    fi
    if comes_after audit prune "$@"; then
        echo "admin-job: 'audit prune' is run by 'just audit-prune'" >&2
        exit 1
    fi
    fly auth whoami
    just check-job-app "$job_app"
    target="$(just job-target "$app")"
    image="${target%% *}"
    region="${target##* }"
    bash scripts/fly-job.sh "$job_app" "$image" admin-job "$region" -- admin "$@"

# The first admin key of a vault (DEC-33): the token is drawn on this machine and
# never leaves it, and the job on the platform stores what the service keeps of
# it, only while the vault has no admin key that is usable. In this order:
#
#   1. the names are in form, `fly` is signed in, and the job's app holds the
#      owner's connection; the image is the one the service's machine runs (or
#      the one named, when the service has no machine yet);
#   2. `key draw` runs in that image with Docker and `--network none`: no
#      network and no database. Its two lines are the token and its digest;
#   3. the token is shown, once, before anything is started on the platform;
#   4. `admin key first` runs as a job with the digest alone (the token is on no
#      command line and in no log);
#   5. the recipe says whether the key is stored (the job passed), or that it is
#      not known to be stored, or that nothing was stored (the vault has a usable
#      admin key, which the job's log says).
#
# The token is shown whatever the job's outcome, since a job can fail after its
# transaction committed (its exit event missing, its time run out), and a token
# dropped then would leave a vault with an admin key nobody holds. A key stored
# unseen is found with `just admin-job <app> <job-app> key list --vault <uuid>`
# and revoked with `key revoke <key-id>`. Needs `fly` signed in, `docker`, `jq`;
# holds no database credential and sets no database URL. The image to name is
# for a service with no machine yet, the one `just deploy` pushed.
[positional-arguments]
first-key app job-app vault label image="":
    #!/usr/bin/env bash
    set -euo pipefail
    app="$1"
    job_app="$2"
    vault="$3"
    label="$4"
    image="${5:-}"
    for name in "$app" "$job_app"; do
        if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
            echo "first-key: an app name must match ^[a-z0-9-]+\$ ($name)" >&2
            exit 1
        fi
    done
    if ! [[ "$vault" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        echo "first-key: the vault is a UUID in its hyphenated form ($vault)" >&2
        exit 1
    fi
    if [ -z "$label" ]; then
        echo "first-key: the label is empty" >&2
        exit 1
    fi
    fly auth whoami
    just check-job-app "$job_app"
    target="$(just job-target "$app" "$image")"
    image="${target%% *}"
    region="${target##* }"
    fly auth docker
    drawn="$(docker run --rm --platform linux/amd64 --network none "$image" key draw)"
    token="$(sed -nE 's/^token (slk_[a-z0-9]{1,16}_[A-Za-z0-9_-]{43})$/\1/p' <<<"$drawn")"
    digest="$(sed -nE 's/^digest (slk_[a-z0-9]{1,16}_[A-Za-z0-9_-]{8}\.[0-9a-f]{64})$/\1/p' <<<"$drawn")"
    if [ -z "$token" ] || [ -z "$digest" ]; then
        echo "first-key: 'key draw' did not print a token and a digest; nothing was started on the platform" >&2
        exit 1
    fi
    echo "first-key: the token of the first admin key of vault $vault, shown once and kept nowhere else. It is the vault's key if the job below stores it:"
    echo
    echo "$token"
    echo
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    status=0
    bash scripts/fly-job.sh "$job_app" "$image" first-key "$region" -- \
        admin key first --vault "$vault" --label "$label" --digest "$digest" | tee "$log" || status=$?
    # With pipefail the status of the pipe is the script's, when it is not 0.
    if [ "$status" -eq 0 ]; then
        echo "first-key: the key is stored: the token above is the first admin key of vault $vault"
        exit 0
    fi
    if grep -qF "the vault has a usable admin key" "$log"; then
        echo "first-key: nothing was stored: vault $vault already has a usable admin key (the job's log names it), so the token above is no key's" >&2
    else
        echo "first-key: the job did not pass, and it is not known whether the key is stored: the token above is the first admin key of vault $vault if it is" >&2
        echo "first-key: look with 'just admin-job $app $job_app key list --vault $vault', and revoke a key you did not mean with 'key revoke <key-id>'" >&2
    fi
    exit 1

deny:
    cargo deny check

# The shelf is sound and in form; an approval gone stale is not asked here.
books-check:
    bash scripts/books-gate.sh check {{whyshelf_version}}

# The branch is tied to approved documents and to an open issue; needs `gh` signed in.
books-gate:
    bash scripts/books-gate.sh branch {{whyshelf_version}}

# One worktree per issue, cut from a freshly fetched origin/main. The hook that
# checks a commit's message is installed on the way, so that no worktree is
# without it.
worktree-new type slug:
    git fetch origin
    just hooks-install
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

# Commit messages on this branch carry no AI attribution and no CI skip keyword
# (CONTRIBUTING.md).
commit-msg-check:
    #!/usr/bin/env bash
    set -euo pipefail
    range="origin/main..HEAD"
    git rev-parse --verify --quiet origin/main >/dev/null || range="HEAD"
    if git log --format=%B "$range" | grep -inE '{{attribution_pattern}}'; then
        echo "commit-msg-check: attribution lines found in $range" >&2
        exit 1
    fi
    if git log --format=%B "$range" | grep -inE '{{skip_keyword_pattern}}'; then
        echo "commit-msg-check: a CI skip keyword found in $range" >&2
        exit 1
    fi
    echo "commit-msg-check: $range ok"

# A title before it is used: the subject of a commit, or the title of a pull
# request, which reaches main's merge commit. One line, not empty, and no CI
# skip keyword. Run it before `gh pr create`.
[positional-arguments]
title-check title:
    #!/usr/bin/env bash
    set -euo pipefail
    title="$1"
    if [ -z "${title//[[:space:]]/}" ]; then
        echo "title-check: the title is empty" >&2
        exit 1
    fi
    if [ "$(printf '%s\n' "$title" | wc -l)" -ne 1 ]; then
        echo "title-check: the title is more than one line" >&2
        exit 1
    fi
    if printf '%s\n' "$title" | grep -iqE '{{skip_keyword_pattern}}'; then
        echo "title-check: the title has a CI skip keyword; GitHub would skip the run" >&2
        exit 1
    fi
    echo "title-check: ok"

# The message of a commit that is about to be made, in a file: what
# `commit-msg-check` and `books-gate` would otherwise find only on the finished
# branch. The hook of `hooks-install` runs it on every commit. The paths it
# reads are the staged ones, so on an `--amend` it sees what the amend adds and
# not what the commit already held; the gate reads the whole branch. A merge or
# a revert that git words itself is asked only for what no message may carry.
# Whether the named documents are approved is still the gate's to say.
[positional-arguments]
commit-msg-file-check file:
    #!/usr/bin/env bash
    set -euo pipefail
    file="$1"
    failed=0
    problem() {
        echo "commit-msg-file-check: $*" >&2
        failed=1
    }
    [ -f "$file" ] || {
        echo "commit-msg-file-check: no file '$file'" >&2
        exit 1
    }
    # With `git commit -v` the file holds the diff below a scissors line; the
    # message ends there.
    message="$(sed '/^# -\{24\} >8 -\{24\}$/,$d' "$file" | tr -d '\r' | git stripspace --strip-comments)"
    subject="$(printf '%s\n' "$message" | sed -n 1p)"
    if printf '%s\n' "$message" | grep -inE '{{attribution_pattern}}' >&2; then
        problem "attribution lines found"
    fi
    if printf '%s\n' "$message" | grep -inE '{{skip_keyword_pattern}}' >&2; then
        problem "a CI skip keyword found"
    fi
    # A merge or a revert that git words itself is not a change of its own.
    case "$subject" in
        "Merge "* | "Revert "*)
            if [ "$failed" -ne 0 ]; then
                exit 1
            fi
            echo "commit-msg-file-check: git's own message; ok"
            exit 0
            ;;
        -*)
            # `just` would read it as an option of its own.
            problem "the subject starts with '-'"
            ;;
        *)
            just title-check "$subject" || failed=1
            ;;
    esac
    if [ -n "$(printf '%s\n' "$message" | sed -n 2p)" ]; then
        problem "the second line is not empty; the subject is one line"
    fi
    # The same form the gate reads on the branch.
    if ! printf '%s\n' "$message" | grep -qE '^Refs #[0-9]+'; then
        problem "no 'Refs #<n>' line"
    fi
    # Every Whyshelf-Within line must be one git reads as a trailer.
    lines="$(printf '%s\n' "$message" | grep -c '^Whyshelf-Within:' || true)"
    trailers="$(printf '%s\n' "$message" | git interpret-trailers --parse | grep -c '^Whyshelf-Within:' || true)"
    if [ "$lines" -gt "$trailers" ]; then
        problem "a Whyshelf-Within line is not read by git as a trailer; make it the last paragraph of the message"
    fi
    # The paths that need no document are listed in one place, the gate's
    # script; the list is read from there.
    list="$(sed -n '/^NO_DOCUMENT_PATHS=(/,/^)/p' scripts/books-gate.sh)"
    NO_DOCUMENT_PATHS=()
    eval "$list"
    if [ "${#NO_DOCUMENT_PATHS[@]}" -eq 0 ]; then
        echo "commit-msg-file-check: NO_DOCUMENT_PATHS was not found in scripts/books-gate.sh" >&2
        exit 1
    fi
    paths="$(git diff --cached --name-only --no-renames)"
    needs=()
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        matched=0
        for glob in "${NO_DOCUMENT_PATHS[@]}"; do
            # shellcheck disable=SC2053
            if [[ "$path" == $glob ]]; then
                matched=1
                break
            fi
        done
        [ "$matched" -eq 1 ] || needs+=("$path")
    done <<<"$paths"
    if [ "${#needs[@]}" -gt 0 ] && [ "$trailers" -eq 0 ]; then
        problem "no 'Whyshelf-Within' trailer, and these paths need a document: ${needs[*]}"
    fi
    if [ "$failed" -ne 0 ]; then
        exit 1
    fi
    echo "commit-msg-file-check: ok"

# Makes git run `commit-msg-file-check` on every commit: the hook goes into
# git's hooks directory, which the worktrees of a checkout share. The hook does
# nothing on a branch whose Justfile has no such recipe. A hook that is already
# there and is not this one is left alone, and the recipe fails.
hooks-install:
    #!/usr/bin/env bash
    set -euo pipefail
    hook="$(git rev-parse --path-format=absolute --git-path hooks)/commit-msg"
    mark="# Installed by 'just hooks-install' of sesslog."
    if [ -e "$hook" ] && ! grep -qxF -- "$mark" "$hook"; then
        echo "hooks-install: $hook is there and is not this recipe's; not replaced" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$hook")"
    printf '%s\n' \
        '#!/usr/bin/env bash' \
        "$mark" \
        'set -euo pipefail' \
        'if just --summary 2>/dev/null | tr " " "\n" | grep -qx commit-msg-file-check; then' \
        '    exec just commit-msg-file-check "$1"' \
        'fi' >"$hook"
    chmod +x "$hook"
    echo "hooks-install: $hook"

# The gate before a hand-over: run it after the last commit, over the tree
# that is actually handed over.
pre-push: branch-check commit-msg-check ci

