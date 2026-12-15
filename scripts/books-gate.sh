#!/usr/bin/env bash
# The whyshelf checks of this repository, in two modes. The Justfile calls it
# and passes the pinned version (`whyshelf_version`).
#
#   books-gate.sh check  <version>   the shelf is sound; run by `just check`
#   books-gate.sh branch <version>   the branch is tied to approved documents
#                                    and to an open issue; run by `just books-gate`
#
# Every failure is collected, printed on stderr with the prefix `books-gate:`,
# and the exit status is 1 if there was one. CONTRIBUTING.md ("The books" and
# "Verification") says what each check is for.
set -euo pipefail

# The one place that says which changed paths need no document: a branch that
# changes only these needs no `Whyshelf-Within` trailer. Shell globs; `*`
# matches `/` too.
NO_DOCUMENT_PATHS=(
    '.github/*'
    'Justfile'
    'deny.toml'
    'rust-toolchain.toml'
    'Cargo.lock'
    '.gitignore'
    'README.md'
    'CHANGELOG.md'
    'CONTRIBUTING.md'
    'AGENTS.md'
    'SECURITY.md'
    'PUBLIC_DEVELOPMENT.md'
    'LICENSE-*'
    '.whyshelf/ledger/*'
)

failed=0

problem() {
    echo "books-gate: $*" >&2
    failed=1
}

finish() {
    if [ "$failed" -ne 0 ]; then
        exit 1
    fi
}

usage() {
    echo "usage: books-gate.sh check|branch <whyshelf version>" >&2
    exit 2
}

require_version() {
    local want="whyshelf $1" got
    got="$(whyshelf --version)" || {
        echo "books-gate: whyshelf is not installed (want '$want')" >&2
        exit 1
    }
    if [ "$got" != "$want" ]; then
        problem "whyshelf version is '$got', the Justfile pins '$want'"
    fi
}

# Print a command's JSON answer on stderr, one line.
show_json() {
    if ! printf '%s' "$1" | jq -c . >&2 2>/dev/null; then
        printf '%s\n' "$1" >&2
    fi
}

# `book:KEY` -> `KEY`
bare() {
    printf '%s' "${1#*:}"
}

mode_check() {
    local out rc=0
    require_version "$1"

    out="$(whyshelf check)" || rc=$?
    if [ "$rc" -ne 0 ]; then
        problem "whyshelf check failed:"
        show_json "$out"
    fi

    rc=0
    whyshelf fmt --check >/dev/null || rc=$?
    if [ "$rc" -ne 0 ]; then
        problem "a document is not in form; run 'whyshelf fmt'"
    fi

    # Presence of `issues` is `check`'s job (the field is required); the form
    # of each entry is not expressible in the declaration.
    local status findings key finding got issues issue
    status="$(whyshelf status)" || {
        problem "whyshelf status failed"
        finish
    }
    findings="$(printf '%s' "$status" | jq -r '.docs[].doc.key | select(startswith("finding:"))')" || {
        problem "whyshelf status gave no readable list of documents"
        finish
    }
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        finding="$(bare "$key")"
        got="$(whyshelf get "$finding")" || {
            problem "whyshelf get $finding failed"
            continue
        }
        issues="$(printf '%s' "$got" | jq -r '.content.fields.issues // [] | .[]')" || {
            problem "whyshelf get $finding gave no readable issues"
            continue
        }
        while IFS= read -r issue; do
            [ -n "$issue" ] || continue
            if ! [[ "$issue" =~ ^#[1-9][0-9]*$ ]]; then
                problem "finding $finding: issues entry '$issue' is not of the form #<n>"
            fi
        done <<<"$issues"
    done <<<"$findings"

    finish
    echo "books-gate: check ok"
}

mode_branch() {
    local base rc out
    require_version "$1"

    git rev-parse --verify --quiet origin/main >/dev/null || {
        echo "books-gate: origin/main is not there; fetch it" >&2
        exit 1
    }

    if [ -n "${BOOKS_GATE_BASE:-}" ]; then
        base="$BOOKS_GATE_BASE"
        git rev-parse --verify --quiet "${base}^{commit}" >/dev/null || {
            echo "books-gate: BOOKS_GATE_BASE '$base' is not a commit here" >&2
            exit 1
        }
    else
        base="$(git merge-base origin/main HEAD)"
    fi

    if [ "$(git rev-list --count "${base}..HEAD")" -eq 0 ]; then
        echo "books-gate: no commit between $base and HEAD, so there is nothing to check; on main, set BOOKS_GATE_BASE to the commit before the push" >&2
        exit 1
    fi

    rc=0
    out="$(whyshelf gate --since "$base")" || rc=$?
    if [ "$rc" -ne 0 ]; then
        problem "whyshelf gate --since $base failed:"
        printf '%s' "$out" | jq -r '.text // .' >&2 || printf '%s\n' "$out" >&2
    fi

    if [ -n "${BOOKS_GATE_BASE:-}" ]; then
        echo "books-gate: BOOKS_GATE_BASE is set; the ties to an issue and to documents were checked on the pull request" >&2
        finish
        echo "books-gate: gate over ${base}..HEAD ok"
        return
    fi

    # The issues the branch refers to.
    local refs=() ref messages text
    messages="$(git log --format=%B "${base}..HEAD")" || {
        problem "git log of ${base}..HEAD failed"
        finish
    }
    text="$(printf '%s\n' "$messages" | { grep -oE '^Refs #[0-9]+' || true; } | sed 's/^Refs #//' | sort -un)"
    mapfile -t refs < <(printf '%s\n' "$text" | sed '/^$/d')
    if [ "${#refs[@]}" -eq 0 ]; then
        problem "no commit of ${base}..HEAD has a 'Refs #<n>' line"
    else
        if ! command -v gh >/dev/null 2>&1; then
            problem "gh is not installed; it is needed to read the state of the issues"
        else
            local state
            for ref in "${refs[@]}"; do
                if ! state="$(gh issue view "$ref" --json state --jq .state 2>/dev/null)"; then
                    problem "gh could not read issue #$ref (is gh authenticated?)"
                elif [ "$state" != "OPEN" ]; then
                    problem "Refs #$ref is $state, not OPEN"
                fi
            done
        fi
    fi

    # A `Whyshelf-Within:` line that git does not read as a trailer (it is not
    # in the last paragraph of the message) would be ignored, so fail on it.
    local commit hashes body found
    hashes="$(git rev-list "${base}..HEAD")" || {
        problem "git rev-list of ${base}..HEAD failed"
        finish
    }
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        body="$(git log -1 --format=%B "$commit")" || {
            problem "git log of $commit failed"
            continue
        }
        if printf '%s\n' "$body" | grep -q '^Whyshelf-Within:'; then
            found="$(git log -1 --format='%(trailers:key=Whyshelf-Within,valueonly)' "$commit")" || {
                problem "git log of $commit failed"
                continue
            }
            # Every Whyshelf-Within line of the message must be one git reads
            # as a trailer (one value line each); a line higher up is not.
            if [ "$(printf '%s\n' "$body" | grep -c '^Whyshelf-Within:')" -gt "$(printf '%s\n' "$found" | grep -c '[^[:space:]]')" ]; then
                problem "commit $(git rev-parse --short "$commit") has a Whyshelf-Within line that git does not read as a trailer; make it the last paragraph of the message"
            fi
        fi
    done <<<"$hashes"

    # The changed paths that need a document.
    local changed=() needs=() path glob matched diffnames
    diffnames="$(git diff --name-only --no-renames "$base" HEAD)" || {
        problem "git diff of $base and HEAD failed"
        finish
    }
    mapfile -t changed < <(printf '%s\n' "$diffnames" | sed '/^$/d')
    for path in "${changed[@]}"; do
        matched=0
        for glob in "${NO_DOCUMENT_PATHS[@]}"; do
            # shellcheck disable=SC2053
            if [[ "$path" == $glob ]]; then
                matched=1
                break
            fi
        done
        [ "$matched" -eq 1 ] || needs+=("$path")
    done
    if [ "${#needs[@]}" -eq 0 ]; then
        echo "books-gate: no document needed; changed: ${changed[*]:-(nothing)}" >&2
        finish
        echo "books-gate: branch ok"
        return
    fi

    # The documents the commits name.
    local within=() doc trailers
    trailers="$(git log --format='%(trailers:key=Whyshelf-Within,valueonly,separator=%x2C)' "${base}..HEAD")" || {
        problem "git log of the trailers of ${base}..HEAD failed"
        finish
    }
    mapfile -t within < <(printf '%s\n' "$trailers" | tr ', \t' '\n\n\n' | sed '/^$/d' | sort -u)
    if [ "${#within[@]}" -eq 0 ]; then
        problem "no 'Whyshelf-Within' trailer in ${base}..HEAD, and these paths need a document: ${needs[*]}"
        finish
    fi

    # The chain of the named documents: each one, what it stands on, and the
    # verifications that check a decision among them.
    local set=() trace key
    add_to_set() {
        local k
        for k in "$@"; do
            [ -n "$k" ] || continue
            case " ${set[*]:-} " in
                *" $k "*) ;;
                *) set+=("$k") ;;
            esac
        done
    }
    local known root text2
    known="$(whyshelf status)" || {
        problem "whyshelf status failed"
        finish
    }
    for doc in "${within[@]}"; do
        if ! trace="$(whyshelf trace "$(bare "$doc")" 2>/dev/null)"; then
            problem "Whyshelf-Within names '$doc', which whyshelf does not know"
            continue
        fi
        root="$(printf '%s' "$trace" | jq -r '.root.doc.key // empty')" || {
            problem "whyshelf trace $doc gave no readable answer"
            continue
        }
        if [ -z "$root" ]; then
            problem "whyshelf trace $doc names no document as its root"
            continue
        fi
        add_to_set "$root"
        text2="$(printf '%s' "$trace" | jq -r '.upstream[] | select(.to.state == "resolved") | .to.doc.key')" || {
            problem "whyshelf trace $doc gave no readable upstream"
            continue
        }
        mapfile -t keys < <(printf '%s\n' "$text2" | sed '/^$/d')
        add_to_set "${keys[@]:-}"
    done
    local snapshot=("${set[@]:-}")
    for key in "${snapshot[@]}"; do
        case "$key" in
            decision:*)
                trace="$(whyshelf trace "$(bare "$key")")" || {
                    problem "whyshelf trace $key failed"
                    continue
                }
                text2="$(printf '%s' "$trace" | jq -r '.downstream[] | select(.link == "checks") | .from.key')" || {
                    problem "whyshelf trace $key gave no readable downstream"
                    continue
                }
                mapfile -t keys < <(printf '%s\n' "$text2" | sed '/^$/d')
                add_to_set "${keys[@]:-}"
                ;;
        esac
    done

    # The issues the findings of the chain are worked on in.
    local reach=() issue got2
    for key in "${set[@]:-}"; do
        case "$key" in
            finding:*)
                got2="$(whyshelf get "$(bare "$key")")" || {
                    problem "whyshelf get $key failed"
                    continue
                }
                text2="$(printf '%s' "$got2" | jq -r '.content.fields.issues // [] | .[]')" || {
                    problem "whyshelf get $key gave no readable issues"
                    continue
                }
                mapfile -t keys < <(printf '%s\n' "$text2" | sed '/^$/d')
                for issue in "${keys[@]:-}"; do
                    reach+=("${issue#\#}")
                done
                ;;
        esac
    done
    for ref in "${refs[@]:-}"; do
        [ -n "$ref" ] || continue
        case " ${reach[*]:-} " in
            *" $ref "*) ;;
            *) problem "Refs #$ref is reached by no finding of the named documents (${set[*]:-none})" ;;
        esac
    done

    # Every document of the chain is approved and holds.
    local row declared standing owed=()
    for key in "${set[@]:-}"; do
        [ -n "$key" ] || continue
        row="$(printf '%s' "$known" | jq -r --arg k "$key" '.docs[] | select(.doc.key == $k) | "\(.declared) \(.standing)"')"
        # A document the maintainer retired, or deprecated for a successor, is
        # settled by that judgement: a change that replaces it names it.
        case "$row" in
            "approved fresh" | "retired retired" | "deprecated deprecated") ;;
            *) owed+=("$key (${row:-unknown})") ;;
        esac
    done
    if [ "${#owed[@]}" -gt 0 ]; then
        problem "approval owed by the maintainer: ${owed[*]}"
    fi

    # A file exempt from verification.tests is reached by no document, so
    # `within` cannot tell what a change to it touches.
    local checked exempt
    rc=0
    checked="$(whyshelf check)" || rc=$?
    exempt="$(printf '%s' "$checked" | jq -r '(.artifact_exempt // [] | map(.name)) - (.artifact_exemption_unneeded // [] | map(.name)) | .[]')" || {
        problem "whyshelf check gave no readable list of exempt files"
        exempt=""
    }
    for path in "${changed[@]}"; do
        if printf '%s\n' "$exempt" | grep -qxF -- "$path"; then
            problem "$path is exempt from verification.tests; name it in a verification first"
        fi
    done

    finish
    echo "books-gate: branch ok"
}

[ "$#" -eq 2 ] || usage
case "$1" in
    check) mode_check "$2" ;;
    branch) mode_branch "$2" ;;
    *) usage ;;
esac
