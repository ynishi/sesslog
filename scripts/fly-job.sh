#!/usr/bin/env bash
# Runs one job of a deploy as a one-off machine of the job's app on Fly, waits
# until it has stopped, prints its log, removes it, and exits with the job's own
# exit code, read from the machine's exit event (DEC-32).
#
#   scripts/fly-job.sh <job-app> <image> <name> <region> -- <arguments of the image's entry point>
#
# Why a script: `fly machine run --detach` returns 0 as soon as the machine is
# created, and neither it nor `fly machine wait` (which waits for a state, not
# for the exit, and for five minutes at most) gives the job's exit code. The
# platform keeps it in the exit event of the machine, so the machine is kept
# until it has been read: it is started without `--rm`, which would remove the
# event with the machine, and with `--restart no`, because the default would
# start a failed migration again.
#
# What it does:
#
#   1. looks for a machine of that name in the job's app. One that is `stopped`
#      was left by an earlier run and is removed. One in any other state may
#      still be running: the script fails and touches nothing.
#   2. starts the machine: `fly machine run <image> ... --restart no --detach`.
#   3. reads the machine's state every FLY_JOB_POLL seconds (5) until it is
#      `stopped`, for at most FLY_JOB_LIMIT seconds (1800).
#   4. prints the machine's log. It is read right after the machine stopped and
#      may lack its last lines, so it never decides whether the job passed.
#   5. takes the job's exit code from the last event of type `exit` of the
#      machine: its `exit_code`, 0 when the field is absent (the platform leaves
#      out a zero). No such event is a failure.
#   6. removes the machine, also when the job failed or ran out of time.
#   7. exits 0 only when the job exited 0.
#
# When the script is interrupted (SIGINT, SIGTERM, SIGHUP) while it waits, it
# removes the machine it started before it ends with a failure: a job nobody
# waits for does not go on unseen. A migration cut so is rolled back by the
# database, since sqlx runs each migration file in one transaction, and the
# grants are one transaction.
#
# It needs `fly` (signed in) and `jq`. It reads no secret and prints none: what
# it passes to `fly` is its own arguments, and what it prints is the job's log
# and its own lines on standard error. The owner's connection is a secret of the
# job's app, which the platform gives to the machine; this script never sees it.
#
# Exit status: 0 the job passed; 1 anything else (the job failed, did not stop in
# time, was cut, or the platform could not be asked); 2 usage.

set -euo pipefail

limit="${FLY_JOB_LIMIT:-1800}"
poll="${FLY_JOB_POLL:-5}"

say() {
    printf 'fly-job: %s\n' "$*" >&2
}

fail() {
    say "$*"
    exit 1
}

usage() {
    say "usage: fly-job.sh <job-app> <image> <name> <region> -- <arguments of the image's entry point>"
    exit 2
}

if [ "$#" -lt 5 ] || [ "$5" != "--" ]; then
    usage
fi
job_app="$1"
image="$2"
name="$3"
region="$4"
shift 5

if ! [[ "$job_app" =~ ^[a-z0-9-]+$ ]]; then
    say "the job's app name must match ^[a-z0-9-]+\$"
    exit 2
fi
if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
    say "the machine's name must match ^[a-z0-9-]+\$"
    exit 2
fi
if ! [[ "$limit" =~ ^[0-9]+$ ]] || [ "$limit" -lt 1 ]; then
    say "FLY_JOB_LIMIT must be a whole number of seconds, 1 or more"
    exit 2
fi

# The machine of that name in the job's app, as one line of JSON; nothing when
# there is none. A failure to ask is a failure of this function.
machine_of_name() {
    local listed
    listed="$(fly machine list --app "$job_app" --json)" || return 1
    jq -c --arg name "$name" '(. // []) | map(select(.name == $name)) | .[0] // empty' <<<"$listed"
}

destroy() {
    fly machine destroy --force --app "$job_app" "$1" >/dev/null
}

machine_id=""
run_attempted=no
sleeper=""

# Removes the machine this run started, if there is one. Used at the end and
# when the script is interrupted; it never fails the script by itself.
remove_machine() {
    local found
    if [ -z "$machine_id" ] && [ "$run_attempted" = yes ]; then
        found="$(machine_of_name 2>/dev/null || true)"
        if [ -n "$found" ]; then
            machine_id="$(jq -r '.id' <<<"$found")"
        fi
    fi
    if [ -n "$machine_id" ]; then
        if destroy "$machine_id"; then
            say "removed the machine $machine_id"
        else
            say "could not remove the machine $machine_id of $job_app: remove it with 'fly machine destroy --force --app $job_app $machine_id'; the next run removes a stopped one itself"
        fi
        machine_id=""
    fi
}

interrupted() {
    trap - INT TERM HUP
    if [ -n "$sleeper" ]; then
        kill "$sleeper" 2>/dev/null || true
    fi
    say "interrupted: removing the machine this run started"
    remove_machine
    exit 1
}
trap interrupted INT TERM HUP

# 1. An earlier run's machine, or a job that may still be running.
existing="$(machine_of_name)" || fail "could not list the machines of $job_app (is fly signed in, and is the app there?)"
if [ -n "$existing" ]; then
    old_state="$(jq -r '.state' <<<"$existing")"
    old_id="$(jq -r '.id' <<<"$existing")"
    if [ "$old_state" = stopped ]; then
        say "removing the stopped machine $old_id of the name $name, left by an earlier run"
        destroy "$old_id" || fail "could not remove the machine $old_id of $job_app"
    else
        fail "a machine named $name is in $job_app in state $old_state: it may still be running, so nothing was started and nothing was removed"
    fi
fi

# 2. The job.
run_attempted=yes
if ! fly machine run "$image" --app "$job_app" --name "$name" --region "$region" \
    --restart no --detach -- "$@" >&2; then
    remove_machine
    fail "could not start the machine $name in $job_app"
fi
snapshot="$(machine_of_name)" || {
    remove_machine
    fail "started the machine $name, and could not read it"
}
if [ -z "$snapshot" ]; then
    fail "started the machine $name, and it is not in the list of $job_app"
fi
machine_id="$(jq -r '.id' <<<"$snapshot")"
say "started the machine $machine_id ($name) of $job_app in $region, and waiting for it to stop (at most ${limit}s)"

# 3. Until it has stopped.
deadline=$((SECONDS + limit))
timed_out=no
unreadable=0
while :; do
    if latest="$(machine_of_name)"; then
        unreadable=0
        if [ -z "$latest" ]; then
            machine_id=""
            fail "the machine $name is no longer in the list of $job_app, and its outcome is unknown"
        fi
        snapshot="$latest"
        if [ "$(jq -r '.state' <<<"$snapshot")" = stopped ]; then
            break
        fi
    else
        unreadable=$((unreadable + 1))
        if [ "$unreadable" -ge 5 ]; then
            remove_machine
            fail "could not read the machine $name five times in a row; it was removed and its outcome is unknown"
        fi
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        timed_out=yes
        break
    fi
    sleep "$poll" &
    sleeper=$!
    wait "$sleeper" || true
    sleeper=""
done

# 4. Its log, for whatever the outcome; reading it never decides the outcome.
if ! fly logs --app "$job_app" --machine "$machine_id" --no-tail; then
    say "could not read the log of the machine $machine_id"
fi

if [ "$timed_out" = yes ]; then
    remove_machine
    fail "the job did not stop in time (${limit}s): the machine was removed"
fi

# 5. The exit code, from the exit event alone.
code="$(jq -r '
    [(.events // [])[] | select(.type == "exit")]
    | if length == 0 then "none"
      else (max_by(.timestamp) | (.request.exit_event.exit_code // 0) | tostring)
      end' <<<"$snapshot")"

# 6. The machine goes, whatever the code.
remove_machine

# 7. The outcome.
if [ "$code" = none ]; then
    fail "the machine stopped and left no exit event: the job's outcome is unknown, so it is a failure"
fi
if [ "$code" != 0 ]; then
    fail "the job failed: it exited with code $code"
fi
say "the job passed"
