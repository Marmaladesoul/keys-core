# Shared helpers for the sync-lifecycle-*.sh scenarios. Sourced, not run.
#
# Two devices of one account, each a directory that account pairing leaves,
# each syncing its own copy of one throwaway vault through `sync-serve`, one
# keyhole process per device per run. A run is stopped by its stop file;
# edits happen between runs with keyhole's own verbs, so every change
# crosses a close and reopen. Everything lives under $WORK, removed on exit.

source "$(dirname "$0")/account-common.inc"

export KEYHOLE_PASSWORD="keyhole-sync-lifecycle-pw"
# How long a run gets to show a line before the scenario gives up.
SYNC_WAIT_SECS=60

PEERS="$WORK/peers"
mkdir -m 700 "$PEERS"

# pair_devices: an account on device A, and device B paired into it.
# Sets $A and $B to the device directories.
pair_devices() {
    A="$WORK/device-a"
    B="$WORK/device-b"
    local room="$WORK/room"
    mkdir -m 700 "$room"
    run account-fleet-create "$A" --name Device-A
    "$KEYHOLE" account-pair-new "$B" --rendezvous "$room" --name Device-B \
        >"$WORK/pair-b.out" 2>&1 &
    local b_pid=$! a_status=0 b_status=0
    "$KEYHOLE" account-pair-trusted "$A" --rendezvous "$room" >"$WORK/pair-a.out" 2>&1 \
        || a_status=$?
    wait "$b_pid" || b_status=$?
    if [ "$a_status" -ne 0 ] || [ "$b_status" -ne 0 ]; then
        echo "FAIL(setup): pairing exited a=$a_status b=$b_status"
        cat "$WORK/pair-a.out" "$WORK/pair-b.out"
        exit 1
    fi
}

# serve <name> <device dir> <vault> [sync-serve flags...]: start a run in the
# background. Its output goes to $WORK/<name>.out (a fresh file per run),
# its pid to $WORK/<name>.pid.
serve() {
    local name="$1" dir="$2" vault="$3"; shift 3
    rm -f "$WORK/$name.stop" "$WORK/$name.out"
    "$KEYHOLE" sync-serve "$dir" --vault "$vault" --peers "$PEERS" \
        --stop-file "$WORK/$name.stop" "$@" >"$WORK/$name.out" 2>&1 &
    echo $! >"$WORK/$name.pid"
}

# stop <name>: end the run and wait for it; it must exit cleanly.
stop() {
    local name="$1" status=0
    touch "$WORK/$name.stop"
    wait "$(cat "$WORK/$name.pid")" || status=$?
    rm -f "$WORK/$name.pid"
    if [ "$status" -ne 0 ]; then
        echo "FAIL: $name's run exited $status:"; cat "$WORK/$name.out"; exit 1
    fi
    grep -qxF "serve: stopped" "$WORK/$name.out" \
        || { echo "FAIL: $name didn't stop cleanly:"; cat "$WORK/$name.out"; exit 1; }
}

# stop_all: end every run still going, for the exit path.
stop_all() {
    local pid_file
    for pid_file in "$WORK"/*.pid; do
        [ -e "$pid_file" ] && touch "${pid_file%.pid}.stop"
    done
    wait 2>/dev/null || true
}
trap 'stop_all; rm -rf "$WORK"' EXIT

# dump: every run's output so far, for a failure's report.
dump() {
    local out
    for out in "$WORK"/*.out; do
        echo "--- $(basename "$out")"; cat "$out"
    done
}

# await <name> <regex>: wait until a line of <name>'s current run matches.
await() {
    local name="$1" pattern="$2" waited=0
    until grep -qE -- "$pattern" "$WORK/$name.out" 2>/dev/null; do
        if ! kill -0 "$(cat "$WORK/$name.pid")" 2>/dev/null; then
            echo "FAIL: $name exited before '$pattern'"; dump; exit 1
        fi
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $name never showed '$pattern'"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# never <name> <regex>: no line of <name>'s current run matches.
never() {
    if grep -qE -- "$2" "$WORK/$1.out"; then
        echo "FAIL: $1 showed '$2':"; cat "$WORK/$1.out"; exit 1
    fi
}

# on_disk <vault> <title>: the vault's file holds an entry titled <title>,
# read by a fresh process with the mirror gone, so nothing carried over.
#
# A listing is read whole before it's searched, here and in the scenarios:
# piped straight into `grep -q`, a match closes the pipe early, keyhole dies
# writing the rest, and pipefail fails the check on the match.
on_disk() {
    rm -rf "$1.mirror"
    local listed
    listed="$("$KEYHOLE" list "$1")"
    grep -qF -- "$2" <<<"$listed" \
        || { echo "FAIL: '$2' isn't in $1 on disk:"; echo "$listed"; exit 1; }
}
