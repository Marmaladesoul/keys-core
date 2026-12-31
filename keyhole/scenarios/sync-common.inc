# Shared helpers for the sync-lifecycle-*.sh scenarios. Sourced, not run.
#
# Two devices of one account, each a directory that account pairing leaves,
# each syncing its own copy of one throwaway vault through `sync-serve`, one
# keyhole process per device per run. A run is stopped by its stop file;
# edits happen between runs with keyhole's own verbs, so every change
# crosses a close and reopen. Everything lives under $WORK, removed on exit.

source "$(dirname "$0")/account-common.inc"

export KEYHOLE_PASSWORD="keyhole-sync-lifecycle-pw"
# Only a vault with a keyfile syncs: a scenario sets KEYFILE to its path and
# passes $(keyfile) to keyhole's own verbs; `serve` and `on_disk` pass it
# themselves.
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

# How many of a run's transport log lines a failure's report shows.
DIAG_TAIL_LINES=400

# keyfile: the `--keyfile` flag for the scenario's KEYFILE, if it sets one.
# Unquoted at its uses, so it splits into the flag and the path ($WORK has
# no spaces).
keyfile() {
    [ -z "${KEYFILE:-}" ] || echo "--keyfile $KEYFILE"
}

# serve <name> <device dir> <vault> [sync-serve flags...]: start a run in the
# background. Its output goes to $WORK/<name>.out and the transport's own
# log to $WORK/<name>.diag (fresh files per run), its pid to
# $WORK/<name>.pid. On loopback through $PEERS, or on the public network
# when SERVE_PUBLIC_NETWORK=1.
serve() {
    local name="$1" dir="$2" vault="$3"; shift 3
    local network=(--peers "$PEERS")
    [ "${SERVE_PUBLIC_NETWORK:-}" = 1 ] && network=(--public-network)
    rm -f "$WORK/$name.stop" "$WORK/$name.out" "$WORK/$name.diag"
    "$KEYHOLE" sync-serve "$dir" --vault "$vault" "${network[@]}" \
        --stop-file "$WORK/$name.stop" --diagnostic-log "$WORK/$name.diag" \
        $(keyfile) "$@" >"$WORK/$name.out" 2>&1 &
    echo $! >"$WORK/$name.pid"
    echo "$dir" >"$WORK/$name.dir"
}

# How long `stop` waits for the runs still going to be quiet.
QUIET_WAIT_SECS=20

# all_quiet: wait until every run still going has all its read of the account
# names, and nothing new has come for a while. A device's records arrive one
# by one, so another may show it ready before the rest have, and once it has
# stopped the other never gets them: its next run, with nobody to ask, reads
# the account incomplete. Some never go quiet (a record's writer has gone for
# good), so this only waits a while.
all_quiet() {
    local pid_file out waited=0
    for pid_file in "$WORK"/*.pid; do
        [ -e "$pid_file" ] || continue
        out="${pid_file%.pid}.out"
        while [ "$(grep "^serve: account quiet=" "$out" | tail -n 1)" = "serve: account quiet=false" ]; do
            [ "$waited" -lt $((QUIET_WAIT_SECS * 10)) ] || return 0
            sleep 0.1
            waited=$((waited + 1))
        done
    done
}

# stop <name>: end the run and wait for it, once the runs still going have
# what they are fetching; it must exit cleanly.
stop() {
    local name="$1" status=0
    all_quiet
    one_sided_neighbour "$name"
    touch "$WORK/$name.stop"
    wait "$(cat "$WORK/$name.pid")" || status=$?
    rm -f "$WORK/$name.pid"
    if [ "$status" -ne 0 ]; then
        echo "FAIL: $name's run exited $status:"; dump; exit 1
    fi
    grep -qxF "serve: stopped" "$WORK/$name.out" \
        || { echo "FAIL: $name didn't stop cleanly:"; dump; exit 1; }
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

# dump: every run's output so far, for a failure's report, then the end of
# each run's transport log: iroh-docs' sync engine (rounds started, dropped
# and finished, inserts, downloads, neighbours) and this crate's own lines,
# then, for each device whose run has stopped, the fleet entries its store
# holds no content for (by author, key, hash and size, never content).
dump() {
    local out diag dir name
    for out in "$WORK"/*.out; do
        echo "--- $(basename "$out")"; cat "$out"
    done
    for diag in "$WORK"/*.diag; do
        [ -e "$diag" ] || continue
        echo "--- $(basename "$diag") (iroh_docs::engine and keys_iroh_sync, last $DIAG_TAIL_LINES lines)"
        grep -E 'iroh_docs::engine|keys_iroh_sync' "$diag" | tail -n "$DIAG_TAIL_LINES" || true
    done
    for dir in "$WORK"/*.dir; do
        [ -e "$dir" ] || continue
        name="$(basename "$dir" .dir)"
        kill -0 "$(cat "$WORK/$name.pid" 2>/dev/null)" 2>/dev/null && continue
        [ -e "$(cat "$dir")/fleet.doc" ] || continue
        echo "--- $name: fleet entries without content here"
        "$KEYHOLE" fleet-missing-content "$(cat "$dir")" 2>&1 || true
    done
}

# await <name> <regex>: wait until a line of <name>'s current run matches.
await() {
    await_any "$2" "$1"
}

# await_any <regex> <name>...: wait until a line of any named run matches.
await_any() {
    local pattern="$1" name waited=0; shift
    while :; do
        for name in "$@"; do
            grep -qE -- "$pattern" "$WORK/$name.out" 2>/dev/null && return 0
            if ! kill -0 "$(cat "$WORK/$name.pid")" 2>/dev/null; then
                # It may have written the line and exited since the read
                # above: its output is whole now, so read it once more.
                grep -qE -- "$pattern" "$WORK/$name.out" 2>/dev/null && return 0
                echo "FAIL: $name exited before '$pattern'"; dump; exit 1
            fi
        done
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $* never showed '$pattern'"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# await_count <name> <regex> <n>: wait until <n> lines of <name>'s current
# run match.
await_count() {
    local name="$1" pattern="$2" n="$3" waited=0
    until [ "$(grep -cE -- "$pattern" "$WORK/$name.out" 2>/dev/null)" -ge "$n" ]; do
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $name never showed '$pattern' $n times"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# await_status <name> <regex>: wait until <name>'s latest status line
# matches (an earlier one that matched doesn't count).
await_status() {
    local waited=0
    until grep "^status: " "$WORK/$1.out" 2>/dev/null | tail -n 1 | grep -E -- "$2" >/dev/null; do
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $1's status never came to '$2'"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# A run that has merged what it was offered and published its file. The
# peer count is left out: a device can sync with its peer while its gossip
# view never gains that peer (keyhole/DESIGN.md, Findings: "a joiner can
# sync while its gossip view never gains the peer"), so `peers=` is no
# proof of contact. Contact is proven by what was merged, or by
# await_met where nothing merges.
SETTLED="^status: running peers=[0-9]+ merge=UpToDate publish=Current"

# await_met <name> <name>: wait until either run counts the other as a
# gossip neighbour, proof the two have met. A one-sided neighbour still
# shows on one side: the device a gossip join reaches takes the joiner as
# a neighbour at once.
await_met() {
    await_any "^activity: PeerUp( |$)" "$1" "$2"
}

# one_sided_neighbour <name>: warn, without failing, when <name>'s run never
# counted its peer as a gossip neighbour, so the condition in the finding
# above stays visible. It stays a warning: the repair is upstream, and a
# local write still reaches the peer by a direct sync round meanwhile.
one_sided_neighbour() {
    grep -qE -- "^activity: PeerUp( |$)" "$WORK/$1.out" \
        || echo "warn: $1: one-sided gossip neighbour (keyhole/DESIGN.md, Findings)"
}

# never <name> <regex>: no line of <name>'s current run matches.
never() {
    if grep -qE -- "$2" "$WORK/$1.out"; then
        echo "FAIL: $1 showed '$2':"; dump; exit 1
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
    listed="$("$KEYHOLE" list "$1" $(keyfile))"
    grep -qF -- "$2" <<<"$listed" \
        || { echo "FAIL: '$2' isn't in $1 on disk:"; echo "$listed"; exit 1; }
}

# await_in_file <vault> <title>: wait until the vault's file holds an entry
# titled <title>, while its run goes on: read from a copy, with no mirror.
await_in_file() {
    local copy="$WORK/await-in-file.kdbx" waited=0 listed
    while :; do
        rm -rf "$copy.mirror"
        cp "$1" "$copy"
        listed="$("$KEYHOLE" list "$copy" $(keyfile))"
        grep -qF -- "$2" <<<"$listed" && return 0
        if [ "$waited" -ge "$SYNC_WAIT_SECS" ]; then
            echo "FAIL: '$2' never reached $1:"; echo "$listed"; dump; exit 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# as <name>: what `serve` and keyhole's verbs take as that device's keyfile.
as() { KEYFILE="$WORK/$1.keyfile"; }

# three_members: an account of three devices, A, B and C, each syncing its
# own copy of one throwaway keyfile vault, with its own copy of the keyfile
# as a client keeps it; A has indexed the vault and switched it on for B and
# C, and they have taken their part, so each is a member. Every run is stopped. Sets $A, $B, $C to the
# device directories and $VA, $VB, $VC to their vaults; the keyfile the
# vault began with stays at $WORK/old.keyfile.
three_members() {
    local who room_b="$WORK/room-b" room_c="$WORK/room-c"
    A="$WORK/device-a"
    B="$WORK/device-b"
    C="$WORK/device-c"
    VA="$WORK/a.kdbx"
    VB="$WORK/b.kdbx"
    VC="$WORK/c.kdbx"
    mkdir -m 700 "$room_b" "$room_c"
    KEYFILE="$WORK/old.keyfile"
    "$KEYHOLE" create "$VA" $(keyfile) >/dev/null
    "$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
    cp "$VA" "$VB"
    cp "$VA" "$VC"
    for who in a b c; do
        cp "$WORK/old.keyfile" "$WORK/$who.keyfile"
    done

    as a; serve a "$A" "$VA" --new-account Device-A --add-device "$room_b" --create "$WORK/ticket"
    as b; serve b "$B" "$VB" --join-account "$room_b" --name Device-B --join "$WORK/ticket"
    await a "^serve: account paired$"
    await b "^serve: account paired$"
    await a "^serve: roster 2$"
    await b "^serve: roster 2$"
    stop a
    stop b
    as a; serve a "$A" "$VA" --add-device "$room_c"
    as b; serve b "$B" "$VB"
    as c; serve c "$C" "$VC" --join-account "$room_c" --name Device-C --join "$WORK/ticket"
    await c "^serve: account paired$"
    for who in a b c; do
        await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
    done
    await c "$SETTLED"
    stop a
    echo "ok: three devices in the account, all syncing the vault"

    as a; serve a "$A" "$VA" --index-vault --switch-on "$B" --switch-on "$C"
    await a "^serve: vault indexed$"
    await b "^serve: took part$"
    await c "^serve: took part$"
    for who in a b c; do
        await "$who" "^fleet: indexed epoch=1 ready=3 released=0$"
    done
    stop a
    stop b
    stop c
    echo "ok: the vault is indexed with three members"
}

# opens_with <name> <password>: whether that device's file opens with it,
# read by a fresh process with the mirror gone.
opens_with() {
    as "$1"
    rm -rf "${WORK:?}/${1:?}.kdbx.mirror"
    KEYHOLE_PASSWORD="$2" "$KEYHOLE" list "$WORK/$1.kdbx" $(keyfile) >/dev/null 2>&1
}

# opens_only_with_its_keyfile <name>: the device's vault file opens with the
# keyfile it keeps, and not with the one the vault began with.
opens_only_with_its_keyfile() {
    local vault="$WORK/$1.kdbx"
    as "$1"; on_disk "$vault" "Made before sync"
    rm -rf "$vault.mirror"
    if "$KEYHOLE" list "$vault" --keyfile "$WORK/old.keyfile" >/dev/null 2>&1; then
        echo "FAIL: $1's vault still opens with the old keyfile"; exit 1
    fi
}
