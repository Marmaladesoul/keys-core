#!/usr/bin/env bash
#
# Scenario: once a pairing's code has verified, the session's frames arrive,
# join after join.
#
# Add Device as a client runs it: the device in the account shows the code
# and a fresh device dials it and types it, then speaks first over the
# verified session with its keys, and takes the bundle back. Each join is a
# fresh pair of devices, one keyhole process each; it has gone through once
# the bundle has crossed, and both runs then stop cleanly. For every join the
# account side's wait for the new device's keys is read from its transport
# log ("pairing stream: received"), and a join where the keys never came is
# a stall: the account side verified, then timed out.
#
# Over loopback, KEYHOLE_PAIRING_JOINS joins (default 2). With
# KEYHOLE_PUBLIC_NETWORK=1 (it reaches the transport's public relays, so it
# is left out of CI), KEYHOLE_PUBLIC_PAIRING_JOINS more (default 10) with
# both devices on the public network, the fresh one dialling the other by
# its link. Any stall fails the scenario; the report lists each join's wait.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

LOOPBACK_JOINS="${KEYHOLE_PAIRING_JOINS:-2}"
PUBLIC_JOINS="${KEYHOLE_PUBLIC_PAIRING_JOINS:-10}"
# How long one join gets, from both runs starting to the bundle crossing.
# Relays and address lookup take longer than loopback.
JOIN_WAIT_SECS=120
POLL_SECS=0.2
REPORT="$WORK/report"
KEYFILE="$WORK/vault.keyfile"
: >"$REPORT"

# alive <name>: whether <name>'s run is still going.
alive() {
    kill -0 "$(cat "$WORK/$1.pid")" 2>/dev/null
}

# end_run <name>: stop <name>'s run if it is still going, and wait for it.
# True if it stopped cleanly; a run that failed has already exited.
end_run() {
    local status=0
    touch "$WORK/$1.stop"
    wait "$(cat "$WORK/$1.pid")" 2>/dev/null || status=$?
    rm -f "$WORK/$1.pid"
    [ "$status" -eq 0 ] && grep -qx "serve: stopped" "$WORK/$1.out"
}

# keys_wait <diag>: the account side's receive of the new device's keys, as
# its transport log has it: the last receive before the session's first
# finish (the bundle's), or the last receive of all when it never finished.
# Nothing if the run never wrote a log.
keys_wait() {
    [ -e "$1" ] || return 0
    awk '/pairing stream: finished/ { exit } /pairing stream: received/ { line = $0 } END { print line }' "$1"
}

# log_field <line> <key>: the value of key=value in a tracing line, up to
# its first space.
log_field() {
    sed -nE "s/.* $2=([^ ]+).*/\1/p" <<<"$1"
}

# join <network> <n>: one Add Device join; appends its line to the report.
join() {
    local network="$1" n="$2" t="t-$1-$2" d="d-$1-$2"
    local room="$WORK/room-$network-$n"
    mkdir -m 700 "$room"
    "$KEYHOLE" create "$WORK/$t.kdbx" $(keyfile) >/dev/null
    cp "$WORK/$t.kdbx" "$WORK/$d.kdbx"
    local public=0
    [ "$network" = public ] && public=1
    SERVE_PUBLIC_NETWORK="$public" serve "$t" "$WORK/$t" "$WORK/$t.kdbx" \
        --new-account "Trusted-$n" --sheet "$room" --create "$WORK/ticket-$network-$n"
    SERVE_PUBLIC_NETWORK="$public" serve "$d" "$WORK/$d" "$WORK/$d.kdbx" \
        --fresh "New-$n" --sheet "$room" --dials --join "$WORK/ticket-$network-$n"
    local waited=0 limit outcome
    limit="$(awk -v s="$JOIN_WAIT_SECS" -v p="$POLL_SECS" 'BEGIN { print int(s / p) }')"
    while :; do
        if grep -qx "trusted: sent bundle" "$WORK/$t.out" \
            && grep -qx "new: opened bundle" "$WORK/$d.out"; then
            outcome=joined; break
        fi
        if ! alive "$t" || ! alive "$d" || [ "$waited" -ge "$limit" ]; then
            outcome=failed; break
        fi
        sleep "$POLL_SECS"
        waited=$((waited + 1))
    done
    end_run "$d" || outcome=failed
    end_run "$t" || outcome=failed
    if [ "$outcome" = failed ] && grep -qx "trusted: verified kind=device" "$WORK/$t.out" \
        && ! grep -qx "trusted: opened device-keys" "$WORK/$t.out"; then
        outcome=stalled
    fi
    local received
    received="$(keys_wait "$WORK/$t.diag")"
    printf '%s %s %s keys_wait_ms=%s keys_bytes=%s keys_error=%s\n' \
        "$network" "$n" "$outcome" \
        "$(log_field "$received" elapsed_ms)" "$(log_field "$received" bytes)" \
        "$(log_field "$received" error)" | tee -a "$REPORT"
    if [ "$outcome" != joined ]; then
        mkdir -p "$WORK/kept"
        local file
        for file in "$WORK/$t.out" "$WORK/$t.diag" "$WORK/$d.out" "$WORK/$d.diag"; do
            [ ! -e "$file" ] || cp "$file" "$WORK/kept/"
        done
        if [ -n "${KEYHOLE_PAIRING_KEEP:-}" ]; then
            mkdir -p "$KEYHOLE_PAIRING_KEEP"
            cp -R "$WORK/kept" "$KEYHOLE_PAIRING_KEEP/"
        fi
    fi
    rm -rf "$WORK/$t" "$WORK/$d" "$WORK/$t.kdbx" "$WORK/$d.kdbx" "$WORK/$t.kdbx.mirror" "$WORK/$d.kdbx.mirror"
}

for ((n = 1; n <= LOOPBACK_JOINS; n++)); do join loopback "$n"; done
if [ "${KEYHOLE_PUBLIC_NETWORK:-}" = 1 ]; then
    for ((n = 1; n <= PUBLIC_JOINS; n++)); do join public "$n"; done
else
    echo "ok: the public-network joins are left out (set KEYHOLE_PUBLIC_NETWORK=1 to run them)"
fi

# A failed join's runs: their output, then their pairing-stream lines.
if awk '$3 != "joined" { bad = 1 } END { exit !bad }' "$REPORT"; then
    echo "FAIL: not every join went through:"
    awk '$3 != "joined"' "$REPORT"
    for kept in "$WORK"/kept/*; do
        [ -e "$kept" ] || continue
        echo "--- $(basename "$kept")"
        case "$kept" in
            *.diag) grep -E "keys_iroh_sync::pairing|iroh::_events::path" "$kept" || true ;;
            *) cat "$kept" ;;
        esac
    done
    exit 1
fi
echo "ok: every join's session frames arrived"
echo "PASS: $(basename "$0" .sh)"
