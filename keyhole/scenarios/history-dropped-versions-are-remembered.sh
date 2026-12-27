#!/usr/bin/env bash
#
# Scenario: A DEVICE THAT MISSED MORE EDITS THAN A HISTORY KEEPS isn't asked
# about them. One device edits an entry past the vault's history limit, so the
# version the other is still on drops out of its history. The other changed
# nothing, so when they meet it just takes the newer version.
#
# Assertions, whichever of the two merges first, and whether the edits were
# made with no sync at all or synced with a third device as they went:
#   1. NO QUESTION: neither side holds a conflict.
#   2. CAUGHT UP: the device that was away has the latest value, on a fresh
#      ingest of its file.
#   3. A REAL CLASH IS STILL ASKED ABOUT: if the device that was away did edit
#      the entry, the conflict is held.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

HISTORY_LIMIT=10
EDITS=$((HISTORY_LIMIT + 3))
FAILED=0

note() { echo "FAIL: $*"; FAILED=1; }
clock=1000000
at() { clock=$((clock + 5000)); "$KEYHOLE" --at "$clock" "$@" >/dev/null; }
held() { "$KEYHOLE" list-conflicts "$1" | grep "$uuid" >/dev/null; }

# Whether a fresh ingest of $1 finds $2 in the entry's text.
file_holds() {
    cp "$1" "$TMP/probe.kdbx"
    rm -rf "$TMP/probe.kdbx.mirror"
    "$KEYHOLE" search "$TMP/probe.kdbx" "$2" --bin exclude | grep Busy >/dev/null
}

# A vault "$1-desk" and copies "$1-phone" and "$1-laptop"; sets $uuid.
three_devices() {
    desk="$TMP/$1-desk.kdbx" phone="$TMP/$1-phone.kdbx" laptop="$TMP/$1-laptop.kdbx"
    "$KEYHOLE" create "$desk" >/dev/null
    "$KEYHOLE" set-history-max "$desk" "$HISTORY_LIMIT" >/dev/null
    at create-entry "$desk" "Busy" --username u
    uuid="$("$KEYHOLE" list "$desk" | awk '/Busy/ && !seen++ {print $1}')"
    at update-entry "$desk" "$uuid" --notes "week-0"
    cp "$desk" "$phone"
    cp "$desk" "$laptop"
}

# Edit the entry on the desk past the limit; with "synced", the phone takes
# each edit and the desk hears back.
busy_week() {
    local n
    for ((n = 1; n <= EDITS; n++)); do
        at update-entry "$desk" "$uuid" --notes "edit-$n-done"
        if [ "$1" = synced ]; then
            at ingest-peer "$phone" "$desk" --owner desk
            at ingest-peer "$desk" "$phone" --owner phone
        fi
    done
}

for week in unsynced synced; do
    for first in laptop desk; do
        three_devices "$week-$first"
        busy_week "$week"
        if [ "$first" = laptop ]; then
            at ingest-peer "$laptop" "$desk" --owner desk
            at ingest-peer "$desk" "$laptop" --owner laptop
        else
            at ingest-peer "$desk" "$laptop" --owner laptop
            at ingest-peer "$laptop" "$desk" --owner desk
        fi
        held "$laptop" && note "$week edits, $first first: the laptop asks about an entry it never changed"
        held "$desk" && note "$week edits, $first first: the desk asks about an entry the laptop never changed"
        file_holds "$laptop" "edit-$EDITS-done" || note "$week edits, $first first: the laptop didn't catch up"
    done

    three_devices "$week-clash"
    at update-entry "$laptop" "$uuid" --notes "written-on-the-laptop"
    busy_week "$week"
    at ingest-peer "$laptop" "$desk" --owner desk
    held "$laptop" || note "$week edits: a real clash wasn't held"
done

[ "$FAILED" -eq 0 ] || exit 1
echo "PASS: a device that missed more edits than a history keeps isn't asked about them"
