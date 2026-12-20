#!/usr/bin/env bash
#
# Choosing an old version, then having a sync land before acting on it, must
# act on the version that was chosen or on nothing. A position in the list
# can't promise that: when another device's deletion of an older version
# merges in, everything after it moves down, and the position then names a
# different version (deleted instead, on every device) or none (so the chosen
# one is reported gone while it is still there).
#
# Both devices start with versions vA vB vC. Device 1 lists them, device 2
# deletes vA and that syncs to device 1, then device 1 uses what it listed.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The usernames across the entry's versions, oldest first.
hist_users() { "$KEYHOLE" history "$1" "$uuid" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | tr '\n' ' ' | sed 's/ $//'; }

# expect <label> <vault> <usernames>: the history in the file, not the mirror.
expect() {
    rm -rf "$2.mirror"
    local got; got="$(hist_users "$2")"
    [ "$got" = "$3" ] || { echo "FAIL: $1: history is [$got] (expected [$3])"; exit 1; }
}

# expect_gone <label> <verb> <version>: refused by name, changing nothing.
expect_gone() {
    if "$KEYHOLE" --at 6000000 "$2" "$A" "$uuid" "$3" >"$TMP/out" 2>&1; then
        echo "FAIL: $1: $2 of a version that is gone succeeded"; exit 1
    fi
    grep -q "HistoryVersionGone" "$TMP/out" \
        || { echo "FAIL: $1: refused, but not with HistoryVersionGone:"; cat "$TMP/out"; exit 1; }
    expect "$1: after the refused $2" "$A" "vB vC"
}

# stale <name>: sets A, B, uuid, and vA, vB, vC as device 1 listed them
# before device 2's deletion of vA reached it.
stale() {
    A="$TMP/$1-a.kdbx"; B="$TMP/$1-b.kdbx"
    "$KEYHOLE" create "$A" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$A" E --username vA >/dev/null
    uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
    "$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username vB >/dev/null
    "$KEYHOLE" --at 3000000 update-entry "$A" "$uuid" --username vC >/dev/null
    "$KEYHOLE" --at 4000000 update-entry "$A" "$uuid" --username live >/dev/null
    cp "$A" "$B"
    vA="$(version_at "$A" "$uuid" 0)"; vB="$(version_at "$A" "$uuid" 1)"; vC="$(version_at "$A" "$uuid" 2)"
    [ -n "$vA" ] && [ -n "$vB" ] && [ -n "$vC" ] || { echo "FAIL(setup $1): expected three versions"; exit 1; }
    "$KEYHOLE" --at 5000000 delete-history "$B" "$uuid" "$(version_at "$B" "$uuid" 0)" >/dev/null
    "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
    expect "setup $1" "$A" "vB vC"
}

# The middle version: its old position now holds vC.
stale middle
"$KEYHOLE" --at 6000000 delete-history "$A" "$uuid" "$vB" >/dev/null
expect "deleting vB" "$A" "vC"
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
expect "deleting vB, on the other device" "$B" "vC"

# The newest version: its old position now holds nothing.
stale newest
"$KEYHOLE" --at 6000000 delete-history "$A" "$uuid" "$vC" >/dev/null
expect "deleting vC" "$A" "vB"

# The one the other device deleted: gone, and said so.
stale deleted
expect_gone "vA" delete-history "$vA"
expect_gone "vA" restore-history "$vA"

# Restoring picks by the same identity.
stale restore
"$KEYHOLE" --at 6000000 restore-history "$A" "$uuid" "$vB" >/dev/null
rm -rf "$A.mirror"
"$KEYHOLE" list "$A" | grep "$uuid" | grep '<vB>' >/dev/null \
    || { echo "FAIL: restoring vB made something else the live entry: $("$KEYHOLE" list "$A")"; exit 1; }

echo "PASS: a version chosen before a sync is the one deleted or restored after it, or is named as gone, across a fresh disk read"
