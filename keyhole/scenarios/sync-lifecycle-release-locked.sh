#!/usr/bin/env bash
#
# Scenario: a device lets go of a vault that is locked and has no mirror (its
# client deletes it on locking). The release is heard, the vault file is kept
# aside whole, and the ids the device kept for the vault go: there's nothing
# to say about a mirror, and its absence doesn't stop the rest.
#
# Before that, a copy kept aside earlier has its mirror with it: the run stops
# without letting the vault go, nothing is touched, and once that copy is out
# of the way the next run lets the vault go.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
LOCK="$WORK/a.lock"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
# B's copy has an entry of its own, so B publishes a copy for its holding to
# name: a device that names none isn't counted as having one.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^activity: Published( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
# A device says which copy it has as it unlocks.
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^fleet: copy elsewhere=true$"
stop a

# ── an earlier copy that needs its mirror is in the way ─────────────────────
touch "$LOCK"
[ -d "$VA.mirror" ] || { echo "FAIL(setup): A has no mirror"; exit 1; }
EARLIER="$VA.switched-off"
echo "earlier copy" >"$EARLIER"
mkdir "$EARLIER.mirror"
echo "earlier mirror" >"$EARLIER.mirror/held"
serve a "$A" "$VA" --lock-file "$LOCK" --release
await a "a copy kept aside earlier needs its mirror"
status=0
wait "$(cat "$WORK/a.pid")" || status=$?
rm "$WORK/a.pid"
[ "$status" -ne 0 ] || { echo "FAIL: the run ended as if it had kept the copy aside"; exit 1; }
never a "^serve: (released|copy kept aside)"
for kept in "$VA" "$VA.mirror" "$A/sync.doc"; do
    [ -e "$kept" ] || { echo "FAIL: $kept is gone"; exit 1; }
done
[ "$(cat "$EARLIER" "$EARLIER.mirror/held")" = "earlier copy
earlier mirror" ] || { echo "FAIL: the earlier copy was touched"; exit 1; }
rm -rf "$EARLIER" "$EARLIER.mirror"
echo "ok: an earlier copy kept with its mirror isn't replaced"

# ── nothing in the way, and no mirror ───────────────────────────────────────
rm -rf "$VA.mirror"
serve a "$A" "$VA" --lock-file "$LOCK" --release
await a "^serve: released \(Done\)$"
await a "^serve: copy kept aside$"
stop a
stop b
never a "^serve: (unlocked|mirror)"
for gone in "$VA" "$VA.mirror" "$VA.switched-off.mirror" "$A/sync.doc" "$A/sync.fleet-vault"; do
    [ ! -e "$gone" ] || { echo "FAIL: $gone is still there"; exit 1; }
done
on_disk "$VA.switched-off" "Made before sync"

echo "PASS: sync-lifecycle-release-locked"
