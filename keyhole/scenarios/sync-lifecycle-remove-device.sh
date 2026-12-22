#!/usr/bin/env bash
#
# Scenario: Remove Device run by the sync service, each device in one
# process, all on the service's own node.
#
# Device A makes an account and adds B, then C, and all three sync one
# throwaway vault. Then A removes C: the service makes the new fleet
# document under a new key, writes it, carries A's word over, and writes the
# old document's successor and tombstone. B follows on its own read of the
# old document, joining the new one and carrying its own word over. A and B
# each store the move and name it, which is what the service takes as
# accepting it. C, removed, is sealed nothing to follow with.
#
# Then A and B restart on the account their directories hold: each names
# the new document, reads it at fleet epoch 1 with two devices, and an edit
# on A still reaches B's file.
#
# Last, C forgets the account: the service deletes the fleet documents and
# gives the node a new author and identity, and the run deletes the
# account's keys and the device's.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM_B="$WORK/room-b"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM_B" "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"
cp "$VA" "$VC"

# ── the account: A adds B, then C ────────────────────────────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
stop a
stop b

serve a "$A" "$VA" --add-device "$ROOM_C"
serve b "$B" "$VB"
serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
for who in a b c; do
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
done
await c "$SETTLED"
stop a
stop b
stop c
echo "ok: three devices in the account"

# ── A removes C; B follows ───────────────────────────────────────────────────
serve a "$A" "$VA" --remove-device "$C"
serve b "$B" "$VB"
serve c "$C" "$VC"
await a "^serve: removed device epoch=1$"
await a "^serve: named move epoch=1 doc="
await b "^serve: named move epoch=1 doc="
moved_a="$(grep -E '^serve: named move ' "$WORK/a.out" | sed 's/.* doc=//')"
moved_b="$(grep -E '^serve: named move ' "$WORK/b.out" | sed 's/.* doc=//')"
[ "$moved_a" = "$moved_b" ] \
    || { echo "FAIL: A moved to $moved_a, B to $moved_b"; dump; exit 1; }
for who in a b; do
    await "$who" "^serve: fleet epoch 1$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
stop c
never c "^serve: named move"
for who in a b; do
    [ "$(cat "$WORK/device-$who/fleet.doc")" = "$moved_a" ] \
        || { echo "FAIL: $who didn't store the new fleet document"; exit 1; }
done
echo "ok: A removed C, B followed, both named the move"

# ── restart on the new document: A edits while both are down ────────────────
"$KEYHOLE" create-entry "$VA" $(keyfile) "Added on A after the removal" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
for who in a b; do
    await "$who" "^serve: fleet epoch 1$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
await b "^activity: Merged( |$)"
await b "^serve: saved$"
stop a
stop b
for who in a b; do
    never "$who" "^serve: named move"
done
on_disk "$VB" "Added on A after the removal"
echo "ok: the move survives a restart, and A's edit reaches B"

# ── C forgets the account ────────────────────────────────────────────────────
identity_before="$(shasum "$C/node.identity")"
serve c "$C" "$VC" --forget-account
await c "^serve: account forgotten$"
stop c
[ "$(shasum "$C/node.identity")" != "$identity_before" ] \
    || { echo "FAIL: C's node kept its identity"; exit 1; }
for file in account.keys enrolment fleet.key fleet.doc device-sync.keys device-vault.keys; do
    [ ! -e "$C/$file" ] || { echo "FAIL: C kept $file"; exit 1; }
done
echo "ok: C forgot the account under a new node identity"

echo "PASS: sync-lifecycle-remove-device"
