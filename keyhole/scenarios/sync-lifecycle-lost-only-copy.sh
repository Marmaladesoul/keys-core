#!/usr/bin/env bash
#
# Scenario: a lost device can't stop itself being shut out by switching on,
# for the devices that remain, a vault only it has.
#
# A and C sync one throwaway keyfile vault. B, in the same account, never
# had that one; it indexes a vault of its own and switches it on for A and
# for C, neither of which takes it up. B is then lost.
#
# Neither A nor C can re-key B's vault: they have no copy. Lost or Stolen
# that says nothing of it is refused, naming it. Removing B while writing
# it off is refused too, since a removal counts B's own seals as a sign that
# A and C may hold it. Lost or Stolen counts only what the devices kept
# signed, so there the write-off is accepted, with C kept but left out of
# the re-key of the vault A and C share.
#
# A and C follow the account to its new keys, and across fresh processes B
# is told it was removed and is given nothing to follow with.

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
as a
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VC"
cp "$WORK/a.keyfile" "$WORK/c.keyfile"
cp "$WORK/a.keyfile" "$WORK/old.keyfile"
as b
"$KEYHOLE" create "$VB" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VB" "Only on B" $(keyfile) >/dev/null

# refused <name> <regex>: the run ends by itself, failing, with a line that
# matches.
refused() {
    local status=0
    wait "$(cat "$WORK/$1.pid")" || status=$?
    [ "$status" -ne 0 ] || { echo "FAIL: $1's run wasn't refused:"; cat "$WORK/$1.out"; exit 1; }
    grep -qE -- "$2" "$WORK/$1.out" \
        || { echo "FAIL: $1 ended without '$2':"; cat "$WORK/$1.out"; exit 1; }
}

# ── one account: A and C share a vault, B has another ───────────────────────
as a; serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket" --index-vault
as b; serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --create "$WORK/ticket-b" --index-vault
await a "^serve: account paired$"
await b "^serve: account paired$"
await b "^serve: vault indexed$"
await b "^serve: took part$"
await a "^serve: roster 2$"
stop a
stop b
as a; serve a "$A" "$VA" --add-device "$ROOM_C" --switch-on "$C"
as b; serve b "$B" "$VB" --switch-on "$A"
as c; serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
await c "^serve: took part$"
for who in a c; do
    await "$who" "^fleet: indexed epoch=1 ready=2 released=0$"
done
echo "ok: A and C share a vault, and B has one of its own"

# ── B switches its vault on for A and for C, which don't take it up ─────────
await b "^serve: switched on Sealed$"
stop b
as b; serve b "$B" "$VB" --switch-on "$C"
await b "^serve: switched on Sealed$"
stop a
stop c
echo "ok: B switched its vault on for A and C"

# ── B is lost: what is refused, and what shuts it out ───────────────────────
# B, still online, gives A what it wrote last: the refusals show A read it.
as a; serve a "$A" "$VA" --lost-or-stolen --keep "$C" --recovery-code "$A/recovery-code" \
    --rekey --leave-out "$C"
refused a "lost or stolen refused \(RemovalRefused .*VaultsNotRekeyed"
as a; serve a "$A" "$VA" --remove-device "$B" --write-off-vault "$B/sync.fleet-vault"
refused a "removal refused \(RemovalRefused .*AnotherDeviceMayHold"
echo "ok: B's vault can't be passed over, nor written off by a removal"
stop b

as a; serve a "$A" "$VA" --lost-or-stolen --keep "$C" --recovery-code "$A/recovery-code" \
    --rekey --leave-out "$C" --write-off-vault "$B/sync.fleet-vault"
as c; serve c "$C" "$VC"
await a "^serve: lost or stolen epoch=1 with-code=true$"
await a "^serve: took up re-key doc "
await a "^fleet: indexed epoch=2 ready=1 released=0$"
await c "^serve: named move epoch=1 doc="
await c "^serve: re-key refused \(RekeyRefused \{ reason: NotSealedHere \}\)$"
for who in a c; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop c
opens_only_with_its_keyfile a
echo "ok: Lost or Stolen wrote B's vault off and shut B out, with C kept and left out"

# ── fresh: B is out, and C still in ─────────────────────────────────────────
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
await b "^serve: removed from the account successor_epoch=1$"
for who in a c; do
    await "$who" "^serve: fleet epoch 1$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
stop c
never b "^serve: named move"
as c; on_disk "$VC" "Made before sync"
echo "ok: B is told it was removed, and A and C stay in the account"

echo "PASS: $(basename "$0" .sh)"
