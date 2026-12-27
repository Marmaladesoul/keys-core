#!/usr/bin/env bash
#
# Scenario: a lost device can't stop itself being shut out by switching on,
# for the devices that remain, a vault only it has.
#
# A and C sync one throwaway keyfile vault. B, in the same account, never
# had that one; it indexes a vault of its own and switches it on for A and
# for C, neither of which takes it up. B is then lost.
#
# Neither A nor C can re-key B's vault: they have no copy. Removing B while
# writing it off is refused, since a removal counts B's own seals as a sign
# that A and C may hold it. Lost or Stolen says first that it would leave
# B's vault out, held by no device that stays (it counts only what they
# signed), and then finishes without it, with C kept but left out of the
# re-key of the vault A and C share.
#
# A and C follow the account to its new keys, and across fresh processes B
# is told it was removed and is given nothing to follow with.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

source "$(dirname "$0")/sync-two-vaults.inc"

# refused <name> <regex>: the run ends by itself, failing, with a line that
# matches.
refused() {
    local status=0
    wait "$(cat "$WORK/$1.pid")" || status=$?
    [ "$status" -ne 0 ] || { echo "FAIL: $1's run wasn't refused:"; cat "$WORK/$1.out"; exit 1; }
    grep -qE -- "$2" "$WORK/$1.out" \
        || { echo "FAIL: $1 ended without '$2':"; cat "$WORK/$1.out"; exit 1; }
}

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
as a; serve a "$A" "$VA" --remove-device "$B" --write-off-vault "$B/sync.fleet-vault"
refused a "removal refused \(RemovalRefused .*AnotherDeviceMayHold"
echo "ok: a removal can't write B's vault off"
stop b

as a; serve a "$A" "$VA" --lost-or-stolen --keep "$C" --recovery-code "$A/recovery-code" \
    --rekey --leave-out "$C"
as c; serve c "$C" "$VC"
await a "^serve: would leave out $(cat "$B/sync.fleet-vault") held-by=0$"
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
echo "ok: Lost or Stolen left B's vault out and shut B out, with C kept and left out"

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
