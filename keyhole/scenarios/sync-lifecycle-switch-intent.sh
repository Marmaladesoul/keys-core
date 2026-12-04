#!/usr/bin/env bash
#
# Scenario: a device switches a vault off for another, which lets it go
# only once a third device vouches for its copy, and keeps the copy out of
# sync.
#
# Device A makes the account, adds device B, creates the vault's document
# and indexes it; B joins it with a copy of its own and takes its part.
#
# A switches the vault off for B: a switch intent in the fleet document,
# which any device may set. Both read it. B acts on it as a client does,
# with no one asked, but its guard doesn't count the intent's writer: A is
# the only other device holding the vault, so B waits and keeps syncing.
#
# B, switched off itself, then tries to switch the vault off for A: the
# writer's own check refuses it, as it would leave no device holding the
# vault (B's switch-off counts as carried out).
#
# A adds device C, which joins the vault's document with a copy and takes
# its part. Once C has merged B's copy and says so (its holding, written
# again at its next unlock), C vouches for B's copy: B lets the vault go,
# keeping its copy aside rather than deleting it, and A reads B released.
#
# Across a close and reopen: C, in a fresh process with its mirror gone,
# still reads the switch-off and B's release from the fleet document.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM="$WORK/room"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM" "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
LOCK_C="$WORK/c.lock"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
cp "$VA" "$VC"
# B's copy has an entry of its own, so B publishes a copy of its own for C
# to merge and vouch for.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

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

# ── one run each: account, Add Device, the vault, and its epoch ─────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
never a "^fleet: switches"
never b "^fleet: switches"
echo "ok: account made, vault synced and indexed, nothing switched"

# ── A switches the vault off for B; B waits, as A can't vouch alone ─────────
serve a "$A" "$VA" --switch-off "$B"
await a "^serve: switch-off written$"
await a "^fleet: switches off=1 here=unset$"
await b "^fleet: switches off=1 here=off$"
await b "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
stop a
stop b
never b "^serve: switched off here"
on_disk "$VB" "Made before sync"
echo "ok: A switched the vault off for B, both read it, and B keeps it, as only A vouches"

# ── B can't switch A off: no device would be left holding the vault ─────────
serve b "$B" "$VB" --switch-off "$A"
await b "^serve: switch-off refused \(SwitchIntentRefused \{ reason: WouldLeaveNoHolder \}\)$"
await b "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
never b "^fleet: switches off=2"
echo "ok: B's switch-off of A was refused, B's own counting as carried out"

# ── C joins and vouches for B's copy; B lets the vault go, kept aside ───────
serve a "$A" "$VA" --add-device "$ROOM_C"
serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket" \
    --lock-file "$LOCK_C"
await c "^serve: account paired$"
await c "^serve: took part$"
await c "$SETTLED"
stop a
# C's holding is written at each unlock, with what it merged since it
# started: B's copy among it now.
touch "$LOCK_C"
await c "^serve: locked$"
rm "$LOCK_C"
await_count c "^serve: took part$" 2
await b "^serve: switched off here \(Done\)$"
await b "^serve: copy kept aside$"
[ ! -e "$VB" ] || { echo "FAIL: B's copy is still in sync"; exit 1; }
on_disk "$VB.switched-off" "Made on B"
on_disk "$VC" "Made on B"
serve a "$A" "$VA"
await a "^fleet: indexed epoch=1 ready=2 released=1$"
stop a
stop c
echo "ok: C vouched for B's copy, B let the vault go and kept its copy aside, and A reads it released"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VC.mirror"
serve c "$C" "$VC"
await c "^fleet: switches off=1 here=unset$"
await c "^fleet: indexed epoch=1 ready=2 released=1$"
stop c
echo "ok: C, fresh, still reads the switch-off and B's release"

echo "PASS: sync-lifecycle-switch-intent"
