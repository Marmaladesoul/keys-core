#!/usr/bin/env bash
#
# Scenario: a device doesn't say it holds a copy whose merge it lost before
# saving, so no other device lets its own go on that word.
#
# Device B merges device A's new copy, every save fails, and B locks and
# deletes its mirror. It unlocks and its file is written again with nothing
# new in it. B has switched the vault off for A, which lets its copy go once
# B's holding names it: by then B must have the entry in its vault file.
#
# Each device's holding is written as it unlocks, so B locks and unlocks
# once more before A, stopped meanwhile, reads it. A reads it while locked.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
LOCK_A="$WORK/a.lock"
LOCK_B="$WORK/b.lock"
HELD="$WORK/b.unsaved"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
# B's copy has an entry of its own, so B publishes one: only a device with a
# copy of its own in the document counts as holding the vault.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

# How long A, locked and in touch with B, has to read B's latest holding: no
# line of its output says which holding it read.
HEAR_SECS=5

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

# await_quietly <name> <regex> <secs>: whether <name>'s current run shows a
# line that matches within <secs>.
await_quietly() {
    local tenths=$(($3 * 10))
    until grep -qE -- "$2" "$WORK/$1.out" 2>/dev/null; do
        [ "$tenths" -gt 0 ] || return 1
        sleep 0.1
        tenths=$((tenths - 1))
    done
}

serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
echo "ok: account made, vault synced and indexed"

# ── B switches the vault off for A, before A has anything new ───────────────
serve b "$B" "$VB" --switch-off "$A"
await b "^serve: switch-off written$"
stop b

# ── B merges A's copy, never saves it, and locks ────────────────────────────
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
touch "$HELD"
serve a "$A" "$VA"
serve b "$B" "$VB" --unsaved-while "$HELD" --lock-file "$LOCK_B"
await b "^activity: Merged( |$)"
await a "^fleet: switches off=1 here=off$"
await a "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
stop a
touch "$LOCK_B"
await b "^serve: locked$"
echo "ok: B merged A's copy and locked with it unsaved; A waits to be vouched for"

# ── B's file is written again without it, and B unlocks ─────────────────────
# Re-keyed to the keys it has: new bytes, the same contents.
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$VB" $(keyfile) \
    --new-keyfile "$KEYFILE" >/dev/null
rm -rf "$VB.mirror" "$HELD"
rm "$LOCK_B"
await_count b "^serve: took part$" 2
await_status b "merge=UpToDate publish=Current"
touch "$LOCK_B"
await_count b "^serve: locked$" 2
rm "$LOCK_B"
await_count b "^serve: took part$" 3

# ── A lets its copy go on B's word: B has the entry ─────────────────────────
# A hears from B while it is locked, then acts as it unlocks. It may merge
# what B published first, and so publish a copy B doesn't vouch for yet: B
# says it holds that one too as it next unlocks.
touch "$LOCK_A"
serve a "$A" "$VA" --lock-file "$LOCK_A"
await a "^activity: PeerUp( |$)"
await a "^fleet: switches off=1 here=off$"
sleep "$HEAR_SECS"
rm "$LOCK_A"
await a "^serve: took part$"
unlocks=3
while ! await_quietly a "^serve: switched off here \(Done\)$" "$HEAR_SECS"; do
    [ "$unlocks" -lt 8 ] || { echo "FAIL: A never let its copy go"; dump; exit 1; }
    touch "$LOCK_B"
    await_count b "^serve: locked$" "$unlocks"
    rm "$LOCK_B"
    unlocks=$((unlocks + 1))
    await_count b "^serve: took part$" "$unlocks"
done
stop a
stop b
on_disk "$VB" "Made on A"
echo "ok: A let its copy go once B's vault file held it"

echo "PASS: sync-lifecycle-unsaved-not-vouched"
