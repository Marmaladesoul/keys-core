#!/usr/bin/env bash
#
# Scenario: a device whose vault file is replaced by an older one while it is
# locked still has every copy it had merged, though the device that wrote
# one has let its own go since.
#
# Device B merges device A's new copy, saves it and says so to the account.
# B locks, and an older file is put in place of its own, its mirror gone too:
# what the account reads of B is now out of date, and B can't say so while
# it is locked. A, which B switched the vault off for, lets its copy go on
# that word, and everything of A's is deleted. Once B unlocks, it merges A's
# copy again, from its own store of the document.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
OLDER="$WORK/older.kdbx"
KEYFILE="$WORK/vault.keyfile"
LOCK_A="$WORK/a.lock"
LOCK_B="$WORK/b.lock"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
# B's copy has an entry of its own, so B publishes one: only a device with a
# copy of its own in the document counts as holding the vault.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

# How long A, locked and in touch with B, has to read B's latest holding: no
# line of its output says which holding it read.
HEAR_SECS=5
# How long the two have to merge what each publishes on merging the other's.
SETTLE_SECS=5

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
cp "$VB" "$OLDER"
# What B names A by at each unlock, once A's own is deleted.
cp -R "$A" "$WORK/a-named"
echo "ok: account made, vault synced and indexed"

# ── B merges A's copy, and says so as it next unlocks ───────────────────────
# Both settle first, so A has nothing of B's left to merge later: it would
# publish what it merged, which B doesn't vouch for.
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB" --lock-file "$LOCK_B"
await b "^activity: Merged( |$)"
sleep "$SETTLE_SECS"
await_status a "merge=UpToDate publish=Current"
await_status b "merge=UpToDate publish=Current"
stop a
touch "$LOCK_B"
await b "^serve: locked$"
rm "$LOCK_B"
await_count b "^serve: took part$" 2
stop b
on_disk "$VB" "Made on A"
serve b "$B" "$VB" --switch-off "$WORK/a-named" --lock-file "$LOCK_B"
await b "^serve: took part$"
await b "^serve: switch-off written$"
await_status b "merge=UpToDate publish=Current"
touch "$LOCK_B"
await b "^serve: locked$"
echo "ok: B's vault file holds A's copy, the account says so, and A is switched off"

# ── An older file is put in place of B's while B is locked ──────────────────
cp "$OLDER" "$VB"
rm -rf "$VB.mirror"

# ── A lets its copy go on B's word, and all it had is deleted ───────────────
# A hears from B while it is locked, then acts as it unlocks.
touch "$LOCK_A"
serve a "$A" "$VA" --lock-file "$LOCK_A"
await a "^activity: PeerUp( |$)"
await a "^fleet: switches off=1 here=off$"
sleep "$HEAR_SECS"
rm "$LOCK_A"
await a "^serve: switched off here \(Done\)$"
stop a
rm -rf "$A" "$VA" "$VA".*
echo "ok: A let its copy go, and nothing of A's is left"

# ── B unlocks the older file, and has the entry again ───────────────────────
merged="$(grep -cE "^activity: Merged( |$)" "$WORK/b.out" || true)"
rm "$LOCK_B"
await_count b "^activity: Merged( |$)" $((merged + 1))
await_status b "merge=UpToDate publish=Current"
stop b
on_disk "$VB" "Made on A"
echo "ok: B merged A's copy again from its own store"

echo "PASS: sync-lifecycle-replaced-while-locked"
