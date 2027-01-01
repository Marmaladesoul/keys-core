#!/usr/bin/env bash
#
# Scenario: a vault let go only if another device has it isn't let go on
# the word of a device that never had it.
#
# A and B sync a throwaway keyfile vault, indexed in their account. C is in
# the account too, syncing only a vault of its own. B says in the account
# that it holds A's present copy.
#
# With B away and C up, A is asked to let the vault go if it's held
# elsewhere. C can hold the release, but has no copy, so after the service's
# deadline the release is refused as unseen and A keeps its copy. With B up
# too, B hears it, and A lets the vault go, keeping its copy aside. Asked
# while A's copy is newer than the one B says it holds, it is refused at
# once.
#
# Across a close and reopen: B, in a fresh process with its mirror gone,
# reads A's release and still holds the vault on disk.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# The service's deadline for hearing a release (keys-sync's
# RELEASE_SEEN_DEADLINE, 60 s), with room for the refusal to show.
RELEASE_UNSEEN_WAIT_SECS=90

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM_B="$WORK/room-b"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM_B" "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
LOCK_B="$WORK/b.lock"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
"$KEYHOLE" create "$VC" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VC" "C's own" $(keyfile) >/dev/null

# ── A and B sync the vault; C, in the account, has only its own ─────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
serve a "$A" "$VA" --add-device "$ROOM_C"
serve b "$B" "$VB"
serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --create "$WORK/ticket-c"
await c "^serve: account paired$"
for who in a b c; do
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
done
stop c
stop b
stop a
echo "ok: three devices in the account, two of them syncing the vault"

# vouch: B says it holds A's present copy: its holding names the copies it
# has merged in its current run, written at each unlock. Given a line, waits
# for B to print it before that unlock. B is left running: its next run
# would name only what it merges in that one. A is stopped once it has read
# B's word.
vouch() {
    serve a "$A" "$VA"
    serve b "$B" "$VB" --lock-file "$LOCK_B"
    await b "^serve: took part$"
    await_status a "$SETTLED"
    [ -z "${1:-}" ] || await b "$1"
    await_status b "$SETTLED"
    touch "$LOCK_B"
    await b "^serve: locked$"
    rm "$LOCK_B"
    await_count b "^serve: took part$" 2
    await a "^fleet: copy up-to-date elsewhere=true$"
    stop a
}
vouch
stop b

# ── only C to hear it: A keeps the vault ────────────────────────────────────
serve c "$C" "$VC"
serve a "$A" "$VA" --release-if-held
SYNC_WAIT_SECS=$RELEASE_UNSEEN_WAIT_SECS await a "^serve: release refused \(ReleaseUnseen\)$"
stop a
stop c
never a "^serve: (released|copy kept aside)"
[ -e "$A/sync.doc" ] || { echo "FAIL: A dropped its document on C's word"; exit 1; }
on_disk "$VA" "Made before sync"
echo "ok: C, with no copy, couldn't hear the release for B, and A kept the vault"

# ── A's copy newer than the one B holds: refused at once ────────────────────
"$KEYHOLE" create-entry "$VA" "Made on A later" $(keyfile) >/dev/null
serve a "$A" "$VA" --release-if-held
await a "^serve: release refused \(SwitchOffRefused \{ reason: NotUpToDateElsewhere \}\)$"
stop a
on_disk "$VA" "Made on A later"
echo "ok: with a newer copy on A than B has, A kept the vault"

# ── B hears it: A lets the vault go ─────────────────────────────────────────
vouch "^activity: Merged( |$)"
await_in_file "$VB" "Made on A later"
serve c "$C" "$VC"
serve a "$A" "$VA" --release-if-held
await a "^serve: released \(Done\)$"
await a "^serve: copy kept aside$"
stop a
stop c
stop b
[ ! -e "$VA" ] || { echo "FAIL: A's copy is still in sync"; exit 1; }
on_disk "$VA.switched-off" "Made on A later"
echo "ok: B, which holds A's copy, heard the release, and A let the vault go"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VB.mirror"
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1 ready=1 released=1$"
stop b
on_disk "$VB" "Made on A later"
echo "ok: B, fresh, reads A's release and holds the vault"

echo "PASS: $(basename "$0" .sh)"
