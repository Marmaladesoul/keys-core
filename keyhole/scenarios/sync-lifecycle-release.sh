#!/usr/bin/env bash
#
# Scenario: a device lets a vault go only once another device has its
# release.
#
# Device A makes the account, adds device B, creates the vault's document
# and puts the vault into the account's index (the account signs its first
# epoch), keeping its id there; B joins it and takes its part. Then A asks
# the sync service to release and remove the vault, which writes A's
# released holding to the fleet document and returns only once another
# current device says its store holds that entry whole.
#
# With B down, nobody can say so: after the service's deadline the release
# is refused as unseen, nothing is removed, and A's copy is still on disk.
# With B up, B fetches it and says so when asked, the service removes the
# vault, and only then does A take its copy out of sync: the vault file is
# kept aside, still holding its entry, and its mirror and the ids it kept go.
# Another writer had put in place a file with an entry of its own and without
# some of another's old versions, and A was opened over it in an earlier process: the copy kept aside has them,
# as nothing else will once the mirror is gone.
#
# Across a close and reopen: B, in a fresh process with its mirror gone,
# still reads A's release from what its fleet reads kept, and still holds
# the vault on disk; A, in a fresh process, has no document for the vault,
# so nothing resumes.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long A waits for a release nobody holds: the service's deadline for
# hearing one (keys-sync's RELEASE_SEEN_DEADLINE, 60 s), with room for the
# refusal to show.
RELEASE_UNSEEN_WAIT_SECS=90

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
# B's copy has an entry of its own, so B publishes a copy for its holding to
# name: a device that names none isn't counted as having one.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

# ── one run each: account, Add Device, the vault, and its epoch ─────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await a "^activity: Published( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
echo "ok: account made, vault synced and indexed"

# ── each says in the account which copy it has ──────────────────────────────
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^fleet: copy elsewhere=true$"
await b "^fleet: copy elsewhere=true$"
stop a
stop b
echo "ok: each device reads that the other has a copy"

# ── nobody to hear the release: nothing is removed ──────────────────────────
serve a "$A" "$VA" --release
SYNC_WAIT_SECS=$RELEASE_UNSEEN_WAIT_SECS await a "^serve: release refused \(ReleaseUnseen\)$"
stop a
never a "^serve: (released|copy kept aside)"
[ -e "$A/sync.doc" ] || { echo "FAIL: A dropped its document id unheard"; exit 1; }
on_disk "$VA" "Made before sync"
echo "ok: with B down, the release went unheard and A kept its copy"

# ── A's file loses old versions only its mirror and no engine remembers ─────
uuid="$("$KEYHOLE" list "$VA" $(keyfile) | awk '/Made before sync/ && !seen++ {print $1}')"
"$KEYHOLE" update-entry "$VA" $(keyfile) "$uuid" --username first >/dev/null
cp "$VA" "$WORK/older.kdbx"
"$KEYHOLE" update-entry "$VA" $(keyfile) "$uuid" --username second >/dev/null
"$KEYHOLE" update-entry "$VA" $(keyfile) "$uuid" --username first >/dev/null
# An entry of its own to bring in: a merge that takes something, from a file
# whose present fields all match, records that file as holding everything.
"$KEYHOLE" create-entry "$WORK/older.kdbx" "From another writer" $(keyfile) >/dev/null
mv "$WORK/older.kdbx" "$VA"
"$KEYHOLE" list "$VA" $(keyfile) >/dev/null
# has_old_version <vault>: read with no mirror.
has_old_version() {
    rm -rf "$WORK/versions.kdbx" "$WORK/versions.kdbx.mirror"
    cp "$1" "$WORK/versions.kdbx"
    local versions
    versions="$("$KEYHOLE" history "$WORK/versions.kdbx" $(keyfile) "$uuid")"
    grep -qw "second" <<<"$versions"
}
if has_old_version "$VA"; then
    echo "FAIL(setup): A's file has the old version"; exit 1
fi

# ── B hears it: the vault goes, then the copy ───────────────────────────────
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1"
serve a "$A" "$VA" --release
await a "^serve: released \(Done\)$"
await a "^serve: copy kept aside$"
await b "^fleet: indexed epoch=1 ready=1 released=1$"
stop a
stop b
for gone in "$VA" "$VA.mirror" "$A/sync.doc" "$A/sync.fleet-vault"; do
    [ ! -e "$gone" ] || { echo "FAIL: $gone is still there"; exit 1; }
done
cp "$VA.switched-off" "$WORK/kept.kdbx"
on_disk "$WORK/kept.kdbx" "Made before sync"
has_old_version "$VA.switched-off" \
    || { echo "FAIL: the old version went with the mirror"; exit 1; }
echo "ok: once B had the release, A removed the vault and kept its whole copy aside"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VB.mirror"
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1 ready=1 released=1$"
stop b
on_disk "$VB" "Made before sync"
echo "ok: B, fresh, still reads A's release and holds the vault"

a_out="$WORK/a-fresh.out"
if "$KEYHOLE" sync-serve "$A" --vault "$VA" --peers "$PEERS" \
    --stop-file "$WORK/a-fresh.stop" $(keyfile) >"$a_out" 2>&1; then
    echo "FAIL: A resumed a vault it let go:"; cat "$a_out"; exit 1
fi
grep -qF "no document yet" "$a_out" \
    || { echo "FAIL: A refused for another reason:"; cat "$a_out"; exit 1; }
echo "ok: A, fresh, has nothing to resume"

echo "PASS: sync-lifecycle-release"
