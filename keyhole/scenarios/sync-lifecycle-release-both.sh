#!/usr/bin/env bash
#
# Scenario: of two devices that let the same vault go at once, at least one
# leaves its copy in place.
#
# Devices A and B are the only two with the vault, both up to date. Each
# asks the sync service to release and remove it at the same moment, and
# each can be answered by the other. A device sets its copy aside only
# if another device still has one by the read of the account that began
# after it was answered, so at least one of the two copies stays in place,
# and opens with everything in it.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# The service's deadline for hearing a release (keys-sync's
# RELEASE_SEEN_DEADLINE, 60 s), with room for the refusal to show.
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

serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
echo "ok: account made, vault synced and indexed on both"

# ── each says in the account which copy it has ──────────────────────────────
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^fleet: copy elsewhere=true$"
await b "^fleet: copy elsewhere=true$"
stop a
stop b
echo "ok: each device reads that the other has a copy"

# ── both let it go at once ──────────────────────────────────────────────────

serve a "$A" "$VA" --release
serve b "$B" "$VB" --release
settled="^serve: (copy kept aside|copy kept, no other device has one|release refused \(ReleaseUnseen\))$"
SYNC_WAIT_SECS=$RELEASE_UNSEEN_WAIT_SECS await a "$settled"
SYNC_WAIT_SECS=$RELEASE_UNSEEN_WAIT_SECS await b "$settled"
stop a
stop b
# Each asked while its read still counted the other's copy: what keeps one is
# the read after.
for who in a b; do
    [ "$(grep "^fleet: copy elsewhere=" "$WORK/$who.out" | sed -n 1p)" = "fleet: copy elsewhere=true" ] \
        || { echo "FAIL(setup): $who never counted the other's copy"; dump; exit 1; }
done
for who in a b; do echo "$who: $(grep -E "$settled" "$WORK/$who.out")"; done

kept=0
for vault in "$VA" "$VB"; do
    [ -e "$vault" ] || continue
    rm -rf "$vault.mirror"
    on_disk "$vault" "Made before sync"
    kept=$((kept + 1))
done
[ "$kept" -ge 1 ] || { echo "FAIL: both devices set their copy aside"; exit 1; }
echo "ok: $kept of the two copies stayed in place"

echo "PASS: sync-lifecycle-release-both"
