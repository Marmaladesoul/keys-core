#!/usr/bin/env bash
#
# Scenario: a vault can be let go as soon as it is indexed.
#
# Devices A and B share an account and sync a vault the account doesn't
# index yet. Then A, in one run, puts the vault into the account's index and
# at once asks to release and remove it, before its next fleet read. The
# latest read is from before the vault was indexed, which is a read to wait
# for, not word that the account doesn't index the vault: a client told that
# removes the vault without the account hearing of it.
#
# So A's release must go through and B must read it, also in a fresh process
# with its mirror gone.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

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

# ── account, Add Device and the vault, not indexed ──────────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
stop a
echo "ok: account made, vault synced, not indexed"

# ── indexed and let go in one run ───────────────────────────────────────────
serve a "$A" "$VA" --index-vault --release
await a "^serve: vault indexed$"
await a "^serve: (released|release refused) "
never a "^serve: release refused"
await a "^serve: copy kept aside$"
await b "^fleet: indexed epoch=1 ready=[0-9]+ released=1$"
stop a
stop b
for gone in "$VA" "$VA.mirror" "$A/sync.doc" "$A/sync.fleet-vault"; do
    [ ! -e "$gone" ] || { echo "FAIL: $gone is still there"; exit 1; }
done
echo "ok: the release just after indexing was heard, and A took its copy out of sync"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VB.mirror"
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1 ready=[0-9]+ released=1$"
stop b
on_disk "$VB" "Made before sync"
echo "ok: B, fresh, still reads A's release and holds the vault"

echo "PASS: sync-lifecycle-release-just-indexed"
