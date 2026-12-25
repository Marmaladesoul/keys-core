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
# with its mirror gone. A keeps its copy: B holds one, but A hadn't switched
# the vault on for it, so no other device is a member.
#
# That leaves nobody to switch the vault on for B. B isn't stranded: holding
# the vault, it re-keys it, and is a member again.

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
await a "^serve: copy kept, no other device has one$"
await b "^fleet: indexed epoch=1 ready=[0-9]+ released=1$"
stop a
stop b
on_disk "$VA" "Made before sync"
echo "ok: the release just after indexing was heard, and A kept its copy"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VB.mirror"
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1 ready=[0-9]+ released=1$"
stop b
on_disk "$VB" "Made before sync"
echo "ok: B, fresh, still reads A's release and holds the vault"

# ── nobody left to switch it on for B: B re-keys it ─────────────────────────
cp "$KEYFILE" "$WORK/b.keyfile"
KEYFILE="$WORK/b.keyfile"
serve b "$B" "$VB" --rekey-vault
await b "^serve: re-keyed the vault members=[0-9]+$"
await b "^serve: took up re-key doc "
await b "^serve: took part$"
await b "^fleet: indexed epoch=2 ready=1 released=0$"
stop b
on_disk "$VB" "Made before sync"
echo "ok: B re-keyed the vault, and is a member of it"

echo "PASS: sync-lifecycle-release-just-indexed"
