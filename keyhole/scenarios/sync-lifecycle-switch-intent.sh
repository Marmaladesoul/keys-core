#!/usr/bin/env bash
#
# Scenario: a device switches a vault off for another, and the other reads
# it, now and after a close and reopen.
#
# Device A makes the account, adds device B, creates the vault's document
# and indexes it; B joins it and takes its part. Then A switches the vault
# off for B: a switch intent in the fleet document, which any device may
# set. Both read it: one device switched off, and on B it names B.
#
# Writing the intent changes nothing else: B still holds the vault (what a
# device does when it reads one is not part of this run).
#
# Across a close and reopen: B, in a fresh process with its mirror gone,
# still reads the intent from the fleet document.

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

# ── A switches the vault off for B ──────────────────────────────────────────
serve a "$A" "$VA" --switch-off "$B"
await a "^serve: switch-off written$"
await a "^fleet: switches off=1 here=unset$"
await b "^fleet: switches off=1 here=off$"
stop a
stop b
on_disk "$VB" "Made before sync"
echo "ok: A switched the vault off for B, both read it, and B still holds it"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VB.mirror"
serve b "$B" "$VB"
await b "^fleet: switches off=1 here=off$"
stop b
echo "ok: B, fresh, still reads the switch-off"

echo "PASS: sync-lifecycle-switch-intent"
