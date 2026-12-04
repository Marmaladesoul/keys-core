#!/usr/bin/env bash
#
# Scenario: a lone survivor removes a device whose last fleet write it never
# fetched, run by the sync service, each device in one process.
#
# Device A makes an account and adds B, and both sync one throwaway keyfile
# vault.
# Then B writes to the fleet document once more (it signs the vault into the
# account's index), and A, which can't fetch what B wrote (`--never-fetch-from`:
# as when B, now lost, was the only device serving it), reads the fleet
# incomplete. With B gone, A removes it all the same: a move's read may miss
# the removed device's own entries, since what they say B could already
# replace with newer records of its own, and nobody else's. A names the move
# and reads the new document at fleet epoch 1 with one device; the vault,
# whose index epoch only B's unfetched write held, isn't indexed there.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM_B="$WORK/room-b"
mkdir -m 700 "$ROOM_B"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
# Only a keyfile vault goes into the account's index.
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"

# ── the account: A adds B ────────────────────────────────────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
for who in a b; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
echo "ok: two devices in the account"

# ── B writes once more; A never fetches it ──────────────────────────────────
serve b "$B" "$VB" --index-vault
await b "^fleet: indexed epoch=1 "
serve a "$A" "$VA" --never-fetch-from "$B"
await a "^account: open devices=2 roster=2 problems=\[Incomplete\]$"
stop a
stop b
echo "ok: A's reads miss what B wrote"

# ── B is gone; A removes it ─────────────────────────────────────────────────
serve a "$A" "$VA" --never-fetch-from "$B" --remove-device "$B"
await a "^serve: removed device epoch=1$"
await a "^serve: named move epoch=1 doc="
await a "^serve: fleet epoch 1$"
await a "^account: open devices=1 roster=1 problems=\[\]$"
# The vault's epoch record was B's write that A never fetched, and nothing
# of A's names the vault, so it isn't in the new document's index.
await a "^fleet: unindexed$"
stop a
echo "ok: A removed B without the write only B served"

echo "PASS: sync-lifecycle-lone-survivor"
