#!/usr/bin/env bash
#
# Scenario: the size an account may grow to (16 of its own devices, 50
# indexed vaults), run by the sync service, each device in one process.
#
# A makes an account, adds B, and both sync a throwaway vault that isn't
# indexed yet. A then grows the account by fiat to 15 devices and 50 vaults
# (made-up devices and vaults, signed by the account's keys and written
# straight to the fleet document) and adds C, the 16th device. Then each
# way of growing it further is refused, before anything is written:
#  - C turns sync on for its own vault: no document is made, C's file is
#    untouched and it has no document to sync;
#  - A indexes the vault A and B sync: refused, nothing written;
#  - A adds a 17th device: refused before any pairing starts.
#
# Then the account is grown past both limits by fiat (17 devices, 51
# vaults), as two devices adding at once could leave it: it still opens
# and reads in full, an edit on A still reaches B, and A removes a made-up
# device, B following.
#
# Last, a removal that would carry over more than a reader takes from one
# device: B writes about 200 and A about 2,150 of 2,400 made-up vaults,
# which no reader keeps between reads but each reads in full, and A's removal of a made-up
# device is refused as too large. Nothing is written: no move is named, and
# the account still lists that device. The same removal, writing off 500 of
# the made-up vaults (which no device holds), then fits and runs.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM_B="$WORK/room-b"
ROOM_C="$WORK/room-c"
ROOM_D="$WORK/room-d"
mkdir -m 700 "$ROOM_B" "$ROOM_C" "$ROOM_D"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"
"$KEYHOLE" create "$VC" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VC" $(keyfile) "C's own" >/dev/null

# open_with <name> <devices>: <name>'s read of the account, in full, lists
# <devices> current devices.
open_with() {
    await "$1" "^account: open devices=$2 roster=$2 problems=\[\]$"
}

# ── the account: A adds B; both sync a vault not yet indexed ─────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
open_with a 2
open_with b 2
await_status b "$SETTLED"
stop a
stop b
echo "ok: two devices in the account"

# ── grown to 15 devices and 50 vaults; C is the 16th ─────────────────────────
serve a "$A" "$VA" --fill-devices 15 --fill-vaults 50
await a "^serve: filled devices=15 vaults=50$"
stop a
c_before="$(shasum "$VC")"
serve a "$A" "$VA" --add-device "$ROOM_C"
serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --create "$WORK/ticket-c"
await a "^serve: account paired$"
await c "^serve: account paired$"
open_with a 16
await c "^serve: room refused \(AccountFull \{ full: Vaults \}\)$"
await c "^serve: create refused \(AccountFull \{ full: Vaults \}\)$"
await c "^serve: stopped$"
stop a
stop c
never c "^serve: doc "
[ ! -e "$C/sync.doc" ] || { echo "FAIL: C keeps a document for its vault"; dump; exit 1; }
[ "$(shasum "$VC")" = "$c_before" ] || { echo "FAIL: C's vault file changed"; dump; exit 1; }
echo "ok: a full account makes no document for a new vault, and its file is untouched"

# ── indexing a vault, and a 17th device, refused ─────────────────────────────
serve a "$A" "$VA" --index-vault
await a "^serve: indexing refused \(IndexRefused \{ reason: AccountFull \}\)$"
stop a
never a "^serve: vault indexed$"
# Refused before an id was handed out: A names the vault by none.
[ ! -e "$A/sync.fleet-vault" ] || { echo "FAIL: A was handed an id for a vault it can't index"; exit 1; }
serve a "$A" "$VA" --add-device "$ROOM_D"
await a "^serve: add device refused \(AccountFull \{ full: Devices \}\)$"
open_with a 16
stop a
[ -z "$(ls -A "$ROOM_D")" ] || { echo "FAIL: A started a pairing"; ls -la "$ROOM_D"; exit 1; }
echo "ok: a full account indexes no more vaults and adds no more devices"

# ── past both limits: it opens, syncs and removes ────────────────────────────
serve a "$A" "$VA" --fill-devices 17 --fill-vaults 51
await a "^serve: filled devices=17 vaults=51$"
stop a
"$KEYHOLE" create-entry "$VA" $(keyfile) "Added past the limits" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
open_with a 17
open_with b 17
await b "^serve: saved$"
stop a
stop b
on_disk "$VB" "Added past the limits"
serve a "$A" "$VA" --remove-device "$A/fake-devices/5.id"
serve b "$B" "$VB"
await a "^serve: removed device epoch=1$"
for who in a b; do
    await "$who" "^serve: named move epoch=1 doc="
    open_with "$who" 16
done
stop a
stop b
echo "ok: an account past its limits opens, syncs and removes a device"

# ── a removal too large to carry over, refused ───────────────────────────────
# Together they hold more than one writer may, and neither alone does: B
# writes a few hundred, which A fetches, then A writes the rest itself.
# Running, B would be fetching A's thousands for longer than this waits,
# and nothing here needs it to.
# Records are written one at a time, and a slow machine writes about 16 a
# second: over two minutes for A's 2,150, and nearly as long for the removal below
# that carries over the rest.
SYNC_WAIT_SECS=300
serve b "$B" "$VB" --fill-vaults 250
await b "^serve: filled devices=16 vaults=250$"
serve a "$A" "$VA"
await a "^serve: account vaults 250$"
stop a
stop b
serve a "$A" "$VA" --fill-vaults 2400
await a "^serve: filled devices=16 vaults=2400$"
stop a
serve a "$A" "$VA" --remove-device "$A/fake-devices/6.id"
await a "removal refused \(RemovalRefused \{ reason: TooLarge \}\)"
status=0
wait "$(cat "$WORK/a.pid")" || status=$?
rm -f "$WORK/a.pid"
[ "$status" -ne 0 ] || { echo "FAIL: A's refused removal exited cleanly"; exit 1; }
never a "^serve: removed device"
serve a "$A" "$VA"
await a "^account: open devices=16 roster=16 problems=\[KeptTooLarge\]$"
stop a
echo "ok: a removal too large to carry over is refused, and nothing moves"

# ── writing off vaults nobody holds makes it fit ─────────────────────────────
# The made-up vaults have no holder, so a removal may write them off; the
# same removal, writing off 500 of them, carries over the rest and runs.
serve a "$A" "$VA" --remove-device "$A/fake-devices/6.id" --write-off-filled 500
await a "^serve: removed device epoch=2$"
stop a
serve a "$A" "$VA"
await a "^serve: account vaults 1900$"
await a "^account: open devices=15 roster=15 "
stop a
echo "ok: writing off vaults nobody holds lets the removal run, and it reads in full"
