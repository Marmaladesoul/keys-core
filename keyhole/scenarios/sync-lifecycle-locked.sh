#!/usr/bin/env bash
#
# Scenario: a locked vault waits for its unlock to merge, and merges then.
#
# Two devices of one account share a vault through the sync lifecycle. Device
# A edits the vault while B is down, then both come up with B's vault locked:
# B sees A's new copy and holds it pending its unlock, with no engine to
# merge it into and nothing saved. When B unlocks, the copy merges, B saves
# it to its file and publishes that. The merge is proven on disk by a fresh
# process with the mirror removed.
#
# Locking again mid-run takes the engine back and closes the mirror, saving
# nothing more, and the merge is in B's file.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
LOCK="$WORK/b.lock"
"$KEYHOLE" create "$VA" >/dev/null
cp "$VA" "$VB"

serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await b "^status: running peers=1 merge=UpToDate publish=Current"
stop a
stop b

# ── A edits; B comes up locked ──────────────────────────────────────────────
"$KEYHOLE" create-entry "$VA" "Added while B was locked" >/dev/null
touch "$LOCK"
serve b "$B" "$VB" --lock-file "$LOCK"
serve a "$A" "$VA"
await a "^activity: Published( |$)"
await b "^status: running peers=1 merge=PendingUnlock \{ heads: 1 \}"
# Long enough for more rounds to have run: still nothing merged or saved.
sleep 3
never b "^serve: unlocked$"
never b "^activity: (Merged|ConflictsParked)( |$)"
never b "^serve: saved$"
echo "ok: a locked vault holds a peer's copy pending"

# ── B unlocks ───────────────────────────────────────────────────────────────
rm "$LOCK"
await b "^serve: unlocked$"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "^activity: Published( |$)"
await b "^status: running peers=1 merge=UpToDate publish=Current"
echo "ok: unlocking merges it"

# ── B locks again ───────────────────────────────────────────────────────────
touch "$LOCK"
await b "^serve: locked$"
stop a
stop b
on_disk "$VB" "Added while B was locked"
echo "ok: the merge is in B's file"

echo "PASS: sync-lifecycle-locked"
