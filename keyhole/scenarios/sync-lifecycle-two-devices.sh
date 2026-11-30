#!/usr/bin/env bash
#
# Scenario: two devices of one account keep one vault in step through the
# sync lifecycle, one keyhole process per device per run.
#
# Device A creates the vault's document and shares a ticket; device B, which
# starts from a copy of the same vault file, joins it. A publishes its copy
# at once; B publishes nothing until a copy of A's has merged, and then
# still nothing, since its file is byte for byte the copy A already serves.
#
# Then, run by run, each device edits the vault while the other is down,
# and both come back up: the edit is published from the edited file,
# fetched and merged by the other device, and saved to its file, which it
# publishes in turn. Each merge is proven on disk by a fresh process with
# the mirror removed, so nothing carried over in the mirror can answer for
# the file.
#
# A run that reopens with nothing new publishes nothing and merges nothing:
# a warm mirror republishes its current file, and a peer's copy already
# merged isn't merged again.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
"$KEYHOLE" create "$VA" >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" >/dev/null
cp "$VA" "$VB"

# ── first run: A creates, B joins ───────────────────────────────────────────
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
await a "^status: running peers=1 merge=UpToDate publish=Current"
await b "^status: running peers=1 merge=UpToDate publish=Current"
stop a
stop b
never b "^activity: Published( |$)"
for who in a b; do
    never "$who" "problems=\[[^]]"
done
echo "ok: created and joined"

# ── A edits while both are down ─────────────────────────────────────────────
"$KEYHOLE" create-entry "$VA" "Added on A" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "^activity: Published( |$)"
await a "^activity: MergedNoChange( |$)"
await a "^status: running peers=1 merge=UpToDate publish=Current"
await b "^status: running peers=1 merge=UpToDate publish=Current"
stop a
stop b
on_disk "$VB" "Added on A"
echo "ok: A's edit reached B's file"

# ── B edits while both are down (B's mirror is fresh from the check) ────────
"$KEYHOLE" create-entry "$VB" "Added on B" >/dev/null
serve b "$B" "$VB"
serve a "$A" "$VA"
await b "^activity: Published( |$)"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
await b "^status: running peers=1 merge=UpToDate publish=Current"
await a "^status: running peers=1 merge=UpToDate publish=Current"
stop a
stop b
on_disk "$VA" "Added on B"
on_disk "$VA" "Added on A"
on_disk "$VA" "Made before sync"
echo "ok: B's edit reached A's file"

# ── nothing new: no publish, no merge ───────────────────────────────────────
# Both mirrors are warm (A's was rebuilt by the check above and saved; B's
# saved its own merge), so each reopens up to date with its file.
"$KEYHOLE" list "$VA" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^status: running peers=1 merge=UpToDate publish=Current"
await b "^status: running peers=1 merge=UpToDate publish=Current"
# Long enough for a round each way to have run.
sleep 3
stop a
stop b
for who in a b; do
    never "$who" "^activity: (Merged|ConflictsParked)( |$)"
    never "$who" "^serve: saved$"
done
echo "ok: nothing new, nothing done"

echo "PASS: sync-lifecycle-two-devices"
