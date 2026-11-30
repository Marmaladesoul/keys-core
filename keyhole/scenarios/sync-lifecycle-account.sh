#!/usr/bin/env bash
#
# Scenario: account creation, Add Device and sync, each device in one
# process, all on the sync service's own node.
#
# Device A makes a new account and its fleet document, adds device B from a
# rendezvous, and creates the vault's document. Device B, fresh, pairs on
# the node it will sync from before it is enrolled, joins the fleet with
# the bundle's ticket, writes its own records, and joins the vault. Neither
# reads the fleet document itself: the service reads it and takes the
# roster from each read, so each side's roster grows to both devices as
# the other's records sync across, and the vault syncs under that roster.
#
# Then both restart naming only the account their directories hold. The
# service's state file carries what its reads kept, so an edit on A reaches
# B's file across the restart.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
"$KEYHOLE" create "$VA" >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" >/dev/null
cp "$VA" "$VB"

# ── one run each: account, Add Device, then the vault ───────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: account created$"
await b "^new: verified kind=device$"
await a "^trusted: sent bundle$"
await b "^new: joined fleet$"
await b "^new: wrote enrolment$"
await a "^trusted: wrote enrolment$"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: ticket written$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
await a "^account: open devices=2 roster=2 problems=\[\]$"
await b "^account: open devices=2 roster=2 problems=\[\]$"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
for who in a b; do
    never "$who" "problems=\[[^]]"
done
# The code went through the rendezvous, never to the output.
code="$(cat "$ROOM/code")"
for who in a b; do
    never "$who" "$code"
done
echo "ok: account made, device added, vault synced"

# ── restart on the stored account: A edits while both are down ──────────────
"$KEYHOLE" create-entry "$VA" "Added on A" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "^activity: Published( |$)"
await a "^activity: MergedNoChange( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
for who in a b; do
    never "$who" "problems=\[[^]]"
    never "$who" "^serve: account (created|paired)$"
done
on_disk "$VB" "Added on A"
echo "ok: A's edit reached B's file across a restart"

echo "PASS: sync-lifecycle-account"
