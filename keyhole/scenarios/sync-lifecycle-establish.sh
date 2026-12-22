#!/usr/bin/env bash
#
# Scenario: a document no device has proved publishes only once a device
# establishes it.
#
# A creates the vault's document while its vault is locked, so nothing is
# published, and B joins it. Then A loses the sync service's state, as at
# a client's switch to the core with a document it learned elsewhere, or
# after an unreadable state file was set aside. Now each device holds the
# document, neither has proved it, and it holds no copy for either to
# merge: neither publishes, so an edit on A stays on A however long both
# run.
#
# A restarts with --establish. It publishes its copy; B merges it, proving
# the document for itself, saves and publishes in turn, and the edit is on
# B's disk. A run after that, with no flag, keeps syncing. (That the
# establish itself is kept across a relaunch, with no peer copy to prove
# the document instead, is keys-sync's
# s2_a_handed_in_doc_publishes_once_established: here A has merged B's
# copy by then, which proves it anyway.)

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long both run with nothing proved: well past the second or two a
# publish and a merge take on loopback, had either been allowed.
NO_PUBLISH_WINDOW_SECS=5

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"

# ── first run: A creates with its vault locked, B joins ───────────────────
touch "$WORK/a.lock"
serve a "$A" "$VA" --create "$WORK/ticket" --lock-file "$WORK/a.lock"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await_met a b
await b "publish=AwaitingFirstMerge"
stop a
stop b
rm "$WORK/a.lock"
never a "^activity: Published( |$)"
echo "ok: created and joined, nothing published"

# ── A's state is lost: the document stays, its proof goes ───────────────────
rm -rf "$A/sync-state"
"$KEYHOLE" create-entry "$VA" $(keyfile) "Added on A" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await_met a b
await a "publish=AwaitingFirstMerge"
await b "publish=AwaitingFirstMerge"
sleep "$NO_PUBLISH_WINDOW_SECS"
stop a
stop b
for who in a b; do
    never "$who" "^activity: (Published|Merged|MergedNoChange)( |$)"
done
echo "ok: with nothing proved, nothing is published"

# ── A establishes it ────────────────────────────────────────────────────────
serve a "$A" "$VA" --establish
serve b "$B" "$VB"
await a "^serve: established$"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "^activity: Published( |$)"
await a "^activity: MergedNoChange( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
on_disk "$VB" "Added on A"
echo "ok: once A established the document, its edit reached B's file"

# ── a later run keeps syncing with no flag ──────────────────────────────────
"$KEYHOLE" create-entry "$VA" $(keyfile) "Added on A again" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
on_disk "$VB" "Added on A again"
echo "ok: a later run keeps syncing"

echo "PASS: sync-lifecycle-establish"
