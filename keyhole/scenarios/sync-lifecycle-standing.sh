#!/usr/bin/env bash
#
# Scenario: a document the account signs as a vault's publishes without a
# device establishing it.
#
# A creates the vault's document while its vault is locked, so nothing is
# published, and B joins it. Then A loses the sync service's state: each
# device holds the document, neither has proved it, and it holds no copy
# for either to merge, so neither would publish (sync-lifecycle-establish.sh
# shows that much, and the way out by hand).
#
# Instead A restarts with --index-vault: it signs the document into the
# account's index as the vault's epoch, with no --establish. The document
# now has standing from the account, so A publishes; B merges, saves and
# publishes in turn, and A's edit is on B's disk.
#
# Then B loses its state too. Standing is never stored: it comes from each
# fleet read, so B, reading the index again, publishes its own edit with
# no flag, and A merges it.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
"$KEYHOLE" create "$VA" >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" >/dev/null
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

# ── A loses its state, then signs the document into the index ──────────────
rm -rf "$A/sync-state"
"$KEYHOLE" create-entry "$VA" "Added on A" >/dev/null
serve a "$A" "$VA" --index-vault
serve b "$B" "$VB"
await a "^serve: vault indexed$"
await a "^fleet: indexed epoch=1 released=0$"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "^activity: Published( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
never a "^serve: established$"
on_disk "$VB" "Added on A"
echo "ok: with the document indexed, A published without establishing it"

# ── B loses its state: standing comes from the next read ───────────────────
rm -rf "$B/sync-state"
"$KEYHOLE" create-entry "$VB" "Added on B" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await b "^fleet: indexed epoch=1 released=0$"
await b "^activity: Published( |$)"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
on_disk "$VA" "Added on B"
echo "ok: B, its state gone, published from what the index says"

echo "PASS: sync-lifecycle-standing"
