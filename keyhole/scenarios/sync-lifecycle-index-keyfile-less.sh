#!/usr/bin/env bash
#
# Scenario: a vault that opens without a keyfile can't be indexed, but the
# id it is given to name doesn't stop it syncing.
#
# A and B, paired, sync one throwaway vault that opens with its password
# alone: A creates its document and B joins it. A asks to index it
# (--index-vault): the first ask gives an id, which A keeps and names the
# vault by, and the second is refused, since a vault is indexed only with a
# keyfile. The account doesn't index that id, but it is the one A handed
# out, so the vault publishes as it did unnamed rather than reporting it
# not indexed.
#
# Across fresh processes (mirrors gone), A still names the vault by that
# id: asking again is refused for the keyfile again (not as an id A never
# handed out), and an edit A saves reaches B's file.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
"$KEYHOLE" create "$VA" >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" >/dev/null
cp "$VA" "$VB"

# ── the vault syncs, then A's index is refused for the keyfile ──────────────
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
stop a
serve a "$A" "$VA" --index-vault
await a "^serve: indexing refused \(KeyfileRequired\)$"
await a "$SETTLED"
stop a
stop b
never a "publish=NotIndexed"
[ -s "$A/sync.fleet-vault" ] || { echo "FAIL: A kept no id for the vault"; exit 1; }
echo "ok: A named the vault by the id it was given, and the index was refused for the keyfile"

# ── fresh: still named, still refused for the keyfile, still syncing ────────
rm -rf "$VA.mirror" "$VB.mirror"
"$KEYHOLE" create-entry "$VA" "Added on A after naming" >/dev/null
serve a "$A" "$VA" --index-vault
serve b "$B" "$VB"
await a "^serve: indexing refused \(KeyfileRequired\)$"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
stop a
stop b
never a "publish=NotIndexed"
on_disk "$VB" "Added on A after naming"
echo "ok: fresh, A's edit reaches B, and the vault is never reported not indexed"

echo "PASS: $(basename "$0" .sh)"
