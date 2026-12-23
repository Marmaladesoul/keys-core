#!/usr/bin/env bash
#
# Scenario: a device joins a vault's document while the only device that
# has it is away, and that device comes back some 20 seconds later.
#
# The join's first dial goes to an address nobody answers at, and takes
# about 30 seconds to fail. The join must outlast it and reach the device
# with the document's first re-dial, instead of failing with it.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long A stays away once B has asked to join: long enough that B's
# first dial can't find it, short of that dial's own failure.
AWAY_SECS=20

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
cp "$VA" "$VB"
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made on A" >/dev/null

# ── A makes the document and its ticket, then goes away ─────────────────────
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
await a "^activity: Published( |$)"
stop a

# ── B asks to join; A comes back while B's first dial is still waiting ──────
serve b "$B" "$VB" --join "$WORK/ticket"
sleep "$AWAY_SECS"
never b "^activity: Merged"
serve a "$A" "$VA"
await b "^activity: Merged( |$)"
await b "$SETTLED"
stop a
stop b
on_disk "$VB" "Made on A"

echo "PASS: sync-lifecycle-join-late-peer"
