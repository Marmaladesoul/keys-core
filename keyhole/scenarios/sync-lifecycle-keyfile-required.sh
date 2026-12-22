#!/usr/bin/env bash
#
# Scenario: a vault that opens without a keyfile isn't synced.
#
# A and B are paired. A vault that opens with its password alone is refused
# a document on A (KeyfileRequired), and no ticket is written.
#
# A second vault, with a keyfile, syncs from A to B. A then changes it to
# open with its password alone and saves an edit. Across fresh processes
# (mirrors gone), A reports publish=KeyfileRequired and publishes nothing,
# and B's file never gets the edit, though the two devices meet. Once A's
# vault has its keyfile back, the edit reaches B.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices

# ── a password-only vault gets no document ──────────────────────────────────
PLAIN="$WORK/plain.kdbx"
"$KEYHOLE" create "$PLAIN" >/dev/null
status=0
"$KEYHOLE" sync-serve "$A" --vault "$PLAIN" --peers "$PEERS" \
    --create "$WORK/plain.ticket" --stop-file "$WORK/plain.stop" \
    >"$WORK/plain.out" 2>&1 || status=$?
[ "$status" -ne 0 ] || { echo "FAIL: a password-only vault was given a document"; dump; exit 1; }
grep -qxF "Error: the vault has no keyfile" "$WORK/plain.out" \
    || { echo "FAIL: refused, but not for the keyfile"; dump; exit 1; }
[ ! -e "$WORK/plain.ticket" ] || { echo "FAIL: a ticket was written"; exit 1; }
echo "ok: a password-only vault is refused a document"

# ── a vault with a keyfile syncs ────────────────────────────────────────────
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
stop a
stop b
echo "ok: a vault with a keyfile syncs"

# ── A's vault loses its keyfile: nothing more is published ──────────────────
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Added without the keyfile" >/dev/null
rm -rf "$VA.mirror" "$VB.mirror"
KEYFILE="" serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^status: running peers=[0-9]+ .*publish=KeyfileRequired"
await_met a b
# Long enough for more rounds to have run.
sleep 3
stop a
stop b
never a "^activity: Published( |$)"
never b "^activity: Merged( |$)"
rm -rf "$VB.mirror"
listed="$("$KEYHOLE" list "$VB" $(keyfile))"
! grep -qF "Added without the keyfile" <<<"$listed" \
    || { echo "FAIL: B got an edit from a password-only vault"; exit 1; }
echo "ok: a vault that lost its keyfile publishes nothing"

# ── with its keyfile back, it syncs again ───────────────────────────────────
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$VA" --new-keyfile "$KEYFILE" >/dev/null
rm -rf "$VA.mirror" "$VB.mirror"
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^activity: Published( |$)"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
stop a
stop b
on_disk "$VB" "Added without the keyfile"
echo "ok: with its keyfile back, the edit reaches B"

echo "PASS: $(basename "$0" .sh)"
