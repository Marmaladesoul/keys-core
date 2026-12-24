#!/usr/bin/env bash
#
# Scenario: a merge that never reached the vault file is made again, though
# the device that wrote the copy is gone for good.
#
# Device B merges device A's new copy and every save fails (`--unsaved-while`)
# until B is killed; its mirror goes with it. A is then gone: its directory
# is moved away, and nothing else ever publishes. B, started again, merges
# the copy its own store of the document still holds and saves it.
#
# Meanwhile, with the save outstanding, B doesn't merge the copy a second
# time.
#
# Then, across another close and reopen with a mirror that outlives the
# process, B merges nothing again.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long B runs on with its save outstanding, or after a launch, before
# what it merged is counted.
QUIET_SECS=5

merges() { grep -cE "^activity: (Merged|MergedNoChange)( |$)" "$WORK/b.out" || true; }

VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
HELD="$WORK/b.unsaved"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
pair_devices

serve a "$A" "$VA" --create "$WORK/ticket"
serve b "$B" "$VB" --join "$WORK/ticket"
# A vault reads as settled before its first round too: wait for A's copy, or
# the next run would have that one to merge as well as the new one.
await b "^activity: MergedNoChange( |$)"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
echo "ok: both devices sync the vault"

# ── merged, never saved, killed ─────────────────────────────────────────────
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
touch "$HELD"
serve a "$A" "$VA"
serve b "$B" "$VB" --unsaved-while "$HELD"
await b "^activity: Merged( |$)"
sleep "$QUIET_SECS"
[ "$(merges)" -eq 1 ] || { echo "FAIL: B merged again with its save outstanding"; dump; exit 1; }
b_pid="$(cat "$WORK/b.pid")"
kill -9 "$b_pid"
wait "$b_pid" 2>/dev/null || true
rm -f "$WORK/b.pid" "$HELD"
stop a
mv "$A" "$WORK/gone"
on_disk "$VA" "Made on A"
rm -rf "$VB.mirror"
listed="$("$KEYHOLE" list "$VB" $(keyfile))"
if grep -qF "Made on A" <<<"$listed"; then
    echo "FAIL(setup): the merge reached B's file before the kill"; exit 1
fi
rm -rf "$VB.mirror"
echo "ok: B merged A's copy once, and was killed before any save; A is gone"

# ── made again, and saved ───────────────────────────────────────────────────
serve b "$B" "$VB"
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await b "$SETTLED"
stop b
echo "ok: B merged it again from its own store and saved it"

# ── across a launch that keeps its mirror: nothing to merge ─────────────────
serve b "$B" "$VB"
await b "$SETTLED"
sleep "$QUIET_SECS"
[ "$(merges)" -eq 0 ] || { echo "FAIL: B merged a saved copy again at launch"; dump; exit 1; }
stop b
on_disk "$VB" "Made on A"

echo "PASS: sync-lifecycle-merge-killed"
