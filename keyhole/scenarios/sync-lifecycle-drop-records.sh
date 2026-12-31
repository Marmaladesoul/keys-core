#!/usr/bin/env bash
#
# Scenario: a vault two of an account's devices sync on a document the
# account doesn't list starts afresh through the account, with nothing done
# by hand on either device.
#
# A and B are paired, and sync one throwaway keyfile vault: A makes its
# document and B joins it. Nobody indexes it. Each then changes its own copy
# with sync off, so neither holds the other's change.
#
# A lets go of its records (--drop-records), as a client does once it has
# read the account in full and the account doesn't list the document. The
# vault file and keyfile are as they were. A then makes the vault another
# document, indexes it and switches it on for B. B, whose client still names
# the old document, lets go of it the same way and takes the vault up,
# combining its own copy: it isn't refused as a vault that already syncs.
#
# Across a close and reopen (fresh processes, mirrors gone): both files hold
# all three entries, each once, open with the same keyfile, and the account
# lists one vault with both devices ready. Records the account lists are
# kept: asked to drop those, a run refuses.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/a.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
cp "$WORK/a.keyfile" "$WORK/b.keyfile"
cp "$WORK/a.keyfile" "$WORK/keyfile.before"

# ── the two sync on a document the account doesn't list ─────────────────────
as a; serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
as b; serve b "$B" "$VB" --join "$WORK/ticket"
await b "^activity: MergedNoChange( |$)"
await a "^fleet: unindexed$"
stop a
stop b
OLD="$(cat "$A/sync.doc")"
[ "$OLD" = "$(cat "$B/sync.doc")" ] || { echo "FAIL(setup): A and B aren't on one document"; exit 1; }
as a; "$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
as b; "$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null
echo "ok: A and B synced on a document the account doesn't list"

# ── A starts afresh ─────────────────────────────────────────────────────────
as a; serve a "$A" "$VA" --drop-records --create "$WORK/ticket-2" --index-vault --switch-on "$B"
await a "^serve: records dropped "
await a "^serve: vault indexed$"
await a "^serve: switched on Sealed$"
NEW="$(cat "$A/sync.doc")"
[ "$NEW" != "$OLD" ] || { echo "FAIL: A is still on the old document"; exit 1; }
cmp -s "$WORK/a.keyfile" "$WORK/keyfile.before" || { echo "FAIL: A's keyfile changed"; exit 1; }
echo "ok: A dropped its records and switched the vault on afresh"

# ── B, still on the old document, takes it up with its own copy ─────────────
as b; serve b "$B" "$VB" --drop-records --switched-on
await b "^serve: records dropped "
await b "^serve: took up switch-on doc $NEW$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
echo "ok: B dropped the old records and combined its own copy"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VA.mirror" "$VB.mirror"
for title in "Made before sync" "Made on A" "Made on B"; do
    as a; on_disk "$VA" "$title"
    as b; on_disk "$VB" "$title"
done
for who in a b; do
    as "$who"
    entries="$("$KEYHOLE" list "$WORK/$who.kdbx" $(keyfile) | grep -c "Made ")"
    [ "$entries" -eq 3 ] || { echo "FAIL: $who's file holds $entries entries, not 3"; exit 1; }
done
cmp -s "$WORK/a.keyfile" "$WORK/b.keyfile" || { echo "FAIL: A and B open the vault with different keyfiles"; exit 1; }
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
stop b
echo "ok: fresh, both files hold every entry and both read one vault, ready on both"

# ── records the account lists are kept ──────────────────────────────────────
as a; serve a "$A" "$VA" --drop-records --create "$WORK/ticket-3"
await a "its records are kept$"
status=0
wait "$(cat "$WORK/a.pid")" || status=$?
rm -f "$WORK/a.pid"
[ "$status" -ne 0 ] || { echo "FAIL: dropping listed records exited cleanly"; exit 1; }
[ "$NEW" = "$(cat "$A/sync.doc")" ] || { echo "FAIL: A let go of a document the account lists"; exit 1; }
echo "ok: records the account lists are kept"

echo "PASS: sync-lifecycle-drop-records"
