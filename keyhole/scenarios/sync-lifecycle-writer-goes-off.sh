#!/usr/bin/env bash
#
# Scenario: what a device writes in the account outlives its going off a
# moment later, if another device was online to hear it.
#
# A, B and C sync a throwaway keyfile vault, indexed in their account. B and
# C each merge an edit of A's, so each writes in the account by itself a
# while after it saves: B first, so that A has just read the account when
# C's write reaches it. C is killed a second after its write reaches A. A holds the
# contents of all the account's entries all the same, and D, which joins
# through A alone, reads the account in full and indexes a vault of its own.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# With room for the write a device makes by itself after a save
# (keys-sync's CLAIM_AFTER, 30 s) to reach A and be read there.
CLAIM_WAIT_SECS=60
# How long after B's save C's comes, and so C's write after B's: less than
# the 5 s the service leaves between two reads of the account in the long
# run (FLEET_READ_INTERVAL).
SAVES_APART_SECS=2

three_members

# arrivals <name>: how many entries have reached the run from other devices,
# in any document, whether or not it has their contents.
arrivals() {
    grep -c "replica event: RemoteInsert" "$WORK/$1.diag" || true
}

# ── B and C merge A's edit, and B saves first ───────────────────────────────
touch "$WORK/b.unsaved" "$WORK/c.unsaved"
as b; serve b "$B" "$VB" --unsaved-while "$WORK/b.unsaved"
as c; serve c "$C" "$VC" --unsaved-while "$WORK/c.unsaved"
await b "^serve: took part$"
await c "^serve: took part$"
as a; "$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
serve a "$A" "$VA"
await b "^activity: Merged( |$)"
await c "^activity: Merged( |$)"
# A device counts the time to its write from a full read of the account after
# its save, so each has one before the first save.
all_quiet
rm "$WORK/b.unsaved"
await b "^serve: saved$"
sleep "$SAVES_APART_SECS"
rm "$WORK/c.unsaved"
await c "^serve: saved$"

# ── A reads B's write; C writes, and goes off at once ───────────────────────
never a "^fleet: copy up-to-date elsewhere=true$"
SYNC_WAIT_SECS=$CLAIM_WAIT_SECS await a "^fleet: copy up-to-date elsewhere=true$"
before="$(arrivals a)"
waited=0
until [ "$(arrivals a)" -gt "$before" ]; do
    if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
        echo "FAIL(setup): nothing C wrote reached A after B's write"; dump; exit 1
    fi
    sleep 0.1
    waited=$((waited + 1))
done
sleep 1
kill -9 "$(cat "$WORK/c.pid")"
wait "$(cat "$WORK/c.pid")" 2>/dev/null || true
rm "$WORK/c.pid"
stop a
stop b
held="$("$KEYHOLE" fleet-missing-content "$A")"
grep -qE "^missing-content: entries=[0-9]+ missing=0$" <<<"$held" \
    || { echo "FAIL: A hasn't what C wrote before it went off"; echo "$held"; dump; exit 1; }
echo "ok: C went off right after its write, and A has it"

# ── D joins through A, the others still off ─────────────────────────────────
mkdir -m 700 "$WORK/room-d"
as a; serve a "$A" "$VA" --add-device "$WORK/room-d"
as d
"$KEYHOLE" create "$WORK/d.kdbx" $(keyfile) >/dev/null
serve d "$WORK/device-d" "$WORK/d.kdbx" --join-account "$WORK/room-d" --name Device-D \
    --create "$WORK/ticket-d" --index-vault
await d "^account: open devices=4 roster=4 problems=\[\]$"
await d "^serve: vault indexed$"
stop d
stop a
echo "ok: D read the account in full and indexed its vault"

# ── across a close and reopen ───────────────────────────────────────────────
as b; on_disk "$VB" "Made on A"

echo "PASS: $(basename "$0" .sh)"
