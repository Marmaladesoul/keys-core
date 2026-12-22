#!/usr/bin/env bash
#
# An editor that read an entry before a peer's change to it arrived must not
# write its stale copy back over that change. Here the editor reads the
# entry, the peer's copy (with a new username) is merged in, and the editor
# saves with only its notes changed.
#
# Before the fix the save put the old username back as the newest edit,
# which then synced out to every device. Now `save_entry` takes the entry
# revision the editor read and refuses a save from any other: nothing is
# written. Keeping the user's version takes a second save from the revision
# they were then shown, and the peer's version stays in the history.
#
# The revision must not move for anything a user would call no change: a
# reopen, a sync that brings nothing new, or a save that changes nothing.
# It is keyed with the mirror's own key, so it means something only on the
# device that read it.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# A fresh vault in $1 with one entry, and a peer copy in $2 whose username
# changed: prints the entry's uuid.
setup() {
    "$KEYHOLE" create "$1" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$1" "E" --username before >/dev/null
    local uuid
    uuid="$("$KEYHOLE" list "$1" | awk '/E/ && !seen++ {print $1}')"
    cp "$1" "$2"
    "$KEYHOLE" --at 2000000 update-entry "$2" "$uuid" --username from-peer >/dev/null
    echo "$uuid"
}
username() { "$KEYHOLE" list "$1" | awk -v u="$2" '$1 == u {print $3}'; }

# --- 1. A save from the state read before the peer's change is refused ----
A="$TMP/a1.kdbx"; B="$TMP/b1.kdbx"
uuid="$(setup "$A" "$B")"
if "$KEYHOLE" --at 3000000 save-entry "$A" "$uuid" --notes mine --peer-arrives "$B" >"$TMP/out" 2>&1; then
    echo "FAIL: a save from a state read before the peer's change was not refused"; exit 1
fi
grep -q "EntryChangedSinceRead" "$TMP/out" \
    || { echo "FAIL: the stale save failed for another reason:"; cat "$TMP/out"; exit 1; }
rm -rf "$A.mirror"
[ "$(username "$A" "$uuid")" = "<from-peer>" ] \
    || { echo "FAIL: the stale save wrote the username back to $(username "$A" "$uuid")"; exit 1; }
"$KEYHOLE" dump-xml "$A" | grep ">mine<" >/dev/null \
    && { echo "FAIL: a refused save wrote its notes"; exit 1; }

# --- 2. Keeping the user's version, once shown, keeps the peer's in history
A="$TMP/a2.kdbx"; B="$TMP/b2.kdbx"
uuid="$(setup "$A" "$B")"
"$KEYHOLE" --at 3000000 save-entry "$A" "$uuid" --notes mine --peer-arrives "$B" --save-anyway >/dev/null
rm -rf "$A.mirror"
[ "$(username "$A" "$uuid")" = "<before>" ] \
    || { echo "FAIL: Save Anyway didn't keep the user's version"; exit 1; }
"$KEYHOLE" history "$A" "$uuid" | grep "from-peer" >/dev/null \
    || { echo "FAIL: the peer's version isn't in the entry's history"; exit 1; }

# --- 3. The revision doesn't move for a reopen, a no-op sync or a no-op save
A="$TMP/a3.kdbx"; B="$TMP/b3.kdbx"
uuid="$(setup "$A" "$B")"
# Each keyhole call is a fresh process over the same mirror: a reopen. (A
# revision is keyed with the mirror's own key, so a mirror rebuilt from the
# file starts new revisions, and an edit begun before it is asked about.)
first="$("$KEYHOLE" entry-revision "$A" "$uuid")"
[ "$("$KEYHOLE" entry-revision "$A" "$uuid")" = "$first" ] \
    || { echo "FAIL: the revision moved across a reopen"; exit 1; }
cp "$A" "$TMP/same.kdbx"
"$KEYHOLE" ingest-peer "$A" "$TMP/same.kdbx" >/dev/null
[ "$("$KEYHOLE" entry-revision "$A" "$uuid")" = "$first" ] \
    || { echo "FAIL: the revision moved for a sync that brought nothing new"; exit 1; }
"$KEYHOLE" --at 4000000 save-entry "$A" "$uuid" >/dev/null
[ "$("$KEYHOLE" entry-revision "$A" "$uuid")" = "$first" ] \
    || { echo "FAIL: the revision moved for a save that changed nothing"; exit 1; }
"$KEYHOLE" --at 5000000 save-entry "$A" "$uuid" --notes changed >/dev/null
[ "$("$KEYHOLE" entry-revision "$A" "$uuid")" != "$first" ] \
    || { echo "FAIL: the revision didn't move for a real change"; exit 1; }

echo "PASS: a stale editor save is refused, Save Anyway keeps the peer's version in history, and the revision holds still for no change"
