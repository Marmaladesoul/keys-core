#!/usr/bin/env bash
#
# One save, for an entry's fields AND its attachments, applied all-or-none.
#
# `save_entry_with_attachments` (and `create_entry_with_attachments`) take
# the field edits plus attachment deltas (put = add-or-replace by name,
# remove = unlink by name) and apply them in ONE transaction under ONE
# history snapshot. This scenario pins:
#   1. create-with-attachments: the entry and its files land together, and
#      survive a fresh re-ingest from the KDBX (mirror nuked — the honest
#      "did it reach the file?" read).
#   2. a mixed save (field edit + put a new file + replace one by name +
#      remove one) lands every part, archives exactly ONE history snapshot
#      for the whole lot, and returns a revision equal to a read taken now
#      (usable as the next save's base without a re-read).
#   3. a put that replaces a file keeps the replaced original in history —
#      restoring that snapshot brings the original bytes back.
#   4. a save refused part-way (a remove of a name the entry doesn't hold)
#      writes NOTHING: not the field edit, not the put. All-or-none.
#   5. the revision check covers attachments too: a save from a revision a
#      peer's change has since moved is refused, neither field edit nor put
#      written; and adding a file moves the revision (so the check guards an
#      attachment race, not only a field one).
#   6. self-contradicting attachment edits (a name twice in put, or in both
#      put and remove) are refused.
#   7. the returned revision is of the state the save wrote, NOT a peer's
#      change a post-save conflict dissolve then adopts — so the next save
#      on it is refused, never a silent overwrite of the adopted value.
#   8. a files-only save (no field edit, several attachment ops) archives
#      exactly ONE history snapshot, not one per file and not zero.
#   9. after an EntryChangedSinceRead refusal, --save-anyway re-submits the
#      field edit AND the attachment deltas against the current revision and
#      lands them.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

reopen() { rm -rf "$1.mirror"; }  # force the next read to re-ingest from the KDBX
notes_in() { "$KEYHOLE" dump-xml "$1" | grep -c ">$2<" || true; }
username() { "$KEYHOLE" list "$1" | awk -v u="$2" '$1 == u {print $3}'; }
history_count() { "$KEYHOLE" history "$1" "$2" --ids | grep -c . || true; }

# --- 1. create-with-attachments: entry + two files land together ----------
V="$TMP/create.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "Carrier" \
    --entry-password pw --put a.txt=alpha --put b.txt=bravo)"
uuid="$(echo "$out" | awk '{print $1}')"
rev_created="$(echo "$out" | awk '{print $2}')"
[ -n "$uuid" ] || { echo "FAIL: create-with-attachments printed no uuid"; exit 1; }
# The returned revision is the entry's live revision — usable as the next
# save's base without a re-read. It's an optimistic-concurrency token keyed
# to the local store (the mirror's fingerprint_key), so this equality is
# checked BEFORE any reopen: nuking the mirror regenerates that key, after
# which the hex no longer matches even though the content is unchanged.
[ "$("$KEYHOLE" entry-revision "$V" "$uuid")" = "$rev_created" ] \
    || { echo "FAIL: create-with-attachments returned a revision that isn't the entry's"; exit 1; }
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" a.txt)" = "alpha" ] \
    || { echo "FAIL: a.txt did not survive create-with-attachments round-trip"; exit 1; }
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" b.txt)" = "bravo" ] \
    || { echo "FAIL: b.txt did not survive create-with-attachments round-trip"; exit 1; }

# --- 2. a mixed save lands every part under ONE history snapshot ----------
before="$(history_count "$V" "$uuid")"
out="$("$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --notes "mixed-save" --put a.txt=ALPHA2 --put c.txt=charlie --remove b.txt)"
rev_saved="$(echo "$out" | awk '/^revision/{print $2}')"
# The revision the save returns is the entry's live revision — equal to a
# read taken now (same store, before any reopen), so the caller bases its
# next save on it without a re-read.
[ -n "$rev_saved" ] && [ "$("$KEYHOLE" entry-revision "$V" "$uuid")" = "$rev_saved" ] \
    || { echo "FAIL: the save's returned revision isn't the entry's live revision"; exit 1; }
reopen "$V"
[ "$(notes_in "$V" "mixed-save")" -ge 1 ] \
    || { echo "FAIL: the mixed save didn't write the notes"; exit 1; }
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" a.txt)" = "ALPHA2" ] \
    || { echo "FAIL: the mixed save didn't replace a.txt"; exit 1; }
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" c.txt)" = "charlie" ] \
    || { echo "FAIL: the mixed save didn't add c.txt"; exit 1; }
if "$KEYHOLE" cat-attachment "$V" "$uuid" b.txt >/dev/null 2>&1; then
    echo "FAIL: the mixed save didn't remove b.txt"; exit 1
fi
after="$(history_count "$V" "$uuid")"
[ "$after" -eq "$((before + 1))" ] \
    || { echo "FAIL: the mixed save archived $((after - before)) history snapshots, not 1"; exit 1; }

# --- 3. a replaced file stays in history ----------------------------------
# The snapshot taken by the mixed save holds a.txt's pre-save bytes (ALPHA2's
# predecessor, "alpha"). Restore it and the original comes back.
ver="$("$KEYHOLE" history "$V" "$uuid" --ids | awk 'NR==1 {print $2}')"
"$KEYHOLE" --at 2500000 restore-history "$V" "$uuid" "$ver" >/dev/null
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" a.txt)" = "alpha" ] \
    || { echo "FAIL: restoring the snapshot didn't bring back the replaced a.txt bytes"; exit 1; }

# --- 4. a save refused part-way writes NOTHING (all-or-none) --------------
V="$TMP/atomic.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "E" \
    --entry-password pw --put keep.txt=keep)"
uuid="$(echo "$out" | awk '{print $1}')"
# notes + a put + a remove of a name the entry doesn't hold → refused.
if "$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --notes "should-not-land" --put new.txt=new --remove absent.txt >"$TMP/out" 2>&1; then
    echo "FAIL: a save removing an absent attachment was not refused"; exit 1
fi
grep -q "AttachmentNotFound" "$TMP/out" \
    || { echo "FAIL: the refusal wasn't AttachmentNotFound:"; cat "$TMP/out"; exit 1; }
reopen "$V"
[ "$(notes_in "$V" "should-not-land")" -eq 0 ] \
    || { echo "FAIL: a refused save wrote its notes"; exit 1; }
if "$KEYHOLE" cat-attachment "$V" "$uuid" new.txt >/dev/null 2>&1; then
    echo "FAIL: a refused save wrote its put file"; exit 1
fi

# --- 5. the revision check covers the whole atomic save -------------------
# Editor reads the entry; a peer's change to it arrives before the save; the
# save (field edit + a put) is refused, and neither part is written.
A="$TMP/race.kdbx"; B="$TMP/race-peer.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "R" --username before >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/R/ && !seen++ {print $1}')"
cp "$A" "$B"
"$KEYHOLE" --at 2000000 update-entry "$B" "$uuid" --username from-peer >/dev/null
if "$KEYHOLE" --at 3000000 save-entry-with-attachments "$A" "$uuid" \
    --notes "stale" --put race.txt=mine --peer-arrives "$B" >"$TMP/out" 2>&1; then
    echo "FAIL: a save from a state read before the peer's change was not refused"; exit 1
fi
grep -q "EntryChangedSinceRead" "$TMP/out" \
    || { echo "FAIL: the stale atomic save failed for another reason:"; cat "$TMP/out"; exit 1; }
reopen "$A"
[ "$(notes_in "$A" "stale")" -eq 0 ] \
    || { echo "FAIL: a refused atomic save wrote its notes"; exit 1; }
if "$KEYHOLE" cat-attachment "$A" "$uuid" race.txt >/dev/null 2>&1; then
    echo "FAIL: a refused atomic save wrote its put file"; exit 1
fi
[ "$(username "$A" "$uuid")" = "<from-peer>" ] \
    || { echo "FAIL: the refused atomic save overwrote the peer's change"; exit 1; }
# And the revision MACs attachments, not only fields: adding a file moves it.
# Without that, base_revision couldn't guard a same-name attachment race.
rev_before_file="$("$KEYHOLE" entry-revision "$A" "$uuid")"
"$KEYHOLE" --at 3500000 set-attachment "$A" "$uuid" note.txt --text hello >/dev/null
[ "$("$KEYHOLE" entry-revision "$A" "$uuid")" != "$rev_before_file" ] \
    || { echo "FAIL: adding an attachment didn't move the revision (attachments not in the MAC)"; exit 1; }

# --- 6. self-contradicting attachment edits are refused -------------------
V="$TMP/conflict.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "E" --entry-password pw --put have.txt=have)"
uuid="$(echo "$out" | awk '{print $1}')"
# The same name twice in --put: no knowable intent, so refuse.
if "$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --put dup.txt=one --put dup.txt=two >"$TMP/out" 2>&1; then
    echo "FAIL: a name put twice was not refused"; exit 1
fi
grep -q "ConflictingAttachmentEdit" "$TMP/out" \
    || { echo "FAIL: putting a name twice didn't refuse as ConflictingAttachmentEdit:"; cat "$TMP/out"; exit 1; }
# The same name in --put and --remove: contradictory, so refuse.
if "$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --put have.txt=changed --remove have.txt >"$TMP/out" 2>&1; then
    echo "FAIL: a name both put and removed was not refused"; exit 1
fi
grep -q "ConflictingAttachmentEdit" "$TMP/out" \
    || { echo "FAIL: put+remove of one name didn't refuse as ConflictingAttachmentEdit:"; cat "$TMP/out"; exit 1; }

# --- 7. the returned revision is of the state SAVED, not a peer change a ---
#        post-save conflict dissolve adopts.
# A and B fork; B renames to "E-peer" and sets username uB; A sets username
# uA (the clash). A ingests B, so the username conflict is held and A still
# shows title "E". A's editor then converges username to uB via the atomic
# save: that resolves the clash, the post-save sweep dissolves the conflict
# and adopts the peer's non-clashing title "E-peer".
A="$TMP/dissolve.kdbx"; B="$TMP/dissolve-peer.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username u0 >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
cp "$A" "$B"
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username uA >/dev/null
"$KEYHOLE" --at 2100000 update-entry "$B" "$uuid" --title "E-peer" --username uB >/dev/null
"$KEYHOLE" --at 3000000 ingest-peer "$A" "$B" --owner b >/dev/null
grep -q "$uuid" <<<"$("$KEYHOLE" list-conflicts "$A")" \
    || { echo "FAIL: part 7 setup — no conflict held after ingest"; exit 1; }
out="$("$KEYHOLE" --at 4000000 save-entry-with-attachments "$A" "$uuid" --username uB)"
rev_saved="$(echo "$out" | awk '/^revision/{print $2}')"
grep -q "E-peer" <<<"$("$KEYHOLE" list "$A")" \
    || { echo "FAIL: part 7 setup — the save didn't dissolve the conflict and adopt the peer title"; exit 1; }
# The returned revision is of what the save wrote (title still "E"), not the
# post-dissolve state (title "E-peer"), so it differs from a read taken now —
# meaning a next save reusing it is refused, not a silent overwrite of the
# adopted title. (Read after the sweep, the two would be equal, and the next
# save would overwrite "E-peer" with "E".)
[ -n "$rev_saved" ] && [ "$rev_saved" != "$("$KEYHOLE" entry-revision "$A" "$uuid")" ] \
    || { echo "FAIL: the returned revision vouches for a peer change the save never wrote"; exit 1; }

# --- 8. a files-only save archives exactly ONE snapshot -------------------
# No field edit, just two puts in one save: the whole save is one edit, so it
# archives ONE history snapshot, not one per file (and not zero).
V="$TMP/files-only.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "F" \
    --entry-password pw --put one.txt=one)"
uuid="$(echo "$out" | awk '{print $1}')"
before="$(history_count "$V" "$uuid")"
"$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --put two.txt=two --put three.txt=three >/dev/null
after="$(history_count "$V" "$uuid")"
[ "$after" -eq "$((before + 1))" ] \
    || { echo "FAIL: a files-only save archived $((after - before)) snapshots, not 1"; exit 1; }
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" two.txt)" = "two" ] \
    && [ "$("$KEYHOLE" cat-attachment "$V" "$uuid" three.txt)" = "three" ] \
    || { echo "FAIL: the files-only save didn't add both files"; exit 1; }

# --- 9. --save-anyway lands the field edit AND the attachment deltas -------
# Editor reads the entry; a peer's change moves the revision; the save (a put
# + a username override) is first refused EntryChangedSinceRead, then
# --save-anyway re-submits against the current revision and lands — the
# editor's value wins and the put is written.
A="$TMP/anyway.kdbx"; B="$TMP/anyway-peer.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "W" --username editor-start >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/W/ && !seen++ {print $1}')"
cp "$A" "$B"
"$KEYHOLE" --at 2000000 update-entry "$B" "$uuid" --username peer-wins >/dev/null
"$KEYHOLE" --at 3000000 save-entry-with-attachments "$A" "$uuid" \
    --username editor-keeps --put doc.txt=mine --peer-arrives "$B" --save-anyway >"$TMP/out" 2>&1 \
    || { echo "FAIL: --save-anyway didn't land the save:"; cat "$TMP/out"; exit 1; }
grep -q "saving anyway" "$TMP/out" \
    || { echo "FAIL: --save-anyway didn't take the refused-then-retry path:"; cat "$TMP/out"; exit 1; }
reopen "$A"
[ "$("$KEYHOLE" cat-attachment "$A" "$uuid" doc.txt)" = "mine" ] \
    || { echo "FAIL: --save-anyway didn't write the put file"; exit 1; }
[ "$(username "$A" "$uuid")" = "<editor-keeps>" ] \
    || { echo "FAIL: --save-anyway didn't keep the editor's value"; exit 1; }

echo "PASS: fields + attachments save atomically under one history snapshot (files-only too); replaced file kept in history; every refusal all-or-none; --save-anyway re-submits and lands; the returned revision is of the saved state (not a post-save dissolve)"
