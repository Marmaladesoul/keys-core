#!/usr/bin/env bash
#
# The atomic fields+attachments save must leave two offline devices merging
# EXACTLY as the old editor sequence did. The old editor saved the fields
# (`save_entry`) and then added each file in its own call (`set_attachment`);
# the new path does both in one call. The mirror/KDBX state either leaves
# behind is identical, so a later sync must merge them identically.
#
# This is a DIFFERENTIAL proof, deliberately gap-agnostic: it compares the
# OLD-path universe against the NEW-path universe, never one replica against
# the other. Whatever today's merge does with a cross-peer attachment (that
# propagation is a known, separate gap), it does the SAME in both universes,
# because the two paths persist the same VISIBLE CONTENT for this case. The
# persisted bytes are NOT identical — the old two-call sequence leaves two
# history snapshots where the atomic save leaves one — but `digest` excludes
# history and timestamps, so it compares exactly the merged content that
# should match. This stays green on the current merge and would only go red
# if the atomic save produced different content than the two-call sequence.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Pin every mutation so the two universes are comparable instant-for-instant.
AT=5000000

conflicts_on() {
    "$KEYHOLE" list-conflicts "$1" \
        | grep -Ei '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
        | sort | tr '\n' ',' || true
}

# A fresh base vault in $1 with one entry carrying a baseline attachment;
# prints the entry uuid.
make_base() {
    "$KEYHOLE" create "$1" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$1" "Shared" --username base >/dev/null
    local uuid
    uuid="$("$KEYHOLE" list "$1" | awk '/Shared/ && !seen++ {print $1}')"
    "$KEYHOLE" --at 1000000 set-attachment "$1" "$uuid" base.txt --text base >/dev/null
    echo "$uuid"
}

BASE="$TMP/base.kdbx"
uuid="$(make_base "$BASE")"

# ── OLD universe: fields then each file, in separate calls ────────────────
AO="$TMP/a-old.kdbx"; BO="$TMP/b-old.kdbx"
cp "$BASE" "$AO"; cp "$BASE" "$BO"
# Device A: change notes, add a.txt.  Device B: change username, add b.txt.
# Distinct fields, so the merge unions them rather than parking a clash.
"$KEYHOLE" --at "$AT" save-entry "$AO" "$uuid" --notes mac >/dev/null
"$KEYHOLE" --at "$AT" set-attachment "$AO" "$uuid" a.txt --text aaa >/dev/null
"$KEYHOLE" --at "$AT" save-entry "$BO" "$uuid" --username air >/dev/null
"$KEYHOLE" --at "$AT" set-attachment "$BO" "$uuid" b.txt --text bbb >/dev/null
"$KEYHOLE" ingest-peer "$AO" "$BO" --owner device-b >/dev/null
"$KEYHOLE" ingest-peer "$BO" "$AO" --owner device-a >/dev/null

# ── NEW universe: the same divergence, each side in ONE atomic call ───────
AN="$TMP/a-new.kdbx"; BN="$TMP/b-new.kdbx"
cp "$BASE" "$AN"; cp "$BASE" "$BN"
"$KEYHOLE" --at "$AT" save-entry-with-attachments "$AN" "$uuid" --notes mac --put a.txt=aaa >/dev/null
"$KEYHOLE" --at "$AT" save-entry-with-attachments "$BN" "$uuid" --username air --put b.txt=bbb >/dev/null
"$KEYHOLE" ingest-peer "$AN" "$BN" --owner device-b >/dev/null
"$KEYHOLE" ingest-peer "$BN" "$AN" --owner device-a >/dev/null

# Fresh disk reads everywhere — the honest "what actually persisted".
rm -rf "$AO.mirror" "$BO.mirror" "$AN.mirror" "$BN.mirror"

[ "$("$KEYHOLE" digest "$AO")" = "$("$KEYHOLE" digest "$AN")" ] \
    || { echo "FAIL: device A merged differently after the atomic save than after the two-call sequence"; exit 1; }
[ "$("$KEYHOLE" digest "$BO")" = "$("$KEYHOLE" digest "$BN")" ] \
    || { echo "FAIL: device B merged differently after the atomic save than after the two-call sequence"; exit 1; }
[ "$(conflicts_on "$AO")" = "$(conflicts_on "$AN")" ] \
    || { echo "FAIL: the atomic save changed A's conflict state (old='$(conflicts_on "$AO")' new='$(conflicts_on "$AN")')"; exit 1; }
[ "$(conflicts_on "$BO")" = "$(conflicts_on "$BN")" ] \
    || { echo "FAIL: the atomic save changed B's conflict state (old='$(conflicts_on "$BO")' new='$(conflicts_on "$BN")')"; exit 1; }

# ── Replace + remove: the atomic save persists the same content as the old
#    save-then-replace-then-remove sequence. One device, no merge — this
#    pins the persisted-state equivalence for a replacement and a removal,
#    which the union-of-adds case above doesn't exercise. ──
BASE2="$TMP/base2.kdbx"
"$KEYHOLE" create "$BASE2" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$BASE2" "Shared2" --username base >/dev/null
ruuid="$("$KEYHOLE" list "$BASE2" | awk '/Shared2/ && !seen++ {print $1}')"
"$KEYHOLE" --at 1000000 set-attachment "$BASE2" "$ruuid" base.txt --text base >/dev/null
"$KEYHOLE" --at 1000000 set-attachment "$BASE2" "$ruuid" gone.txt --text gone >/dev/null
RO="$TMP/replace-old.kdbx"; RN="$TMP/replace-new.kdbx"
cp "$BASE2" "$RO"; cp "$BASE2" "$RN"
# OLD: fields, replace base.txt, remove gone.txt — three calls.
"$KEYHOLE" --at "$AT" save-entry "$RO" "$ruuid" --notes rr >/dev/null
"$KEYHOLE" --at "$AT" set-attachment "$RO" "$ruuid" base.txt --text base2 >/dev/null
"$KEYHOLE" --at "$AT" remove-attachment "$RO" "$ruuid" gone.txt >/dev/null
# NEW: the same replacement and removal, in one atomic call.
"$KEYHOLE" --at "$AT" save-entry-with-attachments "$RN" "$ruuid" \
    --notes rr --put base.txt=base2 --remove gone.txt >/dev/null
rm -rf "$RO.mirror" "$RN.mirror"
[ "$("$KEYHOLE" digest "$RO")" = "$("$KEYHOLE" digest "$RN")" ] \
    || { echo "FAIL: atomic replace+remove persisted different content than the old three-call sequence"; exit 1; }

echo "PASS: an atomic fields+attachments save merges and persists identically to the old fields-then-files sequence, for adds, a replacement and a removal"
