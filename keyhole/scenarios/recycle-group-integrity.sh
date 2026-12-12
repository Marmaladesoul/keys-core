#!/usr/bin/env bash
#
# Recycling a group is a move into the bin, and must obey the same rules as
# any group move:
#
#   1. It may not make the tree cyclic. Recycling a group that contains the bin
#      would put it under its own descendant: a detached loop the save can't
#      reach from the root, so the save would silently drop that whole subtree.
#      Refused, and nothing is lost.
#   2. The root can't be recycled.
#   3. It stamps the group's move time, so the recycle wins against an older
#      move of the same group on another replica, instead of being undone by it.
#
# Every assertion re-reads the KDBX from disk (mirror removed first).

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fresh()   { rm -rf "$1.mirror"; }
field()   { fresh "$1"; "$KEYHOLE" inspect "$1" | awk -F': *' -v k="$2" '$1 == k {print $2}'; }
tree()    { fresh "$1"; "$KEYHOLE" list-groups "$1" | sort; }
group()   { "$KEYHOLE" list-groups "$1" | awk -v n="$2" '$2 == n {print $1}'; }
in_bin()  { fresh "$1"; "$KEYHOLE" groups-in-subtree "$1" "$(field "$1" 'bin uuid')" | grep -x "$2" >/dev/null; }

# --- 1. recycling a group that contains the bin -------------------------------
V="$TMP/v.kdbx"
"$KEYHOLE" create "$V" >/dev/null
"$KEYHOLE" ensure-bin "$V" >/dev/null
"$KEYHOLE" create-group "$V" "Holder" >/dev/null
holder="$(group "$V" Holder)"
"$KEYHOLE" create-entry "$V" "Kept" --group "$holder" >/dev/null
"$KEYHOLE" move-group "$V" "$(field "$V" 'bin uuid')" --to "$holder" >/dev/null
before="$(tree "$V")"
if "$KEYHOLE" recycle-group "$V" "$holder" >/dev/null 2>&1; then
    echo "FAIL(ancestor): recycled a group that contains the bin"; exit 1
fi
[ "$(tree "$V")" = "$before" ] || { echo "FAIL(ancestor): the group tree changed"; exit 1; }
[ "$(field "$V" entries)" = 1 ] || { echo "FAIL(ancestor): the entry was lost"; exit 1; }

# --- 2. recycling the root ----------------------------------------------------
if "$KEYHOLE" recycle-group "$V" "$("$KEYHOLE" root-uuid "$V")" >/dev/null 2>&1; then
    echo "FAIL(root): recycled the root"; exit 1
fi
[ "$(tree "$V")" = "$before" ] || { echo "FAIL(root): the group tree changed"; exit 1; }

# --- 3. a recycle beats an older move of the same group elsewhere -------------
T1=$(( ($(date +%s) + 3600) * 1000 ))
T2=$(( T1 + 3600 * 1000 ))
A="$TMP/a.kdbx"; B="$TMP/b.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" ensure-bin "$A" >/dev/null
"$KEYHOLE" create-group "$A" "Moved" >/dev/null
"$KEYHOLE" create-group "$A" "Elsewhere" >/dev/null
moved="$(group "$A" Moved)"
cp "$A" "$B"
"$KEYHOLE" --at "$T1" move-group "$B" "$moved" --to "$(group "$B" Elsewhere)" >/dev/null
"$KEYHOLE" --at "$T2" recycle-group "$A" "$moved" >/dev/null
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
in_bin "$A" "$moved" || { echo "FAIL(stamp): A lost the recycle to B's older move"; exit 1; }
in_bin "$B" "$moved" || { echo "FAIL(stamp): B kept its older move over A's recycle"; exit 1; }

echo "PASS: recycle-group refuses a cycle and the root, and its move stamp wins LWW"
