#!/usr/bin/env bash
#
# Scenario: an attachment taken off an entry, whose old version holding it is
# then deleted, stays gone when the entry meets a copy that hasn't caught up.
#
# The version deleted is the one the other copy is still on, so it is also
# the common ancestor a merge would find. Without it a merge falls back to an
# older version, from before the attachment, and from there the other copy
# seems to have just added it.
#
#   A: add doc.txt, share with B, remove doc.txt, delete the old version.
#   B: untouched since the share.
#   Merge each way: neither may end up with doc.txt, and nothing may be held
#   as a conflict.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"

fail() { echo "FAIL: $1"; exit 1; }
has_doc() { "$KEYHOLE" cat-attachment "$1" "$uuid" doc.txt >/dev/null 2>&1; }

"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "Carrier" --username c >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/Carrier/ && !seen++ {print $1}')"
"$KEYHOLE" --at 2000000 set-attachment "$A" "$uuid" doc.txt --text "scan" >/dev/null
cp "$A" "$B"

"$KEYHOLE" --at 3000000 remove-attachment "$A" "$uuid" doc.txt >/dev/null
with_doc="$(version_at "$A" "$uuid" 1)"
[ -n "$with_doc" ] || fail "(setup) no old version holds the attachment"
"$KEYHOLE" --at 4000000 delete-history "$A" "$uuid" "$with_doc" >/dev/null
has_doc "$A" && fail "(setup) the attachment is still on A"
has_doc "$B" || fail "(setup) B never had the attachment"

"$KEYHOLE" --at 5000000 ingest-peer "$A" "$B" --owner device-b >/dev/null
has_doc "$A" && fail "A took the attachment back from the copy that hadn't caught up"
"$KEYHOLE" list-conflicts "$A" | grep "$uuid" >/dev/null && fail "A holds a conflict"

"$KEYHOLE" --at 6000000 ingest-peer "$B" "$A" --owner device-a >/dev/null
has_doc "$B" && fail "B kept the attachment A removed"

echo "PASS: a removed attachment stays gone once its old version is deleted"
