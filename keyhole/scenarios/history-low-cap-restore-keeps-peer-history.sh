#!/usr/bin/env bash
#
# Restoring an old version on a copy that holds a low history cap must not
# delete history on the other copies. The restore appends the version it
# replaces to history and trims the result to the copy's OWN cap, like an edit.
# History tombstones are grow-only and every copy applies them whatever its own
# cap, so if that trim tombstoned what it dropped, one copy's low cap would
# delete those old versions everywhere. The caps converge on the more generous
# one; only the trim in a merge with another copy, at that merged cap, may write
# a tombstone (see history-low-cap-edit-keeps-peer-history.sh, which also pins
# that that trim still does).
#
# What we assert, across a fresh disk read: A (cap 1) restores v0; after A and
# B (cap 10) sync both ways, B still holds every old version, and A gets them
# back (its cap converged up to 10).

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"

# The set of usernames across an entry's history snapshots, sorted+joined.
hist_users() { "$KEYHOLE" history "$1" "$2" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | sort | tr '\n' ' ' | sed 's/ $//'; }

"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username v0 >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
# Three edits → history snapshots v0, v1, v2 (live entry is v3).
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username v1 >/dev/null
"$KEYHOLE" --at 3000000 update-entry "$A" "$uuid" --username v2 >/dev/null
"$KEYHOLE" --at 4000000 update-entry "$A" "$uuid" --username v3 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v0 v1 v2" ] || { echo "FAIL(setup): unexpected base history [$(hist_users "$A" "$uuid")] (expected v0 v1 v2)"; exit 1; }

# B forks with the default cap (10) and the full history.
cp "$A" "$B"

# A, at cap 1, restores v0 (index 0). The replaced v3 joins history and the
# trim keeps only it.
"$KEYHOLE" set-history-max "$A" 1 >/dev/null
"$KEYHOLE" --at 5000000 restore-history "$A" "$uuid" "$(version_at "$A" "$uuid" 0)" >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v3" ] || { echo "FAIL(setup): A's restore at cap 1 left history [$(hist_users "$A" "$uuid")] (expected v3)"; exit 1; }

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
rm -rf "$A.mirror" "$B.mirror"   # honest disk read

ha="$(hist_users "$A" "$uuid")"; hb="$(hist_users "$B" "$uuid")"
[ "$hb" = "v0 v1 v2 v3" ] || { echo "FAIL: A's restore at cap 1 deleted history on B — B=[$hb] (expected v0 v1 v2 v3)"; exit 1; }
[ "$ha" = "$hb" ] || { echo "FAIL: A did not get its old versions back — A=[$ha] B=[$hb]"; exit 1; }

echo "PASS: restoring a version at a low cap deletes no history on other copies, survives a fresh disk read"
