#!/usr/bin/env bash
#
# A copy's merge with its OWN vault file must not turn its own history cap into
# deletions on other copies. The disk reconcile merges the mirror with the file
# under the converged (more generous) cap, but both sides are this copy, so that
# cap is still this copy's own. If the trim there tombstoned what it dropped, a
# copy that lowered its cap and then reconciled a change another client made to
# its file would delete those old versions on every copy. Only a merge with
# ANOTHER copy, at the merged cap, may write a history tombstone; this copy's
# trim against its own file is local.
#
# What we assert, across a fresh disk read: A lowers its cap to 1, another
# client (keepassxc-cli) adds an entry to A's file, and A reconciles with the
# file, trimming E's history locally. After A and B (cap 10) sync both ways, B
# still holds every old version and A gets them back. A further open of A
# doesn't reconcile again: the file's signature was recorded, so an unchanged
# file isn't re-merged.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
PW="$KEYHOLE_PASSWORD"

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

# A lowers its cap (which trims nothing yet), then another client changes A's
# file, so A's next open reconciles the mirror with it.
"$KEYHOLE" set-history-max "$A" 1 >/dev/null
printf '%s\n' "$PW" | keepassxc-cli add -q --username x "$A" "From another client" >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v2" ] || { echo "FAIL(setup): A's reconcile at cap 1 left history [$(hist_users "$A" "$uuid")] (expected v2)"; exit 1; }

# Once reconciled, an unchanged file isn't merged again on the next open.
again="$("$KEYHOLE" list "$A" 2>&1 >/dev/null)"
case "$again" in *"reconciled"*) echo "FAIL: A reconciled with its own file again — $again"; exit 1;; esac

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
rm -rf "$A.mirror" "$B.mirror"   # honest disk read

ha="$(hist_users "$A" "$uuid")"; hb="$(hist_users "$B" "$uuid")"
[ "$hb" = "v0 v1 v2" ] || { echo "FAIL: A's merge with its own file at cap 1 deleted history on B — B=[$hb] (expected v0 v1 v2)"; exit 1; }
[ "$ha" = "$hb" ] || { echo "FAIL: A did not get its old versions back — A=[$ha] B=[$hb]"; exit 1; }

echo "PASS: a merge with the copy's own file at a low cap deletes no history on other copies and settles, survives a fresh disk read"
