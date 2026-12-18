#!/usr/bin/env bash
#
# An edit on a copy that holds a low history cap must not delete history on the
# other copies. History tombstones are grow-only, and every copy applies them
# whatever its own cap, so a tombstone means "gone everywhere". The edit path
# trims an entry's history to the copy's OWN cap; if it tombstoned what it
# trimmed, one copy at cap 0 (another client's setting, say) would delete every
# old version on every copy at its next edit. The caps converge on the more
# generous one, so only the trim in a merge with ANOTHER copy, at that merged
# cap, may write a tombstone. The edit path trims locally and nothing more.
#
# What we assert, across a fresh disk read:
#   1. A (cap 1) edits; after A and B (cap 10) sync both ways, B still holds
#      every old version, and A gets them back (its cap converged up to 10).
#      Cap 1 rather than 0 keeps the version B holds in A's history, so B's
#      merge finds the common ancestor and takes A's edit; at cap 0 the merge
#      parks a conflict instead, which this scenario isn't about.
#   2. Control: the post-merge trim still tombstones. With both caps lowered to
#      2, A's next edit trims locally, B's merge with A trims the union to 2 and
#      tombstones the rest, and a third copy C (cap 10, holding every old
#      version) loses them on pulling B. Only a tombstone can do that: C's merged
#      cap stays 10, so C trims nothing itself.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"
C="$TMP/device-c.kdbx"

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

# ── 1. A low cap on one copy deletes nothing on the others ─────────────
"$KEYHOLE" set-history-max "$A" 1 >/dev/null
"$KEYHOLE" --at 5000000 update-entry "$A" "$uuid" --username v4 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v3" ] || { echo "FAIL(setup): A's edit at cap 1 left history [$(hist_users "$A" "$uuid")] (expected v3)"; exit 1; }

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
rm -rf "$A.mirror" "$B.mirror"   # honest disk read

ha="$(hist_users "$A" "$uuid")"; hb="$(hist_users "$B" "$uuid")"
[ "$hb" = "v0 v1 v2 v3" ] || { echo "FAIL: A's edit at cap 1 deleted history on B — B=[$hb] (expected v0 v1 v2 v3)"; exit 1; }
[ "$ha" = "$hb" ] || { echo "FAIL: A did not get its old versions back — A=[$ha] B=[$hb]"; exit 1; }

# ── 2. Control: a merge with another copy, at the merged cap, still tombstones ──
cp "$B" "$C"   # C keeps cap 10 and every old version
"$KEYHOLE" set-history-max "$A" 2 >/dev/null
"$KEYHOLE" set-history-max "$B" 2 >/dev/null
"$KEYHOLE" --at 6000000 update-entry "$A" "$uuid" --username v5 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v3 v4" ] || { echo "FAIL(setup): A's edit at cap 2 left [$(hist_users "$A" "$uuid")] (expected v3 v4)"; exit 1; }

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$C" "$B" --owner device-b >/dev/null
rm -rf "$B.mirror" "$C.mirror"   # honest disk read

hb="$(hist_users "$B" "$uuid")"; hc="$(hist_users "$C" "$uuid")"
[ "$hb" = "v3 v4" ] || { echo "FAIL: B's merge didn't trim the union to the merged cap of 2 — B=[$hb] (expected v3 v4)"; exit 1; }
[ "$hc" = "v3 v4" ] || { echo "FAIL: the post-merge trim's tombstones didn't reach C (cap 10) — C=[$hc] (expected v3 v4)"; exit 1; }

echo "PASS: an edit at a low cap deletes no history on other copies, and the post-merge trim at the merged cap still propagates as tombstones, survives a fresh disk read"
