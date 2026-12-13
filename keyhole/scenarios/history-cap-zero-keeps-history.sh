#!/usr/bin/env bash
#
# A history cap of 0 arriving from another copy must not wipe password history
# on the replicas that pull it, and must not stick. The caps
# (`<HistoryMaxItems>` / `<HistoryMaxSize>`) carry no timestamp, and ingest
# prunes every entry's history to the merged cap, tombstoning what it drops. When
# the merge took the smaller cap, one copy written with "no history" (by another
# KeePass client, say) drained and tombstoned every entry's history on each
# replica that pulled it, and the next merge kept writing 0 back. The merge now
# takes the more generous cap, so nothing is trimmed and the 0 doesn't spread.
#
# What we assert, across a fresh disk read: after B (cap 0) and A (default cap)
# sync both ways, both still hold the full history; and B's cap converged back
# up, which shows as B keeping history across its next edit (with a cap of 0 that
# edit would leave none).

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"

# The set of usernames across an entry's history snapshots, sorted+joined.
hist_users() { "$KEYHOLE" history "$1" "$2" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | sort | tr '\n' ' ' | sed 's/ $//'; }

"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username v0 >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username v1 >/dev/null
"$KEYHOLE" --at 3000000 update-entry "$A" "$uuid" --username v2 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v0 v1" ] || { echo "FAIL(setup): unexpected base history [$(hist_users "$A" "$uuid")] (expected v0 v1)"; exit 1; }

# B is the copy another client rewrote with "keep no history". Setting the cap
# alone trims nothing yet: trimming happens on the next edit or merge.
cp "$A" "$B"
"$KEYHOLE" set-history-max "$B" 0 >/dev/null
[ "$(hist_users "$B" "$uuid")" = "v0 v1" ] || { echo "FAIL(setup): setting the cap trimmed B's history already [$(hist_users "$B" "$uuid")]"; exit 1; }

# A pulls B's cap of 0, then B pulls A back.
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
rm -rf "$A.mirror" "$B.mirror"   # honest disk read

ha="$(hist_users "$A" "$uuid")"; hb="$(hist_users "$B" "$uuid")"
[ "$ha" = "v0 v1" ] || { echo "FAIL: A's history was trimmed by B's cap of 0 — A=[$ha] (expected v0 v1)"; exit 1; }
[ "$hb" = "v0 v1" ] || { echo "FAIL: B's history was trimmed after syncing — B=[$hb] (expected v0 v1)"; exit 1; }

# B's cap converged to A's: its next edit keeps the old versions.
"$KEYHOLE" --at 4000000 update-entry "$B" "$uuid" --username v3 >/dev/null
rm -rf "$B.mirror"
hb="$(hist_users "$B" "$uuid")"
[ "$hb" = "v0 v1 v2" ] || { echo "FAIL: B's cap of 0 survived the sync — its next edit left history [$hb] (expected v0 v1 v2)"; exit 1; }

echo "PASS: a history cap of 0 from another copy trims nothing on either replica and converges to the more generous cap, survives a fresh disk read"
