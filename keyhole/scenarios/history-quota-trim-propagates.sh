#!/usr/bin/env bash
#
# A snapshot trimmed to the vault's `<HistoryMaxItems>` cap must go from every
# copy that shares the cap. Both copies here hold a cap of 2, so the merged cap
# is 2 too: each folds the other's history in and trims the union to it. No copy
# drops a version because another trimmed it (a copy that keeps more must not
# lose it; see history-low-cap-edit-keeps-peer-history.sh).
#
# What we assert: the trimmed snapshot (v0) is PURGED from the peer that held it
# and never resurrects on the trimmer, and the replicas then agree: the history
# merge is lossless (it unions the peer's snapshots in, minus tombstones), so B
# also receives the `v2` snapshot A grew after the fork. The convergence digest
# excludes history, so we read the snapshot sets directly via the `history` verb
# across a fresh disk read.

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
# Cap history at 2 snapshots so a single extra edit trips the quota trim.
"$KEYHOLE" set-history-max "$A" 2 >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username v0 >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
# Two edits → history snapshots v0, v1 (live entry is v2); still at the cap.
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username v1 >/dev/null
"$KEYHOLE" --at 3000000 update-entry "$A" "$uuid" --username v2 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v0 v1" ] || { echo "FAIL(setup): unexpected base history [$(hist_users "$A" "$uuid")] (expected v0 v1)"; exit 1; }

# B forks here, holding the full at-cap history {v0, v1}.
cp "$A" "$B"

# One more edit on A pushes v2 onto history → [v0, v1, v2], over the cap of 2,
# so the oldest (v0) is trimmed.
"$KEYHOLE" --at 4000000 update-entry "$A" "$uuid" --username v3 >/dev/null
[ "$(hist_users "$A" "$uuid")" = "v1 v2" ] || { echo "FAIL(setup): A's quota trim didn't drop v0 (got [$(hist_users "$A" "$uuid")], expected v1 v2)"; exit 1; }

# Sync both ways. B's merge with A trims the union [v0, v1, v2] to the merged
# cap of 2, so B drops v0 too.
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
rm -rf "$A.mirror" "$B.mirror"   # honest disk read

ha="$(hist_users "$A" "$uuid")"; hb="$(hist_users "$B" "$uuid")"
# The privacy guarantee: the quota-trimmed v0 lives on NEITHER replica.
case " $hb " in *" v0 "*) echo "FAIL: the quota-trimmed v0 still lives on peer B — B=[$hb] (B's merge didn't trim to the shared cap)"; exit 1;; esac
case " $ha " in *" v0 "*) echo "FAIL: the quota-trimmed v0 resurrected on the trimmer A — A=[$ha]"; exit 1;; esac
# No over-purge: A keeps its post-trim set, and B converges on it (B's own
# un-trimmed v1 plus A's post-fork v2, without v0).
[ "$ha" = "v1 v2" ] || { echo "FAIL: A's post-trim history changed unexpectedly — A=[$ha] (expected v1 v2)"; exit 1; }
[ "$hb" = "$ha" ]   || { echo "FAIL: B did not converge on A's post-trim set — A=[$ha] B=[$hb]"; exit 1; }

echo "PASS: a snapshot over a shared quota goes from both replicas (v0) and the replicas converge on {v1,v2}, survives a fresh disk read"
