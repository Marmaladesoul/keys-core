#!/usr/bin/env bash
#
# A conflict resolution settles one divergence, but a resolution record is
# keyed by entry, not by the values it settled. So the side that applies a
# peer's resolution can hold a newer edit the resolver never saw, and that
# edit loses to the resolution. It must survive as a history record on the
# device that made it, and from there reach every replica: dropping it would
# erase a credential with no copy anywhere.
#
# The race (whole-second stamps):
#   1. A sets the username to a1, B sets it to b1 (a clash).
#   2. B pulls A and parks the clash.
#   3. A edits again, to a2. B never sees it.
#   4. B resolves the parked clash "keep mine" (b1), after a2's stamp.
#   5. Either pull comes next:
#        A pulls B → A adopts B's resolved b1 over its own a2;
#        B pulls A → B's resolution holds, and a2 stays live on A.
#
# Pinned, for both orderings, across a close and reopen (`rm -rf
# "$VAULT.mirror"` and a fresh keyhole process re-ingesting from the KDBX):
# once A has pulled B, A's live value is the resolution's b1 and a2 is in its
# history, and after a sync both ways both replicas hold a2.
#
# The resolver doesn't fold a2 into its own history when its resolution holds
# (B pulls A first): there a2 would read as an ancestor of b1, and an edit A
# then makes to another field would auto-merge over a2 instead of re-opening
# the clash. The last case pins that it still re-opens.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

# The set of usernames across an entry's history snapshots, sorted and joined.
hist_users() { "$KEYHOLE" history "$1" "$2" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | sort | tr '\n' ' ' | sed 's/ $//'; }
live_user() { "$KEYHOLE" list "$1" | awk -v id="$2" '$1==id {gsub(/[<>]/, "", $3); print $3}'; }
has() { case " $1 " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL($ORDER): $*"; exit 1; }

# Steps 1–4 in a fresh vault pair.
setup_race() {
    A="$TMP/$ORDER-a.kdbx"
    B="$TMP/$ORDER-b.kdbx"
    "$KEYHOLE" create "$A" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$A" "E" --username base >/dev/null
    UUID="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
    cp "$A" "$B"

    "$KEYHOLE" --at 2000000 update-entry "$A" "$UUID" --username a1 >/dev/null
    "$KEYHOLE" --at 2000000 update-entry "$B" "$UUID" --username b1 >/dev/null
    "$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
    "$KEYHOLE" list-conflicts "$B" | grep "$UUID" >/dev/null || fail "B did not park the clash"

    "$KEYHOLE" --at 3000000 update-entry "$A" "$UUID" --username a2 >/dev/null
    "$KEYHOLE" --at 4000000 resolve "$B" --entry "$UUID" --choose local >/dev/null
}

# The replica holds b1 live and a2 in its history, honestly read back from
# its KDBX.
assert_kept() {
    local vault="$1" side="$2" hist live
    rm -rf "$vault.mirror"
    hist="$(hist_users "$vault" "$UUID")"
    live="$(live_user "$vault" "$UUID")"
    [ "$live" = "b1" ] || fail "$side's live username is '$live', expected the resolution's b1"
    has "$hist" a2 || fail "$side dropped a2 with no recovery copy: history [$hist]"
}

# Both replicas hold a2 once they have synced both ways.
assert_converged() {
    "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
    "$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
    "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
    assert_kept "$A" A
    assert_kept "$B" B
}

# A adopts the peer's resolution over its unseen edit.
ORDER=adopt
setup_race
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
assert_kept "$A" A
assert_converged
echo "  ok($ORDER): A adopted b1 and kept a2 in its history; both replicas hold a2"

# B's resolution holds over A's unseen edit; A adopts on its next pull.
ORDER=holds
setup_race
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
assert_kept "$A" A
assert_converged
echo "  ok($ORDER): B's resolution held; A then adopted b1 and kept a2; both replicas hold a2"

# B's resolution holds, then A edits another field after it: still a clash.
ORDER=reopen
setup_race
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" --at 5000000 update-entry "$A" "$UUID" --entry-password p3 >/dev/null
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
# A held conflict is mirror state (the KDBX has no slot for it), so it is read
# from the mirror the pull wrote, not after a fresh re-ingest.
"$KEYHOLE" list-conflicts "$B" | grep "$UUID" >/dev/null \
    || fail "A's edit after B's resolution merged over a2 instead of re-opening the clash"
echo "  ok($ORDER): an edit A makes after the resolution re-opens the clash on B"

echo "PASS: an edit a conflict resolution overrides survives in history and reaches both replicas"
