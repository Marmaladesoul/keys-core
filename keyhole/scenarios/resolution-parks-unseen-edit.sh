#!/usr/bin/env bash
#
# A conflict resolution settles the versions the resolver saw, and no others.
# A resolution record names the entry, not the versions, so a device that
# pulls one can hold a newer edit the resolver never saw. That edit is a
# clash of its own: it is held for the user on both devices, never replaced.
#
# The race (whole-second stamps):
#   1. A sets the username to a1, B sets it to b1 (a clash).
#   2. B pulls A and parks the clash.
#   3. A edits again, to a2. B never sees it.
#   4. B resolves the parked clash "keep mine" (b1), after a2's stamp.
#   5. Either device pulls first.
#
# Pinned, for both orders: each device keeps its own live value and holds the
# clash, and one more resolution, on either device, settles both on the value
# picked, with the other in both histories, across a close and reopen
# (`rm -rf "$VAULT.mirror"` and a fresh keyhole process re-ingesting from the
# KDBX). An edit A makes to another field meanwhile doesn't merge over a2.
#
# Nor does an earlier resolution settle a clash by hearsay. A resolved a clash
# once and has edited since. Pulling C, it holds another clash, with C's z; C
# had deleted y from its history, and B still has y live. A never saw y, so
# the clash with it is held too, on both devices.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

# The set of usernames across an entry's history snapshots, sorted and joined.
hist_users() { "$KEYHOLE" history "$1" "$2" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | sort | tr '\n' ' ' | sed 's/ $//'; }
live_user() { "$KEYHOLE" list "$1" | awk -v id="$2" '$1==id {gsub(/[<>]/, "", $3); print $3}'; }
has() { case " $1 " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL($LEG): $*"; exit 1; }

pull_a() { "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null; }
pull_b() { "$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null; }

# Steps 1-4 in a fresh vault pair.
setup_race() {
    A="$TMP/$LEG-a.kdbx"
    B="$TMP/$LEG-b.kdbx"
    "$KEYHOLE" create "$A" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$A" "E" --username base >/dev/null
    UUID="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
    cp "$A" "$B"

    "$KEYHOLE" --at 2000000 update-entry "$A" "$UUID" --username a1 >/dev/null
    "$KEYHOLE" --at 2000000 update-entry "$B" "$UUID" --username b1 >/dev/null
    pull_b
    "$KEYHOLE" list-conflicts "$B" | grep "$UUID" >/dev/null || fail "B did not park the clash"

    "$KEYHOLE" --at 3000000 update-entry "$A" "$UUID" --username a2 >/dev/null
    "$KEYHOLE" --at 4000000 resolve "$B" --entry "$UUID" --choose local >/dev/null
}

# A held conflict is mirror state (the KDBX has no slot for it), so it is read
# from the mirror the pull wrote, not after a fresh re-ingest.
assert_held() {
    local vault="$1" side="$2" want="$3" live
    "$KEYHOLE" list-conflicts "$vault" | grep "$UUID" >/dev/null \
        || fail "$side doesn't hold the clash between a2 and b1"
    live="$(live_user "$vault" "$UUID")"
    [ "$live" = "$want" ] || fail "$side's live username is '$live', not its own $want"
}

# Both devices ended on $1 with no badge and $2 in the history.
assert_settled() {
    local want="$1" lost="$2" vault live hist
    for vault in "$A" "$B"; do
        "$KEYHOLE" list-conflicts "$vault" | grep '(no held conflicts)' >/dev/null \
            || fail "a badge is left on $(basename "$vault")"
        rm -rf "$vault.mirror"
        live="$(live_user "$vault" "$UUID")"
        [ "$live" = "$want" ] || fail "$(basename "$vault") settled on '$live', expected $want"
        hist="$(hist_users "$vault" "$UUID")"
        has "$hist" "$lost" || fail "$(basename "$vault") dropped $lost: history [$hist]"
    done
}

for first in a b; do
    # The device that made the unseen edit resolves: it keeps a2.
    LEG="$first-first-editor-resolves"
    setup_race
    if [ "$first" = a ]; then pull_a; pull_b; else pull_b; pull_a; fi
    assert_held "$A" A a2
    assert_held "$B" B b1
    "$KEYHOLE" --at 5000000 resolve "$A" --entry "$UUID" --choose local >/dev/null
    pull_b; pull_a
    assert_settled a2 b1
    echo "  ok($LEG)"

    # The first resolver resolves again: it keeps b1.
    LEG="$first-first-resolver-resolves"
    setup_race
    if [ "$first" = a ]; then pull_a; pull_b; else pull_b; pull_a; fi
    assert_held "$A" A a2
    assert_held "$B" B b1
    "$KEYHOLE" --at 5000000 resolve "$B" --entry "$UUID" --choose local >/dev/null
    pull_a; pull_b
    assert_settled b1 a2
    echo "  ok($LEG)"
done

# A edits another field after B pulled a2: still the same clash.
LEG=other-field
setup_race
pull_b
"$KEYHOLE" --at 5000000 update-entry "$A" "$UUID" --entry-password p3 >/dev/null
pull_b
assert_held "$B" B b1
echo "  ok($LEG)"

LEG=hearsay
setup_race
C="$TMP/$LEG-c.kdbx"
pull_a; pull_b
"$KEYHOLE" --at 6000000 resolve "$A" --entry "$UUID" --choose local >/dev/null
pull_b
[ "$(live_user "$B" "$UUID")" = a2 ] || fail "setup: B didn't take A's resolution"
"$KEYHOLE" --at 7000000 update-entry "$B" "$UUID" --username y >/dev/null
cp "$B" "$C"
"$KEYHOLE" --at 8000000 update-entry "$C" "$UUID" --username z >/dev/null
index="$("$KEYHOLE" history "$C" "$UUID" | awk '$2=="y" {print $1}')"
[ -n "$index" ] || fail "setup: no version y to delete on C"
"$KEYHOLE" --at 8500000 delete-history "$C" "$UUID" "$(version_at "$C" "$UUID" "$index")" >/dev/null
"$KEYHOLE" --at 7000000 update-entry "$A" "$UUID" --username x >/dev/null
"$KEYHOLE" ingest-peer "$A" "$C" --owner device-c >/dev/null
assert_held "$A" A x
pull_b
assert_held "$B" B y
pull_a
assert_held "$A" A x
echo "  ok($LEG)"

echo "PASS: an edit a resolution never saw is held as a clash on both devices, and one more resolution settles it"
