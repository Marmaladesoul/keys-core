#!/usr/bin/env bash
#
# A resolved conflict settles on every device, and stays settled: no device
# asks again about versions the resolver had seen, no badge is left that
# can't be cleared, and no two devices keep different values unnoticed.
#
# A device takes another's resolution when that device's copy knows the
# version held here: its history holds the version, or a tombstone names it.
# So the cases that matter are the ones where the losing version is no longer
# in the history, and the ones where two devices each resolved on their own:
#
#   scrub      the resolver deletes the losing version before anyone pulls
#   cap        the vault keeps 0 or 1 old versions
#   future     the losing edit was dated in the future by a fast clock
#   disagree   both devices keep their own value; plain, with the history at
#              its cap, with each deleting the version it turned down, with
#              each then moving the entry, and with each then taking a third
#              device's change to another field
#   three      three devices with three values, two of which resolve apart
#
# Each leg runs with either device pulling first, and is asserted twice: as
# the pulls left it, and across a close and reopen (`rm -rf "$VAULT.mirror"`
# and a fresh keyhole process), after which another round changes nothing.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL($LEG): $*"; exit 1; }

live_user() { "$KEYHOLE" list "$1" | awk -v id="$UUID" '$1==id {gsub(/[<>]/, "", $3); print $3}'; }
held_on() { "$KEYHOLE" list-conflicts "$1" | grep "$UUID" >/dev/null; }
set_user() { "$KEYHOLE" --at "$2" update-entry "$1" "$UUID" --username "$3" >/dev/null; }
keep_mine() { "$KEYHOLE" --at "$2" resolve "$1" --entry "$UUID" --choose local >/dev/null; }

# pull <vault> <peer>: the peer's owner id is its file name.
pull() { "$KEYHOLE" ingest-peer "$1" "$2" --owner "$(basename "$2" .kdbx)" >/dev/null; }

# Delete the version whose username is $2 from the entry's history.
scrub() {
    local index
    index="$("$KEYHOLE" history "$1" "$UUID" | awk -v u="$2" '$2==u {print $1}')"
    [ -n "$index" ] || fail "setup: no version '$2' to delete on $(basename "$1")"
    "$KEYHOLE" --at "$3" delete-history "$1" "$UUID" "$(version_at "$1" "$UUID" "$index")" >/dev/null
}

# A fresh vault with one entry, copied to every device in $DEVICES.
setup() {
    local cap="${1:-}" v first=""
    VAULTS=()
    for v in $DEVICES; do VAULTS+=("$TMP/$LEG-$v.kdbx"); done
    first="${VAULTS[0]}"
    "$KEYHOLE" create "$first" >/dev/null
    if [ -n "$cap" ]; then "$KEYHOLE" set-history-max "$first" "$cap" >/dev/null; fi
    "$KEYHOLE" --at 1000000 create-entry "$first" "E" --username base >/dev/null
    UUID="$("$KEYHOLE" list "$first" | awk '/E/ && !seen++ {print $1}')"
    for v in "${VAULTS[@]:1}"; do cp "$first" "$v"; done
    A="${VAULTS[0]}"; B="${VAULTS[1]}"; C="${VAULTS[2]:-}"
}

# Every device pulls every other once, in $ORDER.
round() {
    local ordered=("${VAULTS[@]}") v peer i
    if [ "$ORDER" = reversed ]; then
        ordered=()
        for ((i = ${#VAULTS[@]} - 1; i >= 0; i--)); do ordered+=("${VAULTS[$i]}"); done
    fi
    for v in "${ordered[@]}"; do
        for peer in "${ordered[@]}"; do
            if [ "$v" != "$peer" ]; then pull "$v" "$peer"; fi
        done
    done
}

# No badge, and the same value everywhere: $1 when given.
assert_agreed() {
    local want="${1:-}" v live
    for v in "${VAULTS[@]}"; do
        if held_on "$v"; then fail "$(basename "$v") holds a clash ($WHEN)"; fi
        live="$(live_user "$v")"
        want="${want:-$live}"
        [ "$live" = "$want" ] || fail "$(basename "$v") has '$live', expected '$want' ($WHEN)"
    done
    SETTLED="$want"
}

# Settled as the pulls left it, after a reopen, and after another round.
assert_settled() {
    local v
    WHEN="after the pulls"; assert_agreed "${1:-}"
    for v in "${VAULTS[@]}"; do rm -rf "$v.mirror"; done
    WHEN="after a reopen"; assert_agreed "$SETTLED"
    round
    WHEN="after another round"; assert_agreed "$SETTLED"
}

for ORDER in forward reversed; do
    DEVICES="a b"

    # The everyday case first: nothing asks again.
    LEG="$ORDER-plain"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
    keep_mine "$A" 4000000
    round; assert_settled a1

    LEG="$ORDER-scrub"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
    keep_mine "$A" 4000000; scrub "$A" b1 5000000
    round; assert_settled a1

    for cap in 0 1; do
        LEG="$ORDER-cap$cap"; setup "$cap"
        set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
        keep_mine "$A" 4000000
        round; assert_settled a1
    done

    LEG="$ORDER-future"; setup
    set_user "$A" 2000000 a1; set_user "$B" 9000000 b1; round
    keep_mine "$A" 4000000; scrub "$A" b1 5000000
    round; assert_settled a1

    LEG="$ORDER-disagree"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
    keep_mine "$A" 4000000; keep_mine "$B" 5000000
    round; assert_settled

    # The same at a history cap, where the two histories come to differ in
    # length and a pull moves the versions within them, and with edits made at
    # different times.
    for cap in 1 2 3; do
        for b_at in 2000000 3000000; do
            LEG="$ORDER-disagree-cap$cap-$b_at"; setup "$cap"
            for edit in 1 2 3; do set_user "$A" $((1000000 + edit * 100000)) "old$edit"; done
            round
            set_user "$A" 2000000 a1; set_user "$B" "$b_at" b1; round
            keep_mine "$A" 4000000; keep_mine "$B" 5000000
            round; assert_settled
        done
    done

    # Neither history holds an ancestor to go by now. The edits share a
    # second, so each device knows the other's version by its tombstone, and
    # the later resolution wins, whichever device made it.
    for later in a b; do
        LEG="$ORDER-disagree-scrub-$later"; setup
        set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
        if [ "$later" = a ]; then
            keep_mine "$B" 4000000; keep_mine "$A" 5000000
        else
            keep_mine "$A" 4000000; keep_mine "$B" 5000000
        fi
        scrub "$A" b1 6000000; scrub "$B" a1 6000000
        round; assert_settled "${later}1"
    done

    # With B's edit a second or more later, A's resolution dates A's version
    # to match, and B, which knew it by its old date, no longer knows it. A
    # still knows B's, so A's version wins whichever resolution was later.
    for later in a b; do
        LEG="$ORDER-disagree-scrub-apart-$later"; setup
        set_user "$A" 2000000 a1; set_user "$B" 3000000 b1; round
        if [ "$later" = a ]; then
            keep_mine "$B" 4000000; keep_mine "$A" 5000000
        else
            keep_mine "$A" 4000000; keep_mine "$B" 5000000
        fi
        scrub "$A" b1 6000000; scrub "$B" a1 6000000
        round; assert_settled a1
    done

    # Each device then moves the entry, which gives its version a new date the
    # other doesn't know, so neither resolution covers the other's version.
    # They must still agree.
    LEG="$ORDER-disagree-moved"; setup
    "$KEYHOLE" create-group "$A" Here >/dev/null
    "$KEYHOLE" create-group "$A" There >/dev/null
    here="$("$KEYHOLE" list-groups "$A" | awk '/Here/ && !seen++ {print $1}')"
    there="$("$KEYHOLE" list-groups "$A" | awk '/There/ && !seen++ {print $1}')"
    round
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
    keep_mine "$A" 4000000; keep_mine "$B" 5000000
    "$KEYHOLE" --at 6000000 move-entry "$A" "$UUID" --to "$here" >/dev/null
    "$KEYHOLE" --at 7000000 move-entry "$B" "$UUID" --to "$there" >/dev/null
    round; assert_settled

    LEG="$ORDER-disagree-scrub-tie"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; round
    keep_mine "$A" 4000000; keep_mine "$B" 4000000
    scrub "$A" b1 6000000; scrub "$B" a1 6000000
    round; assert_settled

    # A and B resolve apart, then both take C's change to another field before
    # they meet, so neither's version is in the other's history any more.
    DEVICES="a b c"
    LEG="$ORDER-disagree-third"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; pull "$A" "$B"; pull "$B" "$A"
    keep_mine "$A" 4000000; keep_mine "$B" 5000000
    "$KEYHOLE" --at 6000000 update-entry "$C" "$UUID" --url https://example.com >/dev/null
    pull "$A" "$C"; pull "$B" "$C"
    round; round; assert_settled

    # Three values. A and B resolve apart, and neither may know every value,
    # so a device can ask again. One more answer each time must end it.
    DEVICES="a b c"
    LEG="$ORDER-three"; setup
    set_user "$A" 2000000 a1; set_user "$B" 2000000 b1; set_user "$C" 2000000 c1; round
    keep_mine "$A" 4000000; keep_mine "$B" 5000000
    round; round
    MAX_ANSWERS=3
    at=6000000
    answers=0
    while held_on "$A" || held_on "$B" || held_on "$C"; do
        answers=$((answers + 1))
        [ "$answers" -le "$MAX_ANSWERS" ] || fail "still asking after $MAX_ANSWERS answers"
        for v in "${VAULTS[@]}"; do
            if held_on "$v"; then keep_mine "$v" "$at"; break; fi
        done
        at=$((at + 1000000))
        round; round
    done
    assert_settled
    echo "  ok($ORDER): three devices settled after $answers more answers"
done

echo "PASS: every resolved conflict settles on one value on every device, without asking again about a version the resolver knew"
