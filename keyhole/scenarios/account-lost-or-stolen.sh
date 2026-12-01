#!/usr/bin/env bash
#
# Scenario: Lost or Stolen end to end, one keyhole process per device.
#
# The setup is Remove Device's: an account of four devices, Alice, Bob,
# Carol and Dave, and three vaults: `shared` (all four), `mine` (Alice and
# Bob) and `bobs` (Bob alone). Carol is the device that went missing: she
# holds the account's identity key.
#
# Alice runs Lost or Stolen with the recovery code, keeping Bob and Dave.
# She makes new account identity and encryption keys under the same recovery
# key, re-keys every vault Carol may hold and every vault she holds herself
# (`shared` and `mine`), and moves the account to a new fleet document under
# the new identity key. Into the old document she writes the new fleet key
# and ticket for Bob, Dave and herself, the replacement the recovery key
# signed, and the old identity key's tombstone of Carol. Bob follows
# unlocked and takes the new account keys up at once; Dave follows locked,
# reads the new document as the new identity's, and takes the keys up once
# he unlocks. Carol reads that she was removed, that the replacement doesn't
# name her, and can't follow. Each device is then read by a fresh process
# from its own stores, with and without what it kept.
#
# Then thief first: before Alice runs it, Carol uses the old identity key to
# tombstone Alice and Bob. Without the recovery code Alice is refused: an
# old-key replacement reinstates nobody. With it, Alice, tombstoned, runs
# Lost or Stolen keeping Bob; the recovery-signed replacement names them
# both, so Bob, also tombstoned, follows it, and in the new document both
# are current again while Carol is removed.
#
# Then without the recovery code: the old identity key signs the
# replacement, and Bob and Dave follow it and take the new keys up as
# before. (That the lost device can race it, and the recovery code then
# outranks both, is the plan's unit tests' and the ProVerif model's.)

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

KEYFILE="$WORK/shared.key"
head -c 100 /dev/urandom >"$KEYFILE"

# lost <label> code|nocode <follower[:flags]>...: Alice runs Lost or Stolen
# with the recovery code or without it, keeping the followers, while each
# follows and Carol watches, a process each, in the room $ROOM. Output in
# $WORK/<label>-<who>.out.
lost() {
    local label="$1" code=()
    [ "$2" = code ] && code=(--recovery-code "$ROOM/recovery-code")
    shift 2
    local rendezvous="$WORK/$label-rendezvous" pids=() names=() awaits=() keeps=() spec who flags
    mkdir -m 700 "$rendezvous"
    for spec in "$@"; do
        who="${spec%%:*}"
        flags=""
        [ "$spec" = "$who" ] || flags="${spec#*:}"
        # shellcheck disable=SC2086
        "$KEYHOLE" account-follow "$ROOM/$who" --rendezvous "$rendezvous" --serving alice \
            $flags >"$WORK/$label-$who.out" 2>&1 &
        pids+=($!)
        names+=("$who")
        awaits+=(--await "$who")
        keeps+=(--keep "$who")
    done
    "$KEYHOLE" account-removed-watch "$ROOM/carol" --rendezvous "$rendezvous" \
        --serving alice >"$WORK/$label-carol.out" 2>&1 &
    pids+=($!)
    names+=(carol)
    local failed=""
    "$KEYHOLE" account-lost-or-stolen "$ROOM/alice" ${code[@]+"${code[@]}"} \
        "${keeps[@]}" --rendezvous "$rendezvous" "${awaits[@]}" --await carol \
        >"$WORK/$label-alice.out" 2>&1 || failed="alice"
    local i
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" || failed="$failed ${names[$i]}"
    done
    if [ -n "$failed" ]; then
        echo "FAIL: $label exited non-zero: $failed"
        for who in alice "${names[@]}"; do echo "--- $who"; cat "$WORK/$label-$who.out"; done
        exit 1
    fi
}

out() { OUT="$(cat "$WORK/$1-$2.out")"; }

# moved_on <prefix> [<device>]: the last output is <device>'s read of the
# new document (its lines starting <prefix>, by default the device's name),
# made as the new identity's: Alice current, Carol removed (the enrolment
# Alice copies over so Carol's ids stay spent is refused as removed),
# `shared` and `mine` re-keyed.
moved_on() {
    local who="$1" device="${2:-$1}"
    expect "$who: fleet epoch=1 successor=none"
    expect "$who: device alice self=$([ "$device" = alice ] && echo yes || echo no)"
    expect "$who: removed carol"
    expect "$who: refused author=alice reason=removed"
    expect_line_re "^$who: vault shared epoch=2 members="
    expect_line_re "^$who: vault mine epoch=2 members="
    refute_re "^$who: device carol"
    refute_re "^$who: refused .*reason=not-signed-by-account"
}

expect_line_re() {
    grep -qE -- "$1" <<<"$OUT" || { echo "FAIL: no line matching '$1' in:"; echo "$OUT"; exit 1; }
}

# carol_removed <label> <authority>: Carol reads that she was removed and
# that the replacement doesn't name her, and can't follow.
carol_removed() {
    out "$1" carol
    expect "carol: removed carol"
    expect "carol: replacement authority=$2 epoch=1 remover=alice names-me=no"
    expect "carol: this device was removed; it stops syncing"
    expect "carol: follow refused reason=fleet-successor-not-opened"
    expect "carol: done"
}

# ─── honest ─────────────────────────────────────────────────────────────────

ROOM="$WORK/honest"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
lost honest code bob dave:--locked

out honest alice
expect "alice: re-keyed shared"
expect "alice: re-keyed mine"
refute_re "re-keyed bobs"
expect "alice: replaced the account keys epoch=1 removed=carol"
moved_on alice
expect "alice: done"

out honest bob
expect "bob: replacement authority=recovery epoch=1 remover=alice names-me=yes"
expect "bob: followed epoch=1"
expect "bob: follows new account keys"
expect "bob: took up the account keys"
expect "bob: opened shared ticket=yes keyfile-key=yes"
expect "bob: opened mine ticket=yes keyfile-key=yes"
moved_on bob

out honest dave
expect "dave: locked"
expect "dave: followed epoch=1"
expect "dave: follows new account keys"
expect "dave: account keys not taken up"
expect "dave: opened shared ticket=yes keyfile-key=no"
moved_on dave

carol_removed honest recovery

run account-removal-unlock "$ROOM/dave"
expect "dave: took up the account keys"
expect "dave: opened shared keyfile-key=yes"
moved_on dave

# Closed and reopened, as the new identity's, with and without what it kept.
for who in alice bob dave; do
    for flags in "" "--forget-kept"; do
        # shellcheck disable=SC2086
        run account-removal-read "$ROOM/$who" $flags
        expect "reopened: accepted epoch=1"
        moved_on reopened "$who"
        expect "reopened: holds shared current=yes"
    done
done
# Every remaining device now holds the same new account keys, not the old.
for who in bob dave; do
    cmp -s "$ROOM/alice/account.keys" "$ROOM/$who/account.keys" \
        || { echo "FAIL: $who holds other account keys than Alice's"; exit 1; }
done
cmp -s "$ROOM/alice/account.keys" "$ROOM/carol/account.keys" \
    && { echo "FAIL: the lost device holds the new account keys"; exit 1; }
echo "ok: honest"

# ─── thief first ────────────────────────────────────────────────────────────

ROOM="$WORK/thief"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE" --thief carol \
    --thief-tombstones alice --thief-tombstones bob
expect "alice: removed alice"
expect "alice: removed bob"
expect "setup: done"
# Without the recovery code, a device the thief removed can't run it.
run account-lost-or-stolen "$ROOM/alice" --keep bob --rendezvous "$WORK/thief-refused"
expect "alice: removal refused reason=device-unknown"
lost thief code bob

out thief alice
expect "alice: replaced the account keys epoch=1 removed=carol,dave"
moved_on alice
expect "alice: device bob self=no"
refute_re "^alice: device dave"
expect "alice: done"

out thief bob
expect "bob: removed bob"
expect "bob: replacement authority=recovery epoch=1 remover=alice names-me=yes"
expect "bob: followed epoch=1"
expect "bob: took up the account keys"
moved_on bob

carol_removed thief recovery

run account-removal-read "$ROOM/bob" --forget-kept
expect "reopened: accepted epoch=1"
moved_on reopened bob
expect "reopened: device bob self=yes"
echo "ok: thief first"

# ─── without the recovery code ──────────────────────────────────────────────

ROOM="$WORK/nocode"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
lost nocode nocode bob dave

out nocode alice
expect "alice: replaced the account keys epoch=1 removed=carol"
moved_on alice
expect "alice: done"
for who in bob dave; do
    out nocode "$who"
    expect "$who: replacement authority=account-key epoch=1 remover=alice names-me=yes"
    expect "$who: followed epoch=1"
    expect "$who: follows new account keys"
    expect "$who: took up the account keys"
    moved_on "$who"
done
carol_removed nocode account-key
cmp -s "$ROOM/alice/account.keys" "$ROOM/bob/account.keys" \
    || { echo "FAIL: Bob holds other account keys than Alice's"; exit 1; }
echo "ok: without the recovery code"

echo "PASS: Lost or Stolen replaces the account's identity and encryption keys under the recovery code; every vault the lost device may hold and every vault the device running it holds is re-keyed; the remaining devices follow the recovery-signed replacement to a new fleet document read as the new identity's, locked or not, and take the new account keys up once unlocked, across a close and reopen; the lost device is removed and can't follow; devices a thief tombstoned with the old identity key first are reinstated by the replacement that names them, which without the recovery code is refused; and without the code the old identity key signs a replacement the remaining devices follow just the same"
