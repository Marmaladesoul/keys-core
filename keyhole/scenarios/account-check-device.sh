#!/usr/bin/env bash
#
# Scenario: which device a pairing was with, on both sides, from the device
# itself.
#
#   1. Add Device: the device in the account learns the id of the one it
#      added, and the new one the id of the one that added it.
#   2. Two devices already in one account check each other over a code, with
#      either side showing it: each learns the other's id. Nothing is
#      enrolled, and neither fleet changes.
#   3. Two devices of different accounts: neither takes the other's word.
#   4. A device whose stored enrolment is another device's sends nothing: a
#      device can only say it is itself.
#
# Every id is compared with the one the other device works out from its own
# keys (`device-id`), not from its fleet. The code passes between the
# processes in an owner-only file and appears in no output.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

# meet <room> <first out> <second out> -- <first args> -- <second args>: run
# two keyhole processes that meet in a fresh room, leaving how each exited in
# first_status and second_status.
meet() {
    local room="$1" first_out="$2" second_out="$3"; shift 4
    local first=()
    while [ "$1" != "--" ]; do first+=("$1"); shift; done
    shift
    mkdir -m 700 "$room"
    "$KEYHOLE" "${first[@]}" --rendezvous "$room" >"$first_out" 2>&1 &
    local pid=$!
    first_status=0 second_status=0
    "$KEYHOLE" "$@" --rendezvous "$room" >"$second_out" 2>&1 || second_status=$?
    wait "$pid" || first_status=$?
    if grep -qF -- "$(cat "$room/code")" "$first_out" "$second_out"; then
        echo "FAIL: the code was printed"; exit 1
    fi
}

# together: as meet, and both must succeed.
together() {
    meet "$@"
    if [ "$first_status" -ne 0 ] || [ "$second_status" -ne 0 ]; then
        echo "FAIL: exited $first_status and $second_status"
        cat "$2"; echo "---"; cat "$3"
        exit 1
    fi
}

A="$WORK/a"; B="$WORK/b"; C="$WORK/c"
run account-fleet-create "$A" --name Mac-A
run account-fleet-create "$C" --name Mac-C
together "$WORK/room-add" "$WORK/new.out" "$WORK/trusted.out" -- \
    account-pair-new "$B" --name Mac-B -- account-pair-trusted "$A"
A_ID="$("$KEYHOLE" device-id "$A")"
B_ID="$("$KEYHOLE" device-id "$B")"
OUT="$(cat "$WORK/trusted.out")"; expect "trusted: added device=$B_ID"
OUT="$(cat "$WORK/new.out")"; expect "new: added by device=$A_ID"
echo "ok: Add Device says which device, both ways"

fleet() { "$KEYHOLE" account-fleet-read "$1"; }
A_FLEET="$(fleet "$A")"; B_FLEET="$(fleet "$B")"

for shows in found finder; do
    if [ "$shows" = found ]; then found=() finder=(--types); else found=(--types) finder=(); fi
    together "$WORK/room-$shows" "$WORK/found.out" "$WORK/finder.out" -- \
        account-pair-check "$A" ${found[@]+"${found[@]}"} -- \
        account-pair-check "$B" --finds ${finder[@]+"${finder[@]}"}
    OUT="$(cat "$WORK/found.out")"; expect "found: checked device=$B_ID"
    OUT="$(cat "$WORK/finder.out")"; expect "finder: checked device=$A_ID"
done
[ "$(fleet "$A")" = "$A_FLEET" ] && [ "$(fleet "$B")" = "$B_FLEET" ] \
    || { echo "FAIL: a check changed the fleet"; exit 1; }
echo "ok: two devices of one account learn each other's id"

for shows in found finder; do
    if [ "$shows" = found ]; then found=() finder=(--types); else found=(--types) finder=(); fi
    together "$WORK/room-other-$shows" "$WORK/found.out" "$WORK/finder.out" -- \
        account-pair-check "$C" ${found[@]+"${found[@]}"} -- \
        account-pair-check "$B" --finds ${finder[@]+"${finder[@]}"}
    # The side that typed the code hears first, and closes on the other.
    if [ "$shows" = found ]; then typed=finder showed=found; else typed=found showed=finder; fi
    OUT="$(cat "$WORK/$typed.out")"; expect "$typed: refused another-account"; refute_re "checked"
    OUT="$(cat "$WORK/$showed.out")"; expect "$showed: turned away"; refute_re "checked"
done
echo "ok: a device of another account is refused, both ways"

# B keeps A's enrolment as its own.
cp -R "$B" "$WORK/b-muddled"
cp "$A/enrolment" "$WORK/b-muddled/enrolment"
meet "$WORK/room-muddled" "$WORK/found.out" "$WORK/finder.out" -- \
    account-pair-check "$WORK/b-muddled" -- account-pair-check "$A" --finds --types
[ "$first_status" -ne 0 ] || { echo "FAIL: sent another device's enrolment"; exit 1; }
OUT="$(cat "$WORK/found.out")"; expect "Error: the enrolment is not of this device"; refute_re "checked"
OUT="$(cat "$WORK/finder.out")"; expect "finder: sent opening"; refute_re "checked"
echo "ok: a device can't send another's enrolment as its own"

echo "PASS: account-check-device"
