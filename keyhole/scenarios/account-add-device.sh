#!/usr/bin/env bash
#
# Scenario: Add Device end to end, one keyhole process per device.
#
# A device creates the account and its fleet document. A new device, in a
# process of its own, advertises itself; the device in the account finds
# it, they pair over the loopback interface, and over the verified session
# the new device's keys go across and the bundle comes back. The trusted
# device writes the new device's enrolment into the fleet document; the new
# device stores the account and fleet keys, joins the document with the
# bundle's ticket, and writes the same enrolment, what it says about itself
# and its name. Each reads the fleet: both devices, both named, one vault.
#
# Then both devices are closed and read again by fresh processes from their
# own stores, with and without what their last read kept: the new device is
# in the account for good. Its stored account keys are the account's.
#
# Run in both directions: the device in the account shows the code and the
# new one types it, then flipped. The code passes between the processes in
# an owner-only file and appears in no output.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

# add_device <label> [--flipped]: create an account, then pair a new device
# into it. Leaves each process's output in $TRUSTED_OUT and $NEW_OUT.
add_device() {
    local label="$1"; shift
    TRUSTED="$WORK/$label-trusted"
    NEW="$WORK/$label-new"
    local room="$WORK/$label-room"
    mkdir -m 700 "$room"

    run account-fleet-create "$TRUSTED" --name Kitchen-Mac
    expect "trusted: device Kitchen-Mac platform=macos self=yes"
    expect "trusted: roster Kitchen-Mac"

    "$KEYHOLE" account-pair-new "$NEW" --rendezvous "$room" --name Bob-Phone "$@" \
        >"$WORK/$label-new.out" 2>&1 &
    local new_pid=$!
    local trusted_status=0 new_status=0
    TRUSTED_OUT="$("$KEYHOLE" account-pair-trusted "$TRUSTED" --rendezvous "$room" "$@" 2>&1)" \
        || trusted_status=$?
    wait "$new_pid" || new_status=$?
    NEW_OUT="$(cat "$WORK/$label-new.out")"
    if [ "$trusted_status" -ne 0 ] || [ "$new_status" -ne 0 ]; then
        echo "FAIL: $label pairing exited trusted=$trusted_status new=$new_status"
        echo "--- trusted"; echo "$TRUSTED_OUT"; echo "--- new"; echo "$NEW_OUT"
        exit 1
    fi

    # The code is never printed by either side.
    local code
    code="$(cat "$room/code")"
    [ -n "$code" ] || { echo "FAIL: $label left no code"; exit 1; }
    [ "$(stat -c %a "$room/code" 2>/dev/null || stat -f %Lp "$room/code")" = 600 ] \
        || { echo "FAIL: $label's code file isn't owner-only"; exit 1; }
    for out in "$TRUSTED_OUT" "$NEW_OUT"; do
        if grep -qF -- "$code" <<<"$out"; then echo "FAIL: $label printed the code"; exit 1; fi
    done
}

# both_devices <who>: the last output is <who>'s read of the paired fleet.
both_devices() {
    local who="$1" self_trusted="$2" self_new="$3"
    expect "$who: device Kitchen-Mac platform=macos self=$self_trusted"
    expect "$who: device Bob-Phone platform=android self=$self_new"
    expect "$who: vault epoch=1 name=Family icon=house"
    expect "$who: roster Bob-Phone,Kitchen-Mac"
    refute_re "refused"
}

for direction in nearby flipped; do
    flags=()
    [ "$direction" = flipped ] && flags=(--flipped)
    add_device "$direction" "${flags[@]+"${flags[@]}"}"

    OUT="$TRUSTED_OUT"
    # The new device says, before any code, that it isn't in an account.
    expect "trusted: found set-up=no kind=android-phone"
    expect "trusted: verified kind=device"
    expect "trusted: opened device-keys"
    expect "trusted: sent bundle"
    expect "trusted: wrote enrolment"
    both_devices trusted yes no
    OUT="$NEW_OUT"
    expect "new: verified kind=device"
    expect "new: sent device-keys"
    expect "new: opened bundle"
    # The account's backup key travels in the bundle, and the new device
    # keeps the same one.
    expect "new: backup-key received"
    cmp -s "$TRUSTED/backup.key" "$NEW/backup.key" \
        || { echo "FAIL: the new device's backup key isn't the account's"; exit 1; }
    expect "new: joined fleet"
    both_devices new no yes
    if [ "$direction" = flipped ]; then
        OUT="$TRUSTED_OUT"; expect "trusted: sent opening"
        OUT="$NEW_OUT"; expect "new: opened opening"
    fi

    # Closed and reopened: each device, read by a fresh process from its
    # own stores, with what it kept and without.
    run account-fleet-read "$NEW"
    both_devices reopened no yes
    run account-fleet-read "$NEW" --forget-kept
    expect "reopened: forgets what it kept"
    both_devices reopened no yes
    run account-fleet-read "$TRUSTED" --forget-kept
    both_devices reopened yes no

    # The new device holds the account's keys, not keys of its own.
    run account-show "$TRUSTED"
    trusted_identity="$(field "account identity")"
    run account-show "$NEW"
    expect "account identity $trusted_identity"
    echo "ok: $direction"
done

echo "PASS: account-add-device"
