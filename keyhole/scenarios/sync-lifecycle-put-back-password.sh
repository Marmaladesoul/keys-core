#!/usr/bin/env bash
#
# Scenario: a vault Lost or Stolen left out is put back from A after its
# password was changed on B. The device that puts it back decides, as in any
# re-key: B's copy moves to A's password, and B's run says so and names A.
# Nothing either device changed meanwhile is lost.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"
source "$(dirname "$0")/sync-put-back.inc"

B_PASSWORD="chosen-on-b-since"
B_LATER="Made on B under its new password"

# opens_with <name> <password>: whether that device's file opens with it,
# read by a fresh process with the mirror gone.
opens_with() {
    as "$1"
    rm -rf "${WORK:?}/${1:?}.kdbx.mirror"
    KEYHOLE_PASSWORD="$2" "$KEYHOLE" list "$WORK/$1.kdbx" $(keyfile) >/dev/null 2>&1
}

edit_apart
as b
KEYHOLE_NEW_PASSWORD="$B_PASSWORD" "$KEYHOLE" rekey "$VB" $(keyfile) --new-keyfile "$KEYFILE" >/dev/null
KEYHOLE_PASSWORD="$B_PASSWORD" on b create-entry "$B_LATER" >/dev/null
opens_with b "$B_PASSWORD" || { echo "FAIL(setup): B's password didn't change"; exit 1; }
if opens_with b "$KEYHOLE_PASSWORD"; then
    echo "FAIL(setup): B's file still opens with the password it had"; exit 1
fi

start a --put-back
await a "^serve: put back the vault members=2$"
await a "^serve: took up re-key doc "
KEYHOLE_PASSWORD="$B_PASSWORD" start b
await b "^serve: the re-key's password is from $("$KEYHOLE" device-id "$A")$"
await b "^serve: took the password sealed in the account$"
await b "^serve: took up re-key doc "
for who in a b; do
    await "$who" "^activity: Merged( |$)"
    await "$who" "^serve: saved$"
done
for who in a b; do await_status "$who" "$SETTLED"; done
never a "^serve: (the re-key's password is from|took the password)"
stop a
stop b
echo "ok: B takes the vault up, and says whose password it now has"

if opens_with b "$B_PASSWORD"; then
    echo "FAIL: B's file still opens with the password chosen on it"; exit 1
fi
hold_both_sides
for who in a b; do as "$who"; on_disk "$WORK/$who.kdbx" "$B_LATER"; done
echo "ok: both open with A's password, and hold both sides' changes"

echo "PASS: $(basename "$0" .sh)"
