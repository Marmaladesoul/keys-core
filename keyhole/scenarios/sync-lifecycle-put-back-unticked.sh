#!/usr/bin/env bash
#
# Scenario: two devices put the same left-out vault back while apart, each
# without the other, and the one that loses keeps its changes when it is
# switched on.
#
# A and B hold a vault the account left out. Both go on editing it, and each
# puts it back for itself alone. The account keeps one; the device that made
# the other isn't a member of it, is given nothing, and its copy stays as it
# is. Its user has it switched on from the device that made the kept one, and
# takes that up with that device's code. Then both hold both sides' changes,
# across fresh processes.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"
source "$(dirname "$0")/sync-put-back.inc"

edit_apart
put_back_alone() {
    start "$1" --put-back --leave-out "$WORK/device-$2"
    await "$1" "^serve: put back the vault members=1$"
    await "$1" "^serve: took up re-key doc "
    await "$1" "^fleet: indexed epoch=1 "
    stop "$1"
}
put_back_alone a b
put_back_alone b a
start a; start b
refused="^serve: re-key refused \(RekeyRefused \{ reason: (MoveUnproven|NotSealedHere) \}\)$"
await_any "$refused" a b
if grep -qE -- "$refused" "$WORK/a.out"; then lost=a kept=b; else lost=b kept=a; fi
never "$lost" "^serve: vault changed"
stop a; stop b
as "$lost"; on_disk "$WORK/$lost.kdbx" "Made on $lost"
lacks "$lost" "Made on $kept"
echo "ok: one stands, for its own device alone, and the other's copy stays as it is"

code_of "$kept"
start "$kept" --switch-on "$WORK/device-$lost"
start "$lost"
await "$lost" "^serve: re-key offered epoch=1 by=[0-9a-f]{64}$"
stop "$lost"
start "$lost" --vouch-for "$WORK/device-$kept" --vouch-code "$code"
await "$lost" "^serve: took up re-key doc "
await "$lost" "^activity: Published( |$)"
await "$kept" "^activity: Merged( |$)"
await "$kept" "^serve: saved$"
stop a; stop b
hold_both_sides
never_reached_c
echo "ok: switched on, it brings its own changes and takes the other's"

echo "PASS: $(basename "$0" .sh)"
