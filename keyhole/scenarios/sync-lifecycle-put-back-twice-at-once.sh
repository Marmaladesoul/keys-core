#!/usr/bin/env bash
#
# Scenario: two devices put the same left-out vault back while apart, and
# nobody's changes are lost.
#
# A and B hold a vault the account left out. Both go on editing it, and each
# user, out of reach of the other device, says yes to syncing it again. The
# account keeps one. The device that made the other is refused it, for want
# of a proof, and offers it; with the code of the device that made it, it
# takes it up, and publishes nothing until the other's copy has merged. Then
# both hold both sides' changes, across fresh processes.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"
source "$(dirname "$0")/sync-put-back.inc"

edit_apart
for who in a b; do
    start "$who" --put-back
    await "$who" "^serve: put back the vault members=2$"
    await "$who" "^serve: took up re-key doc "
    await "$who" "^fleet: indexed epoch=1 "
    stop "$who"
done
start a; start b
refused="^serve: re-key refused \(RekeyRefused \{ reason: MoveUnproven \}\)$"
await_any "$refused" a b
if grep -qE -- "$refused" "$WORK/a.out"; then lost=a kept=b; else lost=b kept=a; fi
await "$lost" "^serve: re-key offered epoch=1 by=[0-9a-f]{64}$"
stop a; stop b
echo "ok: one stands, and the device that made the other is refused it, and offers it"

code_of "$kept"
start "$kept"
start "$lost" --vouch-for "$WORK/device-$kept" --vouch-code "$code"
await "$lost" "^serve: vouching for a re-key that isn't proven here$"
await "$lost" "^serve: took up re-key doc "
await "$lost" "^activity: Published( |$)"
first="$(grep -m 1 -oE "^activity: (Merged|Published)( |$)" "$WORK/$lost.out")"
[ "$first" = "activity: Merged " ] \
    || { echo "FAIL: $lost published before it had merged a copy"; dump; exit 1; }
await "$kept" "^activity: Merged( |$)"
await "$kept" "^serve: saved$"
stop a; stop b
hold_both_sides
never_reached_c
echo "ok: both hold both sides' changes, and what either deleted is gone"

echo "PASS: $(basename "$0" .sh)"
