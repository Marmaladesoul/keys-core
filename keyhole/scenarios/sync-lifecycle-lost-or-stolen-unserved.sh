#!/usr/bin/env bash
#
# Scenario: entries nobody serves don't keep a lost device in the account.
#
# A, B and C sync one throwaway keyfile vault. Whichever of them has its
# entries listed first in the account's fleet document is the lost device,
# and leaves entries there whose content no device can fetch: more than a
# read fetches at once, twice over. The other two list them and read on.
#
# One of those, freshly launched, runs Lost or Stolen, keeping the other,
# and it finishes. The kept device, freshly launched too, follows the
# account to its new document, though it still lists the entries in the old
# one. Across fresh processes the lost device is told it was removed, and
# follows nothing.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

UNSERVED=17

three_members

# Entries are listed by author, lowest first.
for who in a b c; do
    "$KEYHOLE" account-fleet-write-unserved "$WORK/device-$who" --count 0 \
        | sed -n "s/^author: \(.*\)/\1 $who/p"
done | sort >"$WORK/order"
read -r lost kept mine <<<"$(sed 's/.* //' "$WORK/order" | tr '\n' ' ')"

start() {
    local who="$1"; shift
    as "$who"
    serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" "$@"
}

"$KEYHOLE" account-fleet-write-unserved "$WORK/device-$lost" --count "$UNSERVED" >/dev/null
for who in "$lost" "$kept" "$mine"; do start "$who"; done
for who in "$kept" "$mine"; do await "$who" "^account: .*Incomplete"; done
stop "$lost"; stop "$kept"; stop "$mine"
echo "ok: the two others list $UNSERVED entries of the lost device's that they can't fetch"

start "$mine" --lost-or-stolen --keep "$WORK/device-$kept" \
    --recovery-code "$A/recovery-code" --rekey
start "$kept"
await "$mine" "^serve: lost or stolen epoch=1 with-code=true$"
await "$kept" "^serve: named move epoch=1 doc="
await "$kept" "^serve: took up re-key doc "
stop "$kept"; stop "$mine"
echo "ok: Lost or Stolen ran, and the kept device followed"

for who in "$lost" "$kept" "$mine"; do start "$who"; done
for who in "$kept" "$mine"; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
    await "$who" "$SETTLED"
done
await "$lost" "^serve: removed from the account successor_epoch=1$"
stop "$lost"; stop "$kept"; stop "$mine"
never "$lost" "^serve: named move"
echo "ok: the lost device is out, and the other two are level"

echo "PASS: $(basename "$0" .sh)"
