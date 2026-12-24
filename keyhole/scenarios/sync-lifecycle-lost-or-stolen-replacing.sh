#!/usr/bin/env bash
#
# Scenario: a lost device that never stops replacing its entries doesn't stay
# in the account.
#
# A, B and C sync one throwaway keyfile vault. Whichever of them has its
# entries listed first in the account's fleet document is the lost device. It
# leaves entries there whose content no device can fetch, and then stays
# online, replacing others as fast as it can write.
#
# Of the other two, freshly launched, one runs Lost or Stolen, keeping the
# other, and it finishes; the kept device follows. All the while the lost
# device goes on. Across fresh processes it is told it was removed, and
# follows nothing.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

UNSERVED=17
REPLACED=17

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
"$KEYHOLE" account-fleet-keep-replacing "$WORK/device-$lost" --peers "$PEERS" \
    --stop-file "$WORK/replacing.stop" --count "$REPLACED" >"$WORK/replacing.out" 2>&1 &
echo $! >"$WORK/replacing.pid"
await replacing "^serve: replaced $REPLACED entries 100 times$"
echo "ok: the lost device keeps replacing $REPLACED entries"

start "$mine" --lost-or-stolen --keep "$WORK/device-$kept" \
    --recovery-code "$A/recovery-code" --rekey
start "$kept"
await "$mine" "^serve: lost or stolen epoch=1 with-code=true$"
await "$kept" "^serve: named move epoch=1 doc="
await "$kept" "^serve: took up re-key doc "
stop "$kept"; stop "$mine"
touch "$WORK/replacing.stop"
wait "$(cat "$WORK/replacing.pid")"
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
