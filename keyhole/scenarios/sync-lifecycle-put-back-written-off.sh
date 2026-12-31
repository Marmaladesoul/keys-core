#!/usr/bin/env bash
#
# Scenario: a vault written off by Remove Device is put back, and a device
# that comes back late holding epochs signed for it before that doesn't bring
# them along.
#
# A, B and C sync one vault. B, offline from here on, re-keys it: epoch 2,
# which nobody else has seen. C, with the account identity key alone, signs it
# the highest epoch there is, so A can only remove C by writing the vault off.
# The account keeps its keys, so both epochs still carry a good signature.
#
# A puts the vault back, at its first epoch there. Then B comes back, on the
# old records with C first, so it holds both epochs, and then with A. A and B
# must both have the vault on A's document at epoch 1, whatever either brings:
# B, whose own re-key left the document A moved it from, is offered A's and
# takes it on the user's word. Across fresh processes both hold both sides'
# changes, and C has none of them.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

HIGHEST_EPOCH=18446744073709551615

leave_out() {
    start b --rekey-vault
    await b "^serve: re-keyed the vault members=3$"
    await b "^serve: took up re-key doc "
    await b "^fleet: indexed epoch=2 "
    stop b
    start a
    start c --exhaust-vault-epoch
    await c "^serve: moved the vault unproven epoch=$HIGHEST_EPOCH$"
    await a "publish=MovedOn"
    stop a
    stop c
    start a --remove-device "$C" --write-off
    await a "^serve: removed device epoch=1$"
    await a "publish=NotIndexed"
    stop a
    echo "ok: A removed C and wrote the vault off, and B knows of neither"
}
source "$(dirname "$0")/sync-put-back.inc"

edit_apart
start a --put-back
await a "^serve: put back the vault members=2$"
await a "^serve: took up re-key doc "
await a "^fleet: indexed epoch=1 "
stop a
put_back_doc="$(cat "$A/sync.doc")"
echo "ok: A puts the vault back"

start c
start b
await b "publish=MovedOn"
stop b
echo "ok: B holds both older epochs, from the records before the removal"

start a
start b
await b "^serve: named move epoch=1 doc="
await b "^serve: re-key offered epoch=1 by=$("$KEYHOLE" device-id "$A")"
# A sees that B followed, so whatever B brings to the new records is there.
await a "^serve: yet-to-follow=\[\] "
stop b
stop a
stop c
code_of a
start a
start b --vouch-for "$WORK/device-a" --vouch-code "$code"
await b "^serve: took up re-key doc "
await b "^activity: Published( |$)"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
stop a
stop b

# Fresh processes, with everything B brought already delivered.
start a
start b
for who in a b; do
    await "$who" "^fleet: indexed epoch=1 "
    await_status "$who" "$SETTLED"
    never "$who" "publish=(MovedOn|NotIndexed)"
done
stop a
stop b
[ "$(cat "$A/sync.doc")" = "$put_back_doc" ] \
    || { echo "FAIL: A left the document it put the vault back on"; exit 1; }
hold_both_sides
never_reached_c
echo "ok: the put-back stands on both, with both sides' changes, and C has none"

echo "PASS: $(basename "$0" .sh)"
