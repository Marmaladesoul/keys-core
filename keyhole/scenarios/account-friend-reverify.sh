#!/usr/bin/env bash
#
# Scenario: whom an account's People are verified by, as its own devices come
# and go, through the sync service, over real document sync and real pairing.
#
# Alice's account has a Mac, a phone and, in some cases, an iPad; Bob and the
# others have accounts of their own. A verification counts while the device
# that made it is in the account, and a Person's id is made from their keys.
#
#  - removed-verifier: the phone verified Bob, the Mac Carol. The Mac removes
#    the phone: Carol stays, and Bob is to be verified again, under the name
#    he had. The Mac verifies him: he is the same Person, and the friendship
#    goes on in the document it had.
#  - new-device: the phone made the friendship with Bob, and the Mac removes
#    it. An iPad added after is the first to verify him again. It makes no
#    second friendship, and has the first once the Mac has been unlocked.
#  - two-verifiers: both have verified Bob, so he stays when the phone goes,
#    and so does the friendship the phone made.
#  - asleep: the iPad verified Bob and is off while the Mac removes the phone.
#    He stays, before the iPad is next on and after.
#  - lost: the phone verified Carol, the Mac Bob. Lost or Stolen, keeping the
#    iPad, names Carol before it starts. Bob stays on both; Carol is gone.
#    Bob knows the old keys, so befriending him says to start over.
#  - late-word: the phone was removed while it was off, and verifies Dave
#    before it hears. The iPad reads that, then hears of the removal: neither
#    it nor the Mac has Dave.
#  - new-account: Bob starts again with a new account. The Mac won't pin its
#    keys as his. Alice ends the old friendship, and the new Bob is another
#    Person.
#  - changed-keys: the phone writes its word on someone else in the place of
#    its word on Bob. Neither the Mac nor an iPad added after reads that, and
#    Bob stays as the Mac verified him.
#  - remade: the iPad has verified Bob too, and is off while he and Alice end
#    the friendship and verify each other again. He is another Person, in a
#    new document. The account moves, and the iPad brings the old one back to
#    nobody.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

reverify() {
    if ! run account-friend-reverify --case "$1" 2>"$WORK/err"; then
        echo "FAIL: account-friend-reverify --case $1:"; echo "$OUT"; tail -20 "$WORK/err"; exit 1
    fi
    expect "done"
}
# after <marker>: keep only the last run's output from the line <marker> on.
after() { OUT="$(sed -n "/^$1\$/,\$p" <<<"$OUT")"; }

reverify removed-verifier
after "alice-mac: removed alice-phone"
expect "alice-mac: reads bob verify-again name=Bob verified-by=alice-phone"
expect "alice-mac: reads carol connected name=Carol verified-by=alice-mac"
expect "alice-mac: the same person"
expect "alice-mac: reads bob connected name=Bob verified-by=alice-mac"
expect "alice-mac: friend: name=Bob devices=1 they-ended=no phase=open"
echo "ok: removed-verifier"

reverify new-device
after "alice-mac: removed alice-phone"
expect "alice-ipad: friendship refused reason=on-another-device"
expect "alice-mac: friend: name=Bob devices=1 they-ended=no phase=open"
expect "alice-ipad: friend: name=Bob devices=1 they-ended=no phase=open"
echo "ok: new-device"

reverify two-verifiers
after "alice-mac: removed alice-phone"
expect "alice-mac: reads bob connected name=Bob verified-by=alice-mac"
expect "alice-mac: friend: name=Bob devices=1 they-ended=no phase=open"
refute_re "verify-again"
echo "ok: two-verifiers"

reverify asleep
after "alice-mac: removed alice-phone"
expect "alice-mac: reads bob connected name=Bob verified-by=alice-ipad"
after "alice-ipad: took up the move"
expect "alice-ipad: reads bob connected name=Bob verified-by=alice-ipad"
echo "ok: asleep"

reverify lost
expect "serve: would leave out person=Carol"
refute_re "would leave out person=Bob"
for who in alice-mac alice-ipad; do
    expect "$who: reads bob connected name=Bob verified-by=alice-mac"
    expect "$who: reads carol gone"
done
expect "alice-mac: friendship refused reason=verify-again"
echo "ok: lost"

reverify late-word
expect "alice-ipad: reads dave connected name=Dave verified-by=alice-phone"
after "alice-ipad: took up the move"
expect "alice-mac: reads dave gone"
expect "alice-ipad: reads dave gone"
echo "ok: late-word"

reverify new-account
expect "alice-mac: pin refused reason=not-that-person"
after "alice-mac: relaunched"
for who in alice-mac alice-phone; do
    expect "$who: reads bob-anew connected name=Bob verified-by=alice-mac"
    expect "$who: reads bob gone"
done
echo "ok: new-account"

reverify changed-keys
after "alice-phone: wrote its word on another as its word on bob"
for who in alice-mac alice-ipad; do
    expect "$who: refused reason=not-sealed"
    expect "$who: reads bob connected name=Bob verified-by=alice-mac"
done
echo "ok: changed-keys"

reverify remade
expect "alice-mac: another person in another document"
after "alice-ipad: took up the move"
for who in alice-mac alice-ipad; do
    expect "$who: reads bob-anew connected name=Bob verified-by=alice-mac"
    expect "$who: reads bob gone"
    expect "$who: friend: name=Bob devices=1 they-ended=no phase=open"
done
echo "ok: remade"

echo "PASS: account-friend-reverify"
