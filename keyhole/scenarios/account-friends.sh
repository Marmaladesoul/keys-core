#!/usr/bin/env bash
#
# Scenario: the document an account shares with a verified Person, through
# the sync service, over real document sync and real pairing.
#
# Alice's Mac verifies Bob and makes the friendship on the session that
# verified him. Her phone, told nothing, finds the document from the fleet's
# link. Each account then reads the other's devices and the name its person
# goes by.
#
#  - honest: every device quits. Bob's relaunches alone and still knows
#    Alice and both her devices; he renames himself, and hers read it when
#    they are back.
#  - new-phone: Alice's phone is lost with every store. A new one joins the
#    account and reads Bob from the fleet's link alone; Bob is told of it by
#    the new phone. The Mac removes the lost one, which moves the fleet
#    document: the friendship goes along, and Bob hears of one device fewer.
#  - ended: Alice ends it. Neither of her devices lists Bob any more, and he
#    is told, over a relaunch too, until he ends it himself. The fleet
#    document then moves, and Bob stays removed: he can't be befriended
#    again as the same Person.
#  - stranger: Mallory has the document's ticket but not the friendship's
#    key. She writes garbage over every record, as more writers than one
#    read looks at, and floods the document; both accounts read on, a record
#    Bob writes afterwards still arrives, and the reads get to the end of
#    the garbage.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

friends() {
    if ! run account-friends --case "$1" 2>"$WORK/err"; then
        echo "FAIL: account-friends --case $1:"; echo "$OUT"; tail -20 "$WORK/err"; exit 1
    fi
    expect "bob: friendship joined with=Alice"
    expect "alice-mac: welcomed by=Bob"
    expect "alice-phone: friend: name=Bob devices=1 they-ended=no phase=open"
    expect "friends"
    expect "done"
}
# after <marker>: keep only the last run's output from the line <marker> on.
after() { OUT="$(sed -n "/^$1\$/,\$p" <<<"$OUT")"; }

friends honest
after "bob: relaunched"
expect "bob: friend: name=Alice devices=2 they-ended=no phase=open"
expect "bob: tended wrote-any=yes"
expect "alice-mac: friend: name=Robert devices=1 they-ended=no phase=open"
expect "alice-phone: friend: name=Robert devices=1 they-ended=no phase=open"
# Nothing about Alice changed, so an unlock writes nothing.
expect "alice-mac: tended wrote-any=no"
echo "ok: honest"

friends new-phone
after "alice-phone: lost"
expect "alice-new-phone: friend: name=Bob devices=1 they-ended=no phase=open"
expect "alice-new-phone: tended wrote-any=yes"
expect "bob: friend: name=Alice devices=3 they-ended=no phase=open"
after "alice-new-phone: took up the move"
expect "alice-mac: tended wrote-any=yes"
expect "bob: friend: name=Alice devices=2 they-ended=no phase=open"
expect "alice-mac: friend: name=Robert devices=1 they-ended=no phase=open"
expect "alice-new-phone: friend: name=Robert devices=1 they-ended=no phase=open"
echo "ok: new-phone"

friends ended
after "friends"
expect "alice-mac: ended told=yes"
expect "alice-phone: no friend"
expect "alice-phone: knows bob=no"
expect "bob: ended told=yes"
after "bob: relaunched"
expect "bob: told: name=Alice devices=2 they-ended=yes phase=open"
expect "bob: no friend"
after "alice-mac: took up the move"
expect "alice-mac: friendship refused reason=no-such-person"
expect "alice-mac: knows bob=no"
echo "ok: ended"

friends stranger
after "mallory: wrote over the document"
expect "alice-mac: friend: name=Robert devices=1 they-ended=no phase=open"
expect "alice-phone: friend: name=Robert devices=1 they-ended=no phase=open"
expect "bob: friend: name=Alice devices=2 they-ended=no phase=open"
echo "ok: stranger"

echo "PASS: account-friends"
