#!/usr/bin/env bash
#
# Scenario: the account's People index in its fleet document, over real
# document sync and real pairing.
#
# Alice's Mac issues an invite to Bob and records it in the fleet document
# with her name for him; her phone reads him as invited. The Mac relaunches
# with its stores: its node answers no knock until it has read the fleet and
# handed its invites to the invite book. Bob knocks; the Mac records who
# opened it, and the phone reads him as awaiting verification, with where to
# dial. The Mac relaunches again having lost every store, rejoins the fleet
# from the phone, and gets the invite back from the account's data alone,
# opener included: Bob's knock is answered, Mallory's isn't. The phone, which
# never issued the invite, verifies Bob and pins the keys the session
# verified; the Mac reads him as connected and retires its invite, so the
# next knock finds nothing outstanding and its next launch restores nothing.
#
# The other cases:
#  - cancelled: the phone retires Bob before he opens the invite; the Mac
#    retires the invite, Bob's knock finds nothing, and the invite written
#    again brings nobody back;
#  - inbound: Bob invites Alice; her phone records the invite and the knock's
#    answer, her Mac reads it as "they invited", and the phone pins Bob from
#    the session Bob's device called it on, once Bob's device has sent on it
#    (a pin from a verification that ended before that is refused);
#  - forged: a name under the Mac's author signed by a key that is no
#    device's, a pin signed by another account, and the phone's record of the
#    Mac's invite as its own are each refused, and Bob stays as he was;
#  - removed: the account removes the Mac, the invite's only issuer, and Bob
#    goes with it;
#  - race: the phone retires Bob while the Mac verifies and pins him: the pin
#    stands on both devices.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

people() { run account-people --case "$1"; }

# before <marker>: the last run's output up to the line <marker>.
before() { sed -n "1,/^$1\$/p" <<<"$OUT"; }
# after <marker>: the last run's output from the line <marker> on.
after() { sed -n "/^$1\$/,\$p" <<<"$OUT"; }

# has <text> <line>: the text has this exact line.
has() {
    grep -qxF -- "$2" <<<"$1" || { echo "FAIL: missing line '$2' in:"; echo "$1"; exit 1; }
}

people honest
expect "alice-phone: person bob name=Bob from work state=invited"
# Before the Mac's client opens the invite book, its node answers nothing.
first_relaunch="$(after "alice-mac: relaunched" | sed -n '1,/^alice-mac: invite book open /p')"
has "$first_relaunch" "bob: knock unanswered"
has "$first_relaunch" "alice-mac: invite book open restored=1 left-out=0"
grep -qE "^alice-mac: records opening invite=[0-9a-f]+ opened-by=bob$" <<<"$OUT" \
    || { echo "FAIL: the Mac never recorded Bob's opening:"; echo "$OUT"; exit 1; }
expect "alice-phone: person bob name=Bob from work state=awaiting-verification"
expect "alice-phone: dials opener=bob"
# Everything the wiped Mac knows comes back from the fleet.
wiped="$(after "alice-mac: relaunched with every store wiped")"
has "$wiped" "alice-mac: person bob name=Bob from work state=awaiting-verification"
has "$wiped" "alice-mac: invite book open restored=1 left-out=0"
grep -qE "^alice-mac: book invite=[0-9a-f]+ opened-by=bob$" <<<"$wiped" \
    || { echo "FAIL: the wiped Mac's book lost the opener:"; echo "$OUT"; exit 1; }
has "$wiped" "bob: knock opened"
has "$wiped" "mallory: knock not-outstanding"
has "$wiped" "alice-phone: pins person=bob"
has "$wiped" "alice-mac: person bob name=Bob from work state=connected"
has "$wiped" "alice-mac: pin person=bob identity=bob verified-by=alice-phone"
grep -qE "^alice-mac: retired invite=[0-9a-f]+ was-outstanding=yes$" <<<"$wiped" \
    || { echo "FAIL: the Mac never retired its spent invite:"; echo "$OUT"; exit 1; }
spent="$(sed -n '/^alice-mac: retired invite=[0-9a-f]* was-outstanding=yes$/,$p' <<<"$OUT")"
has "$spent" "bob: knock not-outstanding"
# The launch after that restores nothing.
last_launch="$(awk '/^alice-mac: relaunched$/ { tail = "" } { tail = tail $0 "\n" } END { printf "%s", tail }' <<<"$OUT")"
has "$last_launch" "alice-mac: invite book open restored=0 left-out=0"
# Its author went with its store: what the wiped Mac writes doesn't count.
has "$wiped" "alice-phone: refused author=unknown reason=unbound"
refute_re "name=Bobby|link-ok=no"
refute_re "refused author=alice"
expect "result: done"

people cancelled
expect "alice-phone: retires person=bob"
expect "alice-mac: people 0"
grep -qE "^alice-mac: retired invite=[0-9a-f]+ was-outstanding=yes$" <<<"$OUT" \
    || { echo "FAIL: the Mac never retired the cancelled invite:"; echo "$OUT"; exit 1; }
expect "bob: knock not-outstanding"
after_retire="$(after "alice-phone: retires person=bob")"
if grep -q "state=" <<<"$after_retire"; then
    echo "FAIL: a retired Person came back:"; echo "$OUT"; exit 1
fi
expect "alice-mac: invite book open restored=0 left-out=0"
refute_re "refused"

people inbound
expect "alice-phone: knock opened"
expect "alice-mac: person bob name=- state=they-invited"
expect 'alice-mac: received person=bob by=alice-phone knock=opened inviter=bob inviter-name="Bob"'
# The phone displayed the code: it can't pin until Bob's device has sent on
# the session, which is what tells it Bob has the pairing too.
expect "alice-phone: pin refused reason=pairing-not-confirmed"
confirmed="$(after "session: type-to-display ok")"
has "$confirmed" "alice-phone: pins person=bob"
for who in alice-mac alice-phone; do
    expect "$who: person bob name=- state=connected"
    expect "$who: pin person=bob identity=bob verified-by=alice-phone"
done
refute_re "refused author="

# A name signed by a key that is no device's: no enrolment gives its key,
# so it is undecided; a pin another account signed; an invite naming the
# wrong endpoint.
people forged
expect "alice-mac: refused author=alice-mac reason=unknown-signer"
expect "alice-mac: refused author=alice-phone reason=not-signed-by-account"
expect "alice-mac: refused author=alice-phone reason=foreign-invite"
forged="$(after "alice-phone: status verified")"
has "$forged" "alice-mac: person bob name=Bob from work state=awaiting-verification"
has "$forged" "alice-mac: people 1"
refute_re "name=Mallory|state=connected"

people removed
expect "alice-phone: refused author=alice-mac reason=removed"
removed="$(after "alice-phone: people 1")"
has "$removed" "alice-phone: people 0"

people race
expect "alice-phone: retires person=bob"
expect "alice-mac: pins person=bob"
for who in alice-mac alice-phone; do
    expect "$who: person bob name=Bob from work state=connected"
    expect "$who: pin person=bob identity=bob verified-by=alice-mac"
done
refute_re "refused"

echo "PASS: an invite's state reaches the account's other device and survives a relaunch, with every store wiped too, before the invite book answers a knock; a Person verified on another device is connected everywhere and its invite retired; a cancel is final; an inbound invite reads as they-invited; a name, pin or invite without the account key or the device's own word doesn't count; a removed issuer's invites go with it; a pin outranks a concurrent cancel"
