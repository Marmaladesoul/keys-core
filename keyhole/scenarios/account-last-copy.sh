#!/usr/bin/env bash
#
# Scenario: the last-copy guard, over the fleet document's holding
# statements, through real document sync.
#
# Before a device switches a vault's sync off, the guard says where each
# other device that holds the vault stands with this device's latest
# changes: up to date, behind ("hasn't got your latest changes yet") or
# still setting up (holds the copy, can't open it until Keys is next
# unlocked there), each with when it last said it was seen. Facts, not a
# verdict: if one is up to date, switching off needn't ask; otherwise the
# user decides. A member that holds nothing yet is no copy, and a vault on
# no other device is "only here".
#
# Alice's present copy is PRESENT. Every device is a member; Bob says he has
# Alice's present copy, Carol an earlier one, Dave holds the copy without
# the keyfile. Alice asks, relaunches with only her stores (memory gone,
# nothing kept from her last read) and asks again: the answer must be the
# same, from what the fleet document holds.
#
# Each case changes one thing:
#  - Bob too has only an earlier copy: nobody is up to date;
#  - only Alice and Bob are members and Bob holds nothing yet: only here
#    (Carol and Dave say they hold it, but aren't members);
#  - Bob's holding names the epoch's number but another document: no copy;
#  - Bob is removed: his word is refused and he is no copy;
#  - the vault is re-keyed to epoch 2 for Alice and Bob, and nobody has said
#    they hold it yet: only here;
#  - Bob lets the vault go (its sync switched off there): his released
#    holding holds nothing, so he is no copy;
#  - Bob lets it go, relaunches with only his stores and is switched on
#    again: his fresh holding counts, and he is up to date once more.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

guard() { run account-last-copy --case "$1"; }

# Every case ends with the same answer after the relaunch.
same_after_relaunch() {
    expect "alice: relaunched"
    expect "alice: the same after relaunching"
}

guard honest
expect "alice: copy device=bob state=up-to-date last-seen=1764000000000000"
expect "alice: copy device=carol state=behind last-seen=never"
expect "alice: copy device=dave state=still-setting-up last-seen=1764100000000000"
expect "alice: up-to-date-elsewhere=yes"
refute_re "device=alice"
refute_re "refused"
same_after_relaunch
echo "ok: up to date, behind and still setting up, with last seen"

guard none-up-to-date
expect "alice: copy device=bob state=behind last-seen=1764000000000000"
expect "alice: copy device=carol state=behind last-seen=never"
expect "alice: up-to-date-elsewhere=no"
same_after_relaunch
echo "ok: nobody up to date"

guard waiting
expect "alice: only here"
refute_re "alice: copy "
same_after_relaunch
echo "ok: a member holding nothing yet is no copy"

guard other-document
refute_re "device=bob"
expect "alice: copy device=carol state=behind last-seen=never"
expect "alice: up-to-date-elsewhere=no"
same_after_relaunch
echo "ok: a holding of another document is no copy"

guard removed
expect "alice: removed bob"
expect "alice: refused author=bob reason=removed"
refute_re "device=bob"
expect "alice: up-to-date-elsewhere=no"
same_after_relaunch
echo "ok: a removed device is no copy"

guard rekeyed
expect "alice: re-keyed the vault to epoch 2"
expect "alice: only here"
same_after_relaunch
echo "ok: after a re-key, only holdings of the new epoch count"

guard released
expect "bob: released the vault"
expect "alice: released device=bob"
refute_re "copy device=bob"
expect "alice: copy device=carol state=behind last-seen=never"
expect "alice: copy device=dave state=still-setting-up last-seen=1764100000000000"
expect "alice: up-to-date-elsewhere=no"
same_after_relaunch
echo "ok: a device that let the vault go is no copy"

guard back-on
expect "bob: released the vault"
expect "bob: relaunched"
expect "bob: holds the vault again"
refute_re "released device="
expect "alice: copy device=bob state=up-to-date last-seen=1764000000000000"
expect "alice: up-to-date-elsewhere=yes"
same_after_relaunch
echo "ok: switched on again, its fresh holding counts"

echo "PASS: account-last-copy"
