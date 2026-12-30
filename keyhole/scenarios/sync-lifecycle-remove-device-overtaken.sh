#!/usr/bin/env bash
#
# Scenario: a device asked to remove another, moments after hearing from a
# third that re-keyed the vault, doesn't shut the third out.
#
# A, B and C sync one throwaway keyfile vault. A, on its own, re-keys the
# vault, takes that up and makes an edit. B, which has read the account as it
# was, is running when A comes back, and is asked to remove C while A's newer
# records have reached it but its next read isn't due yet. It must not re-key
# the vault from where the vault was: it reads again, finds the vault moved,
# and says so. Once it has taken A's re-key up, the same removal runs, and A
# and B are level, across fresh processes, with A's edit on both.
#
# B may read again before it is asked, and then refuses without the check that
# the read still stands. keys-sync's own test of that check
# (a_removal_waits_out_a_read_that_newer_records_have_overtaken) always
# reaches it.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long after A's launch B is asked, which falls between A's records
# arriving and B's next read.
ASK_AFTER_SECS=3
# B's last read must be long enough ago that A's first record starts one.
READ_INTERVAL_SECS=6
EDIT="Made on A after its re-key"

three_members

as a; serve a "$A" "$VA" --rekey-vault
await a "^serve: re-keyed the vault members=3$"
await a "^serve: took up re-key doc "
await a "^serve: took part$"
await a "^fleet: indexed epoch=2 "
stop a
"$KEYHOLE" create-entry "$VA" "$EDIT" $(keyfile) >/dev/null
echo "ok: A re-keyed the vault on its own"

as b; serve b "$B" "$VB" --remove-device "$C" --rekey --remove-once "$WORK/remove"
await b "^serve: ready to remove a device$"
sleep "$READ_INTERVAL_SECS"
as a; serve a "$A" "$VA"
sleep "$ASK_AFTER_SECS"
# In UTC, as the transport logs are: a failure's report places the ask
# against when A's records reached B.
echo "B asked at $(date -u +%H:%M:%S.%6N)"
touch "$WORK/remove"
await b "^serve: removed device |NotHeldByRemover"
never b "^serve: removed device "
# The refusal ends the run.
wait "$(cat "$WORK/b.pid")" || true
echo "ok: B removed nobody from the vault's old place"

as b; serve b "$B" "$VB"
await b "^serve: took up re-key doc "
await b "^serve: took part$"
await b "^activity: Merged( |$)"
stop b
as b; serve b "$B" "$VB" --remove-device "$C" --rekey
await b "^serve: removed device epoch=1$"
for who in a b; do
    await "$who" "^serve: named move epoch=1 doc="
    await "$who" "^serve: took up re-key doc "
done
never a "MoveUnproven"
stop a; stop b
echo "ok: once B had A's re-key, it removed C, and A followed"

for who in a b; do as "$who"; serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx"; done
for who in a b; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
    await "$who" "$SETTLED"
done
stop a; stop b
for who in a b; do as "$who"; on_disk "$WORK/$who.kdbx" "$EDIT"; done
echo "ok: A and B are level"

echo "PASS: $(basename "$0" .sh)"
