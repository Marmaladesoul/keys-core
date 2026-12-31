#!/usr/bin/env bash
#
# Scenario: a device removes another before a re-key of the vault made
# elsewhere has reached it, and once the two meet nothing is lost.
#
# A, B and C sync one throwaway keyfile vault. A, on its own, re-keys the
# vault for all three and makes an edit. B, which hasn't heard of that, removes
# C, re-keying the vault from where it was, and makes an edit. Both moves are
# at the same epoch on different documents. When A and B meet, A follows the
# account's removal, and its own re-key is no longer the vault's: it is
# refused B's, for want of a proof, and offers it. With B's code A takes it
# up, publishes nothing until B's copy has merged, and both hold both edits,
# across fresh processes. C, back, is told it was removed, takes up neither
# re-key, and holds neither edit.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A_EDIT="Made on A after its re-key"
B_EDIT="Made on B after the removal"
REFUSED="^serve: re-key refused \(RekeyRefused \{ reason: MoveUnproven \}\)$"

three_members

as a; serve a "$A" "$VA" --rekey-vault
await a "^serve: re-keyed the vault members=3$"
await a "^serve: took up re-key doc "
await a "^serve: took part$"
await a "^fleet: indexed epoch=2 "
stop a
"$KEYHOLE" create-entry "$VA" "$A_EDIT" $(keyfile) >/dev/null
echo "ok: A re-keyed the vault on its own, and edited"

as b; serve b "$B" "$VB" --remove-device "$C" --rekey --remove-once "$WORK/remove"
await b "^serve: ready to remove a device$"
touch "$WORK/remove"
await b "^serve: removed device epoch=1$"
await b "^serve: took up re-key doc "
await b "^serve: took part$"
await b "^fleet: indexed epoch=2 "
stop b
"$KEYHOLE" create-entry "$VB" "$B_EDIT" $(keyfile) >/dev/null
echo "ok: B, not having heard of A's re-key, removed C, and edited"

as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
await a "^serve: named move epoch=1 doc="
await a "$REFUSED"
await a "^serve: re-key offered epoch=2 by=[0-9a-f]{64}$"
stop a; stop b
echo "ok: A follows the removal, and is refused B's re-key, and offers it"

as b; serve b "$B" "$VB" --device-code
await b "^serve: device code [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$"
stop b
code="$(sed -n 's/^serve: device code //p' "$WORK/b.out")"
as b; serve b "$B" "$VB"
as a; serve a "$A" "$VA" --vouch-for "$B" --vouch-code "$code"
await a "^serve: vouching for a re-key that isn't proven here$"
await a "^serve: took up re-key doc "
await a "^activity: Published( |$)"
first="$(grep -m 1 -oE "^activity: (Merged|Published)( |$)" "$WORK/a.out")"
[ "$first" = "activity: Merged " ] \
    || { echo "FAIL: a published before it had merged a copy"; dump; exit 1; }
await b "^activity: Merged( |$)"
await b "^serve: saved$"
stop a; stop b
echo "ok: with B's code, A takes B's re-key up, and merges before it publishes"

as a; serve a "$A" "$VA"; as c; serve c "$C" "$VC"
await c "^serve: removed from the account "
stop c; stop a
never c "^serve: took up re-key doc "
never c "^serve: vault changed to the re-key's keyfile$"
cmp -s "$WORK/c.keyfile" "$WORK/old.keyfile" \
    || { echo "FAIL: C, removed, changed its keyfile"; dump; exit 1; }
as c; rm -rf "${VC:?}.mirror"
listed="$("$KEYHOLE" list "$VC" $(keyfile))"
for title in "$A_EDIT" "$B_EDIT"; do
    ! grep -qF -- "$title" <<<"$listed" \
        || { echo "FAIL: C, removed, holds '$title'"; dump; exit 1; }
done
echo "ok: C, back, is told it was removed, keeps its keyfile, and holds neither edit"

for who in a b; do
    as "$who"
    on_disk "$WORK/$who.kdbx" "$A_EDIT"
    on_disk "$WORK/$who.kdbx" "$B_EDIT"
done
echo "ok: A and B both hold both edits"

echo "PASS: $(basename "$0" .sh)"
