#!/usr/bin/env bash
#
# Scenario: two devices re-key one vault, each before it hears of the
# other's re-key. The account keeps one of the two; the device that made the
# other can't follow, publishes nothing, and loses none of its copy.
#
# A and B are members of one throwaway keyfile vault, with C a third. Apart,
# A re-keys the vault and takes that up, and B does the same, each then
# making an edit. Once they meet, every device reads the same re-key. The
# device that made it carries on. The other refuses it (its move isn't
# proven from the document that device is on now) and keeps its own copy and
# edit off the vault's document. C, away until they have met, takes up the
# one the account kept.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

three_members

# ── apart, A and B each re-key the vault ────────────────────────────────────
for who in a b; do
    device="$WORK/device-$who"
    vault="$WORK/$who.kdbx"
    as "$who"; serve "$who" "$device" "$vault" --rekey-vault
    await "$who" "^serve: re-keyed the vault members=3$"
    await "$who" "^serve: took up re-key doc "
    await "$who" "^serve: took part$"
    await "$who" "^fleet: indexed epoch=2 "
    stop "$who"
    "$KEYHOLE" create-entry "$vault" "Made on $who after its re-key" $(keyfile) >/dev/null
done
a_doc="$(cat "$A/sync.doc")"
b_doc="$(cat "$B/sync.doc")"
[ "$a_doc" != "$b_doc" ] || { echo "FAIL: both re-keys made one document"; exit 1; }
echo "ok: A and B re-keyed the vault apart, onto two documents"

# ── they meet: one re-key stands, and C takes it up ─────────────────────────
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
refused="^serve: re-key refused \(RekeyRefused \{ reason: MoveUnproven \}\)$"
await_any "$refused" a b
if grep -qE -- "$refused" "$WORK/a.out"; then
    lost=a kept=b kept_doc="$b_doc" lost_doc="$a_doc"
else
    lost=b kept=a kept_doc="$a_doc" lost_doc="$b_doc"
fi
# This run's first publish by the one kept is of its edit, made since its last.
await "$kept" "^activity: Published( |$)"
as c; serve c "$C" "$VC"
await c "^serve: took up re-key doc "
# A device that takes up the re-key the account didn't keep is refused the
# other from then on, so it gets nothing more: say so, not that a wait ran out.
if ! grep -qxF "serve: took up re-key doc $kept_doc" "$WORK/c.out"; then
    echo "FAIL: C is stranded: it took up $lost's re-key, and the account kept $kept's"
    dump; exit 1
fi
await c "^serve: took part$"
# That edit merged and on C's disk. C's status can't say so: it was settled on
# the old document before it took up the re-key, and `await` takes any line of
# the run.
await c "^activity: Merged( |$)"
await c "^serve: saved$"
await "$lost" "publish=MovedOn"
stop a
stop b
stop c
never "$kept" "$refused"
never "$kept" "publish=MovedOn"
if grep -qE -- "$refused" "$WORK/c.out"; then
    echo "FAIL: C is stranded: it was refused the re-key the account kept"; dump; exit 1
fi
[ "$(cat "$WORK/device-$kept/sync.doc")" = "$kept_doc" ] \
    || { echo "FAIL: $kept left the document it made"; exit 1; }
[ "$(cat "$WORK/device-$lost/sync.doc")" = "$lost_doc" ] \
    || { echo "FAIL: $lost moved onto a document it can't prove the move to"; exit 1; }
[ "$(cat "$C/sync.doc")" = "$kept_doc" ] || { echo "FAIL: C isn't on $kept's document"; exit 1; }
cmp -s "$WORK/c.keyfile" "$WORK/$kept.keyfile" \
    || { echo "FAIL: C and $kept keep different keyfiles"; exit 1; }
echo "ok: the account kept $kept's re-key; $lost refused it and C took it up"

# ── across restarts: $lost's edit is still its own, and reached nobody ──────
as "$lost"; on_disk "$WORK/$lost.kdbx" "Made on $lost after its re-key"
as c; on_disk "$VC" "Made on $kept after its re-key"
for who in "$kept" c; do
    as "$who"; rm -rf "$WORK/$who.kdbx.mirror"
    listed="$("$KEYHOLE" list "$WORK/$who.kdbx" $(keyfile))"
    if grep -qF "Made on $lost after its re-key" <<<"$listed"; then
        echo "FAIL: $who got $lost's edit off a document the account doesn't name:"
        echo "$listed"; exit 1
    fi
done
echo "ok: $lost keeps its copy and its edit, and publishes neither"

echo "PASS: $(basename "$0" .sh)"
