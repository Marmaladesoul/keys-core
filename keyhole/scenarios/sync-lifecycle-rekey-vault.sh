#!/usr/bin/env bash
#
# Scenario: one vault is re-keyed on its own, with no device removed, and a
# member that missed one re-key takes up the next by itself.
#
# Three devices, A, B and C, each a member of one throwaway keyfile vault.
#
# A re-keys the vault for all three and is killed before taking that up: its
# copy still opens with the old keyfile, and its next run takes the re-key
# up. C changes its copy to that re-key's keyfile and is killed before it
# joins the new document. B is offline throughout. B and C each make an edit
# meanwhile. A then re-keys the vault a second time.
#
# Back together, B (on the first document with the first keyfile) and C (on
# the first document with the second keyfile) each take the second re-key up,
# and both edits reach A.
#
# Last, A re-keys the vault leaving C out. B takes it up; C is told it holds
# nothing there, gets nothing newer, and is still a device of the account.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

three_members
first_doc="$(cat "$A/sync.doc")"

# took_up <epoch> <name>...: each named run takes up the re-key to that
# epoch, on A's document and with A's keyfile.
took_up() {
    local epoch="$1" who; shift
    for who in "$@"; do
        await "$who" "^serve: took up re-key doc "
        await "$who" "^serve: took part$"
        await "$who" "^fleet: indexed epoch=$epoch "
    done
}

# together <name>...: the named devices keep one document and one keyfile,
# neither the vault's first.
together() {
    local who
    for who in "$@"; do
        cmp -s "$A/sync.doc" "$WORK/device-$who/sync.doc" \
            || { echo "FAIL: A and $who are on different documents"; exit 1; }
        cmp -s "$WORK/a.keyfile" "$WORK/$who.keyfile" \
            || { echo "FAIL: A and $who keep different keyfiles"; exit 1; }
        opens_only_with_its_keyfile "$who"
    done
    [ "$(cat "$A/sync.doc")" != "$first_doc" ] \
        || { echo "FAIL: A is on the vault's first document"; exit 1; }
}

# ── A re-keys the vault, and is killed before taking it up ──────────────────
touch "$WORK/a.lock"
as a; serve a "$A" "$VA" --rekey-vault --lock-file "$WORK/a.lock"
await a "^serve: re-keyed the vault members=3$"
stop a
never a "^serve: took up re-key"
as a; on_disk "$VA" "Made before sync"
cmp -s "$WORK/a.keyfile" "$WORK/old.keyfile" \
    || { echo "FAIL: A changed its keyfile before taking the re-key up"; exit 1; }
[ "$(cat "$A/sync.doc")" = "$first_doc" ] \
    || { echo "FAIL: A moved before taking the re-key up"; exit 1; }
echo "ok: a re-key alone changes nothing about A's own copy"

# ── A takes it up; C is killed between the keyfile and the document ─────────
as a; serve a "$A" "$VA"
as c; serve c "$C" "$VC" --unjoined
took_up 2 a
await c "^serve: re-key not joined$"
stop c
stop a
cmp -s "$WORK/a.keyfile" "$WORK/c.keyfile" \
    || { echo "FAIL: C didn't change to the first re-key's keyfile"; exit 1; }
[ "$(cat "$C/sync.doc")" = "$first_doc" ] || { echo "FAIL: C joined the new document"; exit 1; }
cp "$WORK/a.keyfile" "$WORK/middle.keyfile"
cp "$WORK/c.keyfile.previous-$first_doc" "$WORK/leftover.keyfile"
echo "ok: A took its re-key up; C holds its keyfile, on the first document"

# ── B and C edit while apart; A re-keys the vault again ─────────────────────
as b; "$KEYHOLE" create-entry "$VB" "Made on B, away" $(keyfile) >/dev/null
as c; "$KEYHOLE" create-entry "$VC" "Made on C, part-way" $(keyfile) >/dev/null
as a; serve a "$A" "$VA" --rekey-vault
await a "^serve: re-keyed the vault members=3$"
took_up 3 a
stop a
! cmp -s "$WORK/a.keyfile" "$WORK/middle.keyfile" \
    || { echo "FAIL: A kept the first re-key's keyfile"; exit 1; }
echo "ok: A re-keyed the vault twice while B was away and C was part-way"

# ── back together: both take up the second re-key, and their edits arrive ───
rm -rf "$VA.mirror" "$VB.mirror" "$VC.mirror"
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
took_up 3 b c
for who in a b c; do await "$who" "$SETTLED"; done
stop a
stop b
stop c
for who in b c; do never "$who" "re-key refused"; done
together a b c
# A may have been stopped before it merged both edits, and looks settled
# before it hears of the other's copy, so a fresh run goes on until A's file
# has them.
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
as a
await_in_file "$VA" "Made on B, away"
await_in_file "$VA" "Made on C, part-way"
for who in a b c; do await "$who" "$SETTLED"; done
stop a
stop b
stop c
as a
on_disk "$VA" "Made on B, away"
on_disk "$VA" "Made on C, part-way"
echo "ok: B and C each took up the second re-key and kept their edits"

# ── A re-keys the vault leaving C out ───────────────────────────────────────
c_doc="$(cat "$C/sync.doc")"
# As if B had been killed before it deleted the keyfile it kept aside for the
# first document: it must not take that for the one to prove this move from.
cp "$WORK/leftover.keyfile" "$WORK/b.keyfile.previous-$first_doc"
as a; serve a "$A" "$VA" --rekey-vault --leave-out "$C"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
await a "^serve: re-keyed the vault members=2$"
took_up 4 a b
await c "^serve: re-key refused \(RekeyRefused \{ reason: NotSealedHere \}\)$"
stop a
stop b
stop c
together a b
never b "re-key refused"
[ ! -e "$WORK/b.keyfile.previous-$first_doc" ] \
    || { echo "FAIL: B still keeps the first document's keyfile"; exit 1; }
[ "$(cat "$C/sync.doc")" = "$c_doc" ] || { echo "FAIL: C moved off its document"; exit 1; }
! cmp -s "$WORK/a.keyfile" "$WORK/c.keyfile" \
    || { echo "FAIL: C has the re-key's keyfile"; exit 1; }

rm -rf "$VA.mirror" "$VB.mirror" "$VC.mirror"
as b; "$KEYHOLE" create-entry "$VB" "Made without C" $(keyfile) >/dev/null
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
for who in a b; do await "$who" "$SETTLED"; done
await c "publish=MovedOn"
await c "^account: open devices=3 roster=3 problems=\[\]$"
stop a
stop b
stop c
as a; on_disk "$VA" "Made without C"
as c; rm -rf "$VC.mirror"
listed="$("$KEYHOLE" list "$VC" $(keyfile))"
if grep -qF "Made without C" <<<"$listed"; then
    echo "FAIL: C got an edit made after it was left out:"; echo "$listed"; exit 1
fi
echo "ok: C keeps the copy it had, gets nothing newer, and stays in the account"

echo "PASS: $(basename "$0" .sh)"
