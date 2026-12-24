#!/usr/bin/env bash
#
# Scenario: a removal leaves a remaining device out of the vault's re-key,
# and switching the vault on for that device again brings it level.
#
# A, B and C sync one throwaway keyfile vault, each a member of it. With B
# and C offline, and an edit on C that nobody has yet, A removes B and
# re-keys the vault for itself alone: C stays a device of the account but is
# sealed nothing (--rekey --leave-out).
#
# Everybody back online: C follows the account, is told it holds nothing at
# the vault's new epoch, and publishes nothing more to the old document. It
# keeps its copy, its keyfile and its edits, and doesn't get A's. An edit C
# makes from then on reaches neither A nor B, which is still on the old
# document. Restarted, C is still refused.
#
# A then switches the vault on for C, named by the id C prints. C, unlocked
# once it has read that, changes its copy to the vault's keyfile, joins the
# new document and takes its part. Across fresh processes with the mirrors
# gone, both files hold every edit, those C made alone included, and open
# only with the new keyfile; edits then flow both ways. B, online
# throughout, gets nothing written after its removal.
#
# With MOVE=lost-or-stolen, A runs Lost or Stolen with the account's
# recovery code instead, keeping C, which also replaces the account's keys.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

three_members

# lacks <name> <title>...: the device's file holds none of the entries, read
# from a copy at a path of its own, which no mirror belongs to.
copies=0
lacks() {
    local who="$1" title listed copy; shift
    copies=$((copies + 1))
    copy="$WORK/copy-$copies.kdbx"
    cp "$WORK/$who.kdbx" "$copy"
    as "$who"
    listed="$("$KEYHOLE" list "$copy" $(keyfile))"
    grep -qF -- "Made before sync" <<<"$listed" \
        || { echo "FAIL: $who's copy didn't list:"; echo "$listed"; exit 1; }
    for title in "$@"; do
        ! grep -qF -- "$title" <<<"$listed" \
            || { echo "FAIL: $who got '$title':"; echo "$listed"; exit 1; }
    done
}

# holds <name> <title>...: the device's file holds every one of them, read
# with the mirror gone.
holds() {
    local who="$1" title; shift
    as "$who"
    for title in "$@"; do on_disk "$WORK/$who.kdbx" "$title"; done
}

# add <name> <title>: an entry made on the device between runs.
add() { as "$1"; "$KEYHOLE" create-entry "$WORK/$1.kdbx" "$2" $(keyfile) >/dev/null; }

everyone() {
    as a; serve a "$A" "$VA"
    as b; serve b "$B" "$VB"
    as c; serve c "$C" "$VC"
}

stop_everyone() { stop a; stop b; stop c; }

NOT_SEALED="^serve: re-key refused \(RekeyRefused \{ reason: NotSealedHere \}\)$"

# ── A removes B, leaving C out of the re-key ────────────────────────────────
add c "Made on C before the removal"
old_doc="$(cat "$A/sync.doc")"
case "${MOVE:-remove}" in
    remove)
        moving=(--remove-device "$B")
        moved="^serve: removed device epoch=1$"
        ;;
    lost-or-stolen)
        moving=(--lost-or-stolen --keep "$C" --recovery-code "$A/recovery-code")
        moved="^serve: lost or stolen epoch=1 with-code=true$"
        ;;
    *) echo "FAIL: unknown MOVE=$MOVE"; exit 1 ;;
esac
as a; serve a "$A" "$VA" "${moving[@]}" --rekey --leave-out "$C"
await a "$moved"
await a "^serve: took up re-key doc "
await a "^serve: took part$"
await a "^fleet: indexed epoch=2 ready=1 released=0$"
stop a
[ "$(cat "$A/sync.doc")" != "$old_doc" ] || { echo "FAIL: A stayed on the old document"; exit 1; }
opens_only_with_its_keyfile a
add a "Made on A after the removal"
echo "ok: A removed B and re-keyed the vault for itself alone"

# ── C follows the account, and is given nothing of the vault ────────────────
everyone
await a "$SETTLED"
await b "^serve: removed from the account successor_epoch=1$"
await c "^serve: named move epoch=1 doc="
await c "$NOT_SEALED"
await_status c "publish=MovedOn"
for who in a c; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop_everyone
never b "^serve: named move"
echo "ok: C stays in the account, and is told it holds nothing at the new epoch"

# ── C edits while left out: nobody gets it, and C gets nothing ──────────────
add c "Made on C while left out"
everyone
await a "$SETTLED"
await b "^serve: unlocked$"
await c "$NOT_SEALED"
await_status c "publish=MovedOn"
stop_everyone
never c "^status: running .* publish=Current "
for who in b c; do never "$who" "^serve: took up re-key"; done
[ "$(cat "$C/sync.doc")" = "$old_doc" ] || { echo "FAIL: C moved off its document"; exit 1; }
cmp -s "$WORK/c.keyfile" "$WORK/old.keyfile" || { echo "FAIL: C's keyfile changed"; exit 1; }
lacks a "Made on C while left out"
lacks b "Made on A after the removal" "Made on C while left out"
lacks c "Made on A after the removal"
holds c "Made on C before the removal" "Made on C while left out"
echo "ok: C keeps its copy and its edits, and neither gives nor gets anything"

# ── A switches the vault on for C, by the id C shows ────────────────────────
"$KEYHOLE" device-id "$C" >"$WORK/c.id"
touch "$WORK/c.lock"
as a; serve a "$A" "$VA" --switch-on "$WORK/c.id"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC" --lock-file "$WORK/c.lock"
await a "^serve: switched on Sealed$"
await c "^fleet: switches off=0 here=on$"
mv "$WORK/c.lock" "$WORK/c.unlocked"
await c "^serve: vault changed to the re-key's keyfile$"
await c "^serve: took up re-key doc $(cat "$A/sync.doc")$"
await c "^serve: took part$"
for who in a c; do
    await "$who" "^activity: Merged( |$)"
    await "$who" "^serve: saved$"
    await "$who" "$SETTLED"
done
stop_everyone
never c "re-key refused"
cmp -s "$WORK/a.keyfile" "$WORK/c.keyfile" \
    || { echo "FAIL: A and C keep different keyfiles"; exit 1; }
cmp -s "$A/sync.doc" "$C/sync.doc" || { echo "FAIL: A and C are on different documents"; exit 1; }
echo "ok: C took the vault up again, and is on A's document with A's keyfile"

# ── fresh: both level, nothing lost, and edits flow again ───────────────────
apart=("Made on C before the removal" "Made on A after the removal" "Made on C while left out")
for who in a c; do
    holds "$who" "${apart[@]}"
    opens_only_with_its_keyfile "$who"
done
add a "Made on A, together"
add c "Made on C, together"
everyone
for who in a c; do
    await "$who" "^fleet: indexed epoch=2 ready=2 released=0$"
    await "$who" "^activity: Merged( |$)"
    await "$who" "^serve: saved$"
    await "$who" "$SETTLED"
done
stop_everyone
for who in a c; do
    holds "$who" "${apart[@]}" "Made on A, together" "Made on C, together"
done
lacks b "Made on A after the removal" "Made on C while left out" \
    "Made on A, together" "Made on C, together"
[ "$(cat "$B/sync.doc")" = "$old_doc" ] || { echo "FAIL: B moved off the old document"; exit 1; }
echo "ok: A and C hold every edit across a reopen, and B none made since its removal"

echo "PASS: $(basename "$0" .sh)"
