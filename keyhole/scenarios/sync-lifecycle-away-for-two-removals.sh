#!/usr/bin/env bash
#
# Scenario: a device away for two removals in a row is left behind, both
# sides say so, and adding it again loses none of its changes.
#
# A, B, C and D share a vault. C is away, with a change of its own, while A
# removes B and then D. After the first, A names C as yet to follow; the
# second goes ahead at once all the same. Each device serves only the fleet
# document just before its current one, so C finds nobody serving the one it
# is on: it says A answers but no longer serves it, not that it was removed,
# which it can't know.
#
# Then what the person does: C forgets the account and A removes its old
# entry, adds it again and switches the vault on for it, and C combines the
# copy it kept. Both copies end with every change, those C made after it was
# left behind included.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

three_members
srv() { local who="$1"; shift; as "$who"; serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" "$@"; }
add() { as "$1"; "$KEYHOLE" create-entry "$WORK/$1.kdbx" "$2" $(keyfile) >/dev/null; }

# ── a fourth device ──────────────────────────────────────────────────────────
mkdir -m 700 "$WORK/room-d"
cp "$WORK/b.kdbx" "$WORK/d.kdbx"
cp "$WORK/old.keyfile" "$WORK/d.keyfile"
srv a --add-device "$WORK/room-d" --switch-on "$WORK/device-d"
srv b
srv c
srv d --join-account "$WORK/room-d" --name Device-D --join "$WORK/ticket"
await d "^serve: account paired$"
for who in a b c d; do
    await "$who" "^account: open devices=4 roster=4 problems=\[\]$"
    await "$who" "^fleet: indexed epoch=1 ready=4 released=0$"
    await "$who" "^serve: yet-to-follow=\[\] no-longer-served-by=0$"
done
for who in a b c d; do stop "$who"; done
C_ID="$("$KEYHOLE" device-id "$WORK/device-c")"
echo "ok: four devices share the vault, and nobody is behind"

# ── two removals while C is away ─────────────────────────────────────────────
add c "Made by C while away"
srv a --remove-device "$WORK/device-b" --rekey
srv d
for who in a d; do
    await "$who" "^serve: took up re-key doc "
    await "$who" "^fleet: indexed epoch=2 ready=2 "
    await "$who" "^serve: yet-to-follow=\[$C_ID\] no-longer-served-by=0$"
done
stop a
stop d
echo "ok: after the first removal, A and D name C alone as yet to follow"

srv a --remove-device "$WORK/device-d" --rekey
await a "^serve: took up re-key doc "
await a "^serve: took part$"
await a "^serve: yet-to-follow=\[$C_ID\] no-longer-served-by=0$"
stop a
add a "Made by A after both"
echo "ok: the second removal goes ahead with C still away"

# ── C comes back, and says what it can ───────────────────────────────────────
# One refusal may only be A starting up, so C waits for a minute of them,
# which the transport's re-dials (at 5, 20 and 80 s) span at the third.
SYNC_WAIT_SECS=180
srv a
srv c
await c "^serve: yet-to-follow=\[\] no-longer-served-by=1$"
stop a
stop c
never c "^serve: removed from the account"
never c "^serve: named move "
echo "ok: C says the device that answers it no longer serves the document it is on"
add c "Made by C once left behind"

# ── C is added again ─────────────────────────────────────────────────────────
printf '%s\n' "$C_ID" >"$WORK/c.id"
srv c --forget-account
await c "^serve: account forgotten$"
stop c
srv a --remove-device "$WORK/c.id" --rekey
await a "^serve: took up re-key doc "
await a "^serve: took part$"
await a "^serve: yet-to-follow=\[\] no-longer-served-by=0$"
stop a
mkdir -m 700 "$WORK/room-again"
srv a --add-device "$WORK/room-again"
as c
serve c "$WORK/device-c-again" "$WORK/c.kdbx" --join-account "$WORK/room-again" --name Device-C --switched-on
await a "^serve: account paired$"
await c "^serve: account paired$"
stop a
srv a --switch-on "$WORK/device-c-again"
await a "^serve: switched on "
await c "^serve: took up switch-on doc "
await c "^serve: took part$"
for who in c a; do
    await "$who" "^activity: Merged( |$)"
    await "$who" "^serve: saved$"
done
await_status c "publish=Current"
stop a
stop c
for who in a c; do
    # Read from the file alone, in a copy with no mirror beside it.
    cp "$WORK/$who.kdbx" "$WORK/look-$who.kdbx"
    as "$who"
    listed="$("$KEYHOLE" list "$WORK/look-$who.kdbx" $(keyfile))"
    for title in "Made before sync" "Made by C while away" "Made by A after both" "Made by C once left behind"; do
        grep -qF -- "$title" <<<"$listed" || { echo "FAIL: $who lost '$title'"; exit 1; }
    done
done
echo "ok: added again, C has every change and so does A"

echo "PASS: sync-lifecycle-away-for-two-removals"
