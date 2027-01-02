#!/usr/bin/env bash
#
# Scenario: the Add Device sheet a client opens on both devices, each in
# one process on the sync service's own node.
#
# The device the person acts on found the other's advertisement: it dials
# and types the code the other shows. Which device hands over follows, once
# the code has verified, from which one is set up, as each says in its
# advertisement:
#
#   1. Neither is set up: the dialler makes the account only now, while the
#      other waits for the opening, then hands over. Both end in one account
#      and the vault syncs.
#   2. The device showing the code is set up and a fresh one dials: the
#      dialler joins, speaking first with its keys, and no opening is sent.
#   3. Both are set up, in one account: each checks which device the other
#      is, and the account doesn't change.
#   4. Both are set up, in different accounts: neither takes the other's
#      word, once the code has verified.
#   5. The other device doesn't say: the dialler refuses before any code.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

KEYFILE="$WORK/vault.keyfile"

# vault <name>: a throwaway vault for device <name>.
vault() {
    "$KEYHOLE" create "$WORK/$1.kdbx" $(keyfile) >/dev/null
    echo "$WORK/$1.kdbx"
}

# room <name>: a fresh owner-only rendezvous.
room() {
    mkdir -m 700 "$WORK/$1"
    echo "$WORK/$1"
}

# ── 1. two fresh devices: the dialler makes the account after the code ─────
ROOM="$(room room-1)"
VA="$(vault a)"
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made on A" >/dev/null
cp "$VA" "$WORK/b.kdbx"
serve b "$WORK/device-b" "$WORK/b.kdbx" --fresh Device-B --sheet "$ROOM" --join "$WORK/ticket-1"
serve a "$WORK/device-a" "$VA" --fresh Device-A --sheet "$ROOM" --dials --create "$WORK/ticket-1"
await b "^new: advertising$"
await a "^sheet: found set-up=no kind=android-phone$"
await a "^trusted: verified kind=device$"
await a "^serve: account created$"
await a "^trusted: sent opening$"
await b "^new: opened opening$"
await b "^new: joined fleet$"
await a "^trusted: wrote enrolment$"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
await b "^activity: Merged(NoChange)?( |$)"
stop a
stop b
# The account is made only once the code has verified.
awk '/^trusted: verified kind=device$/ { v = 1 } /^serve: account created$/ { exit !v }' \
    "$WORK/a.out" || { echo "FAIL: A made the account before the code verified"; dump; exit 1; }
never b "^serve: account created$"
code="$(cat "$ROOM/code")"
[ -n "$code" ] || { echo "FAIL: no code was shown"; exit 1; }
for who in a b; do
    never "$who" "$code"
done
echo "ok: two fresh devices, the dialler made the account after the code"

# ── 2. a fresh device dials the set-up one, which shows the code ───────────
ROOM="$(room room-2)"
serve c "$WORK/device-c" "$(vault c)" --new-account Device-C --sheet "$ROOM" --create "$WORK/ticket-2"
serve d "$WORK/device-d" "$(vault d)" --fresh Device-D --sheet "$ROOM" --dials --join "$WORK/ticket-2"
await c "^serve: account created$"
await d "^sheet: found set-up=yes kind=mac-mini$"
await c "^trusted: called$"
await d "^new: verified kind=device$"
await d "^new: sent device-keys$"
await c "^trusted: opened device-keys$"
await d "^new: joined fleet$"
await c "^serve: account paired$"
await d "^serve: account paired$"
# It joins the vault's document after that, which needs C.
await d "^serve: doc "
stop c
stop d
never c "^trusted: sent opening$"
never d "^new: opened opening$"
never d "^serve: account created$"
echo "ok: a fresh dialler joined the set-up device showing the code"

# ── 3. two devices of one account check each other ─────────────────────────
ROOM="$(room room-3)"
serve a "$WORK/device-a" "$VA" --sheet "$ROOM"
serve b "$WORK/device-b" "$WORK/b.kdbx" --sheet "$ROOM" --dials
await a "^trusted: checked device=$("$KEYHOLE" device-id "$WORK/device-b")$"
await b "^trusted: checked device=$("$KEYHOLE" device-id "$WORK/device-a")$"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
stop a
stop b
never a "wrote enrolment"
never b "wrote enrolment"
echo "ok: two set-up devices of one account checked each other"

# ── 4. two devices of different accounts ───────────────────────────────────
ROOM="$(room room-4)"
serve e "$WORK/device-e" "$(vault e)" --new-account Device-E --sheet "$ROOM" --create "$WORK/ticket-3"
await e "^trusted: advertising$"
serve f "$WORK/device-f" "$(vault f)" --new-account Device-F --sheet "$ROOM" --dials --create "$WORK/ticket-4"
await f "^trusted: refused another-account$"
await e "^trusted: turned away$"
await f "^serve: ticket written$"
stop f
stop e
for who in e f; do
    never "$who" "checked device"
    never "$who" "wrote enrolment"
done
echo "ok: two set-up devices of different accounts refused each other"

# ── 5. refused before any code ─────────────────────────────────────────────
# An advertisement from before the set-up claim: E's, without it.
OLD_ROOM="$(room room-5)"
grep -v "^setup " "$ROOM/advert" >"$OLD_ROOM/advert"
serve g "$WORK/device-g" "$(vault g)" --fresh Device-G --sheet "$OLD_ROOM" --dials --create "$WORK/ticket-5"
await g "^sheet: found set-up=unstated kind=mac-mini$"
await g "^sheet: refused needs-newer-keys$"
await g "^serve: ticket written$"
stop g
never g "verified"
echo "ok: a device that doesn't say whether it is set up, refused before a code"

echo "PASS: sync-lifecycle-sheet"
