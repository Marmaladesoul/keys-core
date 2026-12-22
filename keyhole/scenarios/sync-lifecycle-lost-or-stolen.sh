#!/usr/bin/env bash
#
# Scenario: Lost or Stolen run by the sync service, each device in one
# process, all on the service's own node.
#
# Device A makes an account and adds B, then C, and all three sync one
# throwaway vault. A mistyped recovery code is refused before anything is
# written. Then A runs Lost or Stolen with the account's recovery
# code, keeping B: the service makes the new fleet document under a new key
# and the new identity key, writes it, carries A's word over, and writes the
# old document's sealed keys, the recovery-signed replacement and C's
# tombstone. B follows on its own read of the old document. Each names the
# move with the new identity, then, once the new document's read holds its
# enrolment signed by the new identity key, stores it and the new account
# keys (A those it kept before calling, B those sealed to it) and only then
# the move. Both end holding the same new account keys; C, removed, is
# sealed nothing to follow with.
#
# Then A and B restart on the account their directories hold: each names
# the new document as the new identity's, reads it at fleet epoch 1 with two
# devices, and an edit on A still reaches B's file.
#
# Last, B runs Lost or Stolen again without the recovery code, keeping A:
# the account keys it took up sign the replacement, and the enrolment it
# stored at take-up names it. A follows and takes up the newer keys, and
# both restart at fleet epoch 2.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM_B="$WORK/room-b"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM_B" "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"
cp "$VA" "$VC"

# Fails unless A and B hold the same account keys, other than `$1`'s.
same_new_keys() {
    local before="$1" a b
    a="$(shasum <"$A/account.keys")"
    b="$(shasum <"$B/account.keys")"
    [ "$a" = "$b" ] || { echo "FAIL: A and B hold different account keys"; exit 1; }
    [ "$a" != "$before" ] || { echo "FAIL: the account keys weren't replaced"; exit 1; }
    [ ! -e "$A/account.keys.new" ] && [ ! -e "$B/account.keys.new" ] \
        || { echo "FAIL: kept account keys left behind"; exit 1; }
}

# ── the account: A adds B, then C ────────────────────────────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
stop a
stop b

serve a "$A" "$VA" --add-device "$ROOM_C"
serve b "$B" "$VB"
serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
for who in a b c; do
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
done
await c "$SETTLED"
stop a
stop b
stop c
echo "ok: three devices in the account"

# ── a mistyped recovery code is refused, with nothing written ───────────────
printf 'not-a-recovery-code' >"$WORK/wrong-code"
docs_before="$(cat "$A/fleet.doc")"
serve a "$A" "$VA" --lost-or-stolen --keep "$B" --recovery-code "$WORK/wrong-code"
status=0
wait "$(cat "$WORK/a.pid")" || status=$?
rm -f "$WORK/a.pid"
[ "$status" -ne 0 ] && grep -q "NotTheRecoveryKey" "$WORK/a.out" \
    || { echo "FAIL: a mistyped recovery code wasn't refused:"; cat "$WORK/a.out"; exit 1; }
[ "$(cat "$A/fleet.doc")" = "$docs_before" ] \
    || { echo "FAIL: a refused replacement moved the account"; exit 1; }
echo "ok: a mistyped recovery code is refused"

# ── A runs Lost or Stolen with the recovery code, keeping B ─────────────────
keys_before="$(shasum <"$A/account.keys")"
enrolment_a="$(shasum <"$A/enrolment")"
enrolment_b="$(shasum <"$B/enrolment")"
serve a "$A" "$VA" --lost-or-stolen --keep "$B" --recovery-code "$A/recovery-code"
serve b "$B" "$VB"
serve c "$C" "$VC"
await a "^serve: lost or stolen epoch=1 with-code=true$"
await a "^serve: named move epoch=1 doc="
await b "^serve: named move epoch=1 doc="
await a "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
moved_a="$(grep -E '^serve: named move ' "$WORK/a.out" | sed 's/.* doc=//')"
moved_b="$(grep -E '^serve: named move ' "$WORK/b.out" | sed 's/.* doc=//')"
[ "$moved_a" = "$moved_b" ] \
    || { echo "FAIL: A moved to $moved_a, B to $moved_b"; dump; exit 1; }
for who in a b; do
    await "$who" "^serve: fleet epoch 1$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
stop c
never c "^serve: named move"
for who in a b; do
    [ "$(cat "$WORK/device-$who/fleet.doc")" = "$moved_a" ] \
        || { echo "FAIL: $who didn't store the new fleet document"; exit 1; }
done
same_new_keys "$keys_before"
[ "$(shasum <"$A/enrolment")" != "$enrolment_a" ] && [ "$(shasum <"$B/enrolment")" != "$enrolment_b" ] \
    || { echo "FAIL: an enrolment wasn't stored as the new identity's"; exit 1; }
echo "ok: A replaced the account's keys with the code, B followed and took them up"

# ── restart on the new identity: A edits while both are down ────────────────
"$KEYHOLE" create-entry "$VA" $(keyfile) "Added on A after the replacement" >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
for who in a b; do
    await "$who" "^serve: fleet epoch 1$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
await b "^activity: Merged( |$)"
await b "^serve: saved$"
stop a
stop b
for who in a b; do
    never "$who" "^serve: named move"
done
on_disk "$VB" "Added on A after the replacement"
echo "ok: the replacement survives a restart, and A's edit reaches B"

# ── B runs Lost or Stolen without the code, keeping A ───────────────────────
keys_before="$(shasum <"$B/account.keys")"
serve a "$A" "$VA"
serve b "$B" "$VB" --lost-or-stolen --keep "$A"
await b "^serve: lost or stolen epoch=2 with-code=false$"
await b "^serve: took up the account keys epoch=2 from=kept$"
await a "^serve: took up the account keys epoch=2 from=sealed$"
for who in a b; do
    await "$who" "^serve: fleet epoch 2$"
done
stop a
stop b
same_new_keys "$keys_before"

serve a "$A" "$VA"
serve b "$B" "$VB"
for who in a b; do
    await "$who" "^serve: fleet epoch 2$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
for who in a b; do
    never "$who" "^serve: named move"
done
echo "ok: B replaced the keys again without the code, with the enrolment it stored"

echo "PASS: sync-lifecycle-lost-or-stolen"
