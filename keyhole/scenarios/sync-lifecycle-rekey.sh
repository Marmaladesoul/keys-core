#!/usr/bin/env bash
#
# Scenario: removing a device re-keys the vault the account indexes, and
# each remaining device takes the re-key up; the removed device is left on
# the old document with nothing new.
#
# A makes an account and adds B, then C; all three sync one throwaway
# keyfile vault, each keeping its own copy of the keyfile. A indexes the
# vault and B and C take their part, so each is a member a removal must
# re-key the vault for.
#
# With C offline, A removes C re-keying the vault (--rekey): the service
# makes the new fleet document and the vault's new document, and seals the
# vault's new epoch there (its new document's ticket and the key of a
# keyfile minted for it) to A and B. A and B name the move; each then reads
# the vault moved on, stops publishing to the old document, opens the new
# keyfile sealed to it, changes its copy of the vault to it, keeps it, takes
# up the new document and takes its part at the new epoch.
#
# Across fresh processes (mirrors gone): A and B keep the same new keyfile
# and document, their vault files open with the new keyfile and not the
# old, and an edit on B reaches A. C, back online on the old document with
# A and B running, gets nothing of it.
#
# With MOVE=lost-or-stolen, A runs Lost or Stolen with the account's
# recovery code instead, keeping B, and the move also replaces the
# account's keys; the vault's re-key and its take-up are the same.
#
# With UNPROVEN=1, before the move C signs the vault a next epoch with the
# account identity key alone, on a document nobody syncs it on and with no
# proof of the move (what whoever holds that key can write): A and B see
# the vault moved on and publish nothing. The move then re-keys the vault
# again, proving the move from the document A and B still sync it on, at
# an epoch above C's, and they take it up as before.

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
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
cp "$VA" "$VC"
# Each device keeps its own copy of the keyfile, as a client keeps it.
for who in a b c; do
    cp "$KEYFILE" "$WORK/$who.keyfile"
done
cp "$KEYFILE" "$WORK/old.keyfile"

# as <name>: what `serve` and keyhole's verbs take as that device's
# keyfile.
as() { KEYFILE="$WORK/$1.keyfile"; }

# ── the account: A adds B, then C, all syncing the vault ─────────────────────
as a; serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
as b; serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await a "^serve: roster 2$"
await b "^serve: roster 2$"
stop a
stop b
as a; serve a "$A" "$VA" --add-device "$ROOM_C"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
for who in a b c; do
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
done
await c "$SETTLED"
stop a
echo "ok: three devices in the account, all syncing the vault"

# ── A indexes the vault; B and C take their part ────────────────────────────
as a; serve a "$A" "$VA" --index-vault
await a "^serve: vault indexed$"
await b "^serve: took part$"
await c "^serve: took part$"
for who in a b c; do
    await "$who" "^fleet: indexed epoch=1 ready=3 released=0$"
done
stop a
stop b
stop c
echo "ok: the vault is indexed with three members"

# ── UNPROVEN=1: C moves the vault with the account identity key alone ───────
rekeyed_epoch=2
if [ "${UNPROVEN:-}" = 1 ]; then
    as a; serve a "$A" "$VA"
    as b; serve b "$B" "$VB"
    as c; serve c "$C" "$VC" --move-vault-unproven
    await c "^serve: moved the vault unproven epoch=2$"
    for who in a b; do
        await "$who" "publish=MovedOn"
    done
    stop a
    stop b
    stop c
    for who in a b; do
        never "$who" "^serve: took up re-key"
    done
    rekeyed_epoch=3
    echo "ok: C moved the vault where nobody syncs it, and A and B publish nothing"
fi

# ── C offline, A removes C re-keying the vault; A and B take it up ──────────
case "${MOVE:-remove}" in
    remove)
        moving=(--remove-device "$C")
        moved="^serve: removed device epoch=1$"
        ;;
    lost-or-stolen)
        moving=(--lost-or-stolen --keep "$B" --recovery-code "$A/recovery-code")
        moved="^serve: lost or stolen epoch=1 with-code=true$"
        ;;
    *) echo "FAIL: unknown MOVE=$MOVE"; exit 1 ;;
esac
old_doc="$(cat "$A/sync.doc")"
as a; serve a "$A" "$VA" "${moving[@]}" --rekey
as b; serve b "$B" "$VB"
await a "$moved"
for who in a b; do
    await "$who" "^serve: named move epoch=1 doc="
    await "$who" "publish=MovedOn"
    # Refused as moved on, or, should a read that missed entries land between
    # the keyfile and the ask, as unread: either way, no ticket.
    await "$who" "^serve: share refused \\((MovedOn|FleetUnread)\\)$"
    await "$who" "^serve: vault changed to the re-key's keyfile$"
    await "$who" "^serve: took up re-key doc "
    await "$who" "^fleet: indexed epoch=$rekeyed_epoch ready=2 released=0$"
done
stop a
stop b
# With UNPROVEN=1, a read of the old document before the move shows C's
# epoch, whose move nothing proves: that refusal, and no other.
expected_refusal=""
[ "${UNPROVEN:-}" = 1 ] \
    && expected_refusal="serve: re-key refused (RekeyRefused { reason: MoveUnproven })"
for who in a b; do
    if grep -E "re-key refused|taking up the re-key refused|shared a moved-off document" \
        "$WORK/$who.out" | grep -vxF "$expected_refusal" | grep . >/dev/null; then
        echo "FAIL: $who was refused the re-key or shared a moved-off document:"
        cat "$WORK/$who.out"; exit 1
    fi
done
new_doc="$(cat "$A/sync.doc")"
[ "$new_doc" != "$old_doc" ] || { echo "FAIL: A stayed on the old document"; exit 1; }
[ "$(cat "$B/sync.doc")" = "$new_doc" ] \
    || { echo "FAIL: A and B took up different documents"; exit 1; }
cmp -s "$WORK/a.keyfile" "$WORK/b.keyfile" \
    || { echo "FAIL: A and B keep different keyfiles"; exit 1; }
! cmp -s "$WORK/a.keyfile" "$WORK/old.keyfile" \
    || { echo "FAIL: A kept the old keyfile"; exit 1; }
echo "ok: A moved the account without C, and A and B took up the re-keyed vault"

# ── fresh: the files open with the new keyfile only ─────────────────────────
for who in a b; do
    vault="$WORK/$who.kdbx"
    as "$who"; on_disk "$vault" "Made before sync"
    rm -rf "$vault.mirror"
    if "$KEYHOLE" list "$vault" --keyfile "$WORK/old.keyfile" >/dev/null 2>&1; then
        echo "FAIL: $who's vault still opens with the old keyfile"; exit 1
    fi
done
echo "ok: both vault files open with the new keyfile, not the old"

# ── fresh: an edit on B reaches A; C, on the old document, gets none of it ──
rm -rf "$VA.mirror" "$VB.mirror" "$VC.mirror"
as b; "$KEYHOLE" create-entry "$VB" "Added on B after the re-key" $(keyfile) >/dev/null
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
as c; serve c "$C" "$VC"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
for who in a b; do
    await "$who" "^fleet: indexed epoch=$rekeyed_epoch ready=2 released=0$"
    await "$who" "$SETTLED"
done
# C's run has had as long as A's merge took, and the settle after it.
await c "^serve: unlocked$"
stop a
stop b
stop c
never c "^serve: took up re-key"
as a; on_disk "$VA" "Added on B after the re-key"
as c; rm -rf "$VC.mirror"
listed="$("$KEYHOLE" list "$VC" $(keyfile))"
if grep -qF "Added on B after the re-key" <<<"$listed"; then
    echo "FAIL: C got B's edit after the re-key:"; echo "$listed"; exit 1
fi
[ "$(cat "$C/sync.doc")" = "$old_doc" ] || { echo "FAIL: C moved off the old document"; exit 1; }
echo "ok: B's edit reaches A across a restart, and C gets nothing new"

echo "PASS: $(basename "$0" .sh)"
