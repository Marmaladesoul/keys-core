#!/usr/bin/env bash
#
# Scenario: a vault a move writes off leaves the account's index, and a
# remaining device that still syncs it publishes nothing more to its
# document, which the removed device can read.
#
# A makes an account and adds B, then C; all three sync one throwaway
# keyfile vault, which A indexes and B and C take part in.
#
# C signs the vault the highest epoch there is with the account identity
# key alone, on a document nobody syncs it on: no re-key can go above it,
# so it can only be written off. A and B see the vault moved on.
#
# With C offline, A removes C writing the vault off. A and B name the move
# and read the new fleet document, which doesn't index the vault: each
# still syncs it, named by its id in the account, and reports it not
# indexed rather than publishing to its old document.
#
# A then asks to index the vault again under the id it keeps: that would
# sign it a first epoch on the old document and send A and B back to
# publishing there, so it is refused (the id isn't one A handed out), and
# A and B still report the vault not indexed.
#
# Across fresh processes (mirrors gone): B saves an edit and C comes back
# online on the old document. The two meet there, but B publishes nothing:
# C never gets B's edit.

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

# ── the account: A adds B, then C, all syncing the vault ─────────────────────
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
echo "ok: three devices in the account, all syncing the vault"

# ── A indexes the vault; B and C take their part ────────────────────────────
serve a "$A" "$VA" --index-vault --switch-on "$B" --switch-on "$C"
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

# ── C signs the vault the highest epoch, with the identity key alone ────────
serve a "$A" "$VA"
serve b "$B" "$VB"
serve c "$C" "$VC" --exhaust-vault-epoch
await c "^serve: moved the vault unproven epoch=18446744073709551615$"
for who in a b; do
    await "$who" "publish=MovedOn"
done
stop a
stop b
stop c
echo "ok: C moved the vault past any re-key, and A and B publish nothing"

# ── C offline, A removes C writing the vault off ────────────────────────────
old_doc="$(cat "$A/sync.doc")"
serve a "$A" "$VA" --remove-device "$C" --write-off
serve b "$B" "$VB"
await a "^serve: removed device epoch=1$"
for who in a b; do
    await "$who" "^serve: named move epoch=1 doc="
    await "$who" "publish=NotIndexed"
done
stop a
stop b
for dir in "$A" "$B"; do
    [ "$(cat "$dir/sync.doc")" = "$old_doc" ] \
        || { echo "FAIL: $dir moved off the vault's document"; exit 1; }
done
echo "ok: A wrote the vault off, and A and B report it not indexed"

# ── A asks to index the vault again: refused ────────────────────────────────
serve a "$A" "$VA" --index-vault
serve b "$B" "$VB"
await a "^serve: indexing refused \(IndexRefused \{ reason: NotHandedOut \}\)$"
for who in a b; do
    await "$who" "^fleet: unindexed$"
    await "$who" "publish=NotIndexed"
done
stop a
stop b
for who in a b; do
    never "$who" "^fleet: indexed"
done
echo "ok: indexing the written-off vault again is refused, and it stays not indexed"

# ── fresh: B's edit never reaches C on the old document ─────────────────────
rm -rf "$VB.mirror" "$VC.mirror"
"$KEYHOLE" create-entry "$VB" "Added on B after the write-off" $(keyfile) >/dev/null
serve b "$B" "$VB"
serve c "$C" "$VC"
# The two meet on the old document, and each reads its fleet: B's read
# doesn't index the vault; C's still shows its own move past any re-key.
await b "^activity: PeerUp$"
await c "^activity: PeerUp$"
await b "publish=NotIndexed"
await c "publish=MovedOn"
stop b
stop c
never b "^activity: Published$"
rm -rf "$VC.mirror"
listed="$("$KEYHOLE" list "$VC" $(keyfile))"
if grep -qF "Added on B after the write-off" <<<"$listed"; then
    echo "FAIL: C got B's edit after the write-off:"; echo "$listed"; exit 1
fi
echo "ok: B meets C on the old document but publishes nothing to it"

echo "PASS: $(basename "$0" .sh)"
