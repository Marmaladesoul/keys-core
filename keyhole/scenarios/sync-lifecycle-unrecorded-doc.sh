#!/usr/bin/env bash
#
# Scenario: a client killed after a verb put the vault on a document, and
# before it recorded what the verb returned, recovers on its next run.
#
# A makes an account, adds B, then C; A creates the vault's document and B
# joins it. C joins the account and the vault's document with --unrecorded:
# the run keeps no document and ends, as a client killed straight after
# `join`. C's next run asks the core which document it keeps the vault on
# (`doc_of`) before naming anything in its list, as a client does at
# launch, keeps that one and syncs.
#
# A indexes the vault; B and C take their part. With C offline, A removes C
# re-keying the vault, and B takes the re-key up with --unrecorded: its
# copy changes to the new keyfile and the core joins the new document, but
# the run keeps the old document, and ends. B's next run asks the core
# before its list, keeps the new document it names, and takes its part at
# the new epoch without taking the re-key up again.
#
# Across fresh processes (mirrors gone), A and B sync the new document
# with the same keyfile, and an edit on B reaches A.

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
for who in a b c; do
    cp "$KEYFILE" "$WORK/$who.keyfile"
done

# as <name>: what `serve` and keyhole's verbs take as that device's
# keyfile.
as() { KEYFILE="$WORK/$1.keyfile"; }

# ── A adds B, then C; C's join goes unrecorded ──────────────────────────────
as a; serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
as b; serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
await b "$SETTLED"
stop a
as a; serve a "$A" "$VA" --add-device "$ROOM_C"
as c; serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket" --unrecorded
await c "^serve: account paired$"
await c "^serve: doc not recorded$"
await c "^serve: stopped$"
stop c
[ ! -e "$C/sync.doc" ] || { echo "FAIL: C kept the document it joined"; exit 1; }
echo "ok: C joined the vault's document and kept nothing"

as c; serve c "$C" "$VC"
await c "^serve: doc recovered $(cat "$A/sync.doc")$"
for who in a b c; do
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
done
await c "$SETTLED"
stop a
[ "$(cat "$C/sync.doc")" = "$(cat "$A/sync.doc")" ] \
    || { echo "FAIL: C kept another document"; exit 1; }
echo "ok: C's next run found the document it joined and syncs it"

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

# ── C offline, A removes C re-keying the vault; B's take-up goes unrecorded ─
old_doc="$(cat "$A/sync.doc")"
as a; serve a "$A" "$VA" --remove-device "$C" --rekey
as b; serve b "$B" "$VB" --unrecorded
await a "^serve: removed device epoch=1$"
await a "^serve: took up re-key doc "
await b "^serve: vault changed to the re-key's keyfile$"
await b "^serve: doc not recorded$"
await b "^serve: stopped$"
stop b
never b "^serve: took up re-key"
[ "$(cat "$B/sync.doc")" = "$old_doc" ] \
    || { echo "FAIL: B kept the document its take-up returned"; exit 1; }
echo "ok: B took the re-key up and kept nothing"

new_doc="$(cat "$A/sync.doc")"
as b; serve b "$B" "$VB"
await b "^serve: doc recovered $new_doc$"
for who in a b; do
    await "$who" "^fleet: indexed epoch=2 ready=2 released=0$"
done
stop a
stop b
never b "took up re-key|re-key refused|taking up the re-key refused"
[ "$new_doc" != "$old_doc" ] || { echo "FAIL: A stayed on the old document"; exit 1; }
[ "$(cat "$B/sync.doc")" = "$new_doc" ] \
    || { echo "FAIL: A and B keep different documents"; exit 1; }
cmp -s "$WORK/a.keyfile" "$WORK/b.keyfile" \
    || { echo "FAIL: A and B keep different keyfiles"; exit 1; }
echo "ok: B's next run found the new document and took its part there"

# ── fresh: an edit on B reaches A ───────────────────────────────────────────
rm -rf "$VA.mirror" "$VB.mirror"
as b; "$KEYHOLE" create-entry "$VB" "Added on B after the re-key" $(keyfile) >/dev/null
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
for who in a b; do
    await "$who" "^fleet: indexed epoch=2 ready=2 released=0$"
    await "$who" "$SETTLED"
done
stop a
stop b
as a; on_disk "$VA" "Added on B after the re-key"
echo "ok: fresh, B's edit reaches A on the new document"

echo "PASS: sync-lifecycle-unrecorded-doc"
