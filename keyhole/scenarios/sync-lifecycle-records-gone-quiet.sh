#!/usr/bin/env bash
#
# Scenario: a device whose document store went back to before it had a
# vault's document takes the vault up again from the account, and its edits
# reach a device that has changed nothing since it took the vault up.
#
# A and B are paired, and A's stores are set aside as they are then. A makes
# the vault's document, indexes the vault and switches it on for B, which
# takes it up. So the only seal of the vault's secrets A has is its own.
#
# With both stopped, A's stores go back to what was set aside, while A's
# client still names the vault's document. A finds that document gone and
# publishes nothing. Its client drops what it kept of the vault's records,
# and A takes the vault up as one switched on for it, its password typed,
# since it had the vault before. The document comes back from B, and an
# entry made on A meanwhile reaches B.
#
# Unlike sync-lifecycle-records-gone.sh, B makes no entry: its file is still
# the copy it took the vault up from, byte for byte, so the document holds a
# copy from B only if B published one of its own.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/a.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
cp "$WORK/a.keyfile" "$WORK/b.keyfile"
cp -Rp "$A" "$WORK/a-before"

# ── A makes the vault's records; B takes them up ────────────────────────────
as a; serve a "$A" "$VA" --create "$WORK/ticket" --index-vault --switch-on "$B"
await a "^serve: switched on Sealed$"
as b; serve b "$B" "$VB" --switched-on
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
echo "ok: A made the vault's records and B took them up"

# ── A's stores go back; its client still names the document ─────────────────
as a; "$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
DOC="$(cat "$A/sync.doc")"
mkdir -m 700 "$WORK/a-late"
for kept in sync.doc sync.fleet-vault; do cp "$A/$kept" "$WORK/a-late/$kept"; done
mv "$A" "$WORK/a-after"
cp -Rp "$WORK/a-before" "$A"
cp "$WORK/a-late"/* "$A"
as b; serve b "$B" "$VB"
as a; serve a "$A" "$VA"
await a "^activity: DocMissing( |$)"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await_status a "^status: needspairing "
stop a
echo "ok: with its stores put back, A finds the vault's document gone"

# ── A drops what it kept of it, and takes the vault up again ────────────────
rm -r "$A/sync.doc" "$A/sync-state"
as a; serve a "$A" "$VA" --switched-on --typed-password-env KEYHOLE_PASSWORD
await a "^serve: took up switch-on doc $DOC$"
await a "^serve: took part$"
await a "$SETTLED"
as b; await_in_file "$VB" "Made on A"
stop a
stop b
as b; on_disk "$VB" "Made on A"
echo "ok: A took the vault up again from B, and its entry reached B"

echo "PASS: sync-lifecycle-records-gone-quiet"
