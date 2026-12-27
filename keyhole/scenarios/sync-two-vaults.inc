# Sourced after sync-common.inc: three devices in one account. A and C sync
# one throwaway keyfile vault, and B syncs one of its own. A holds the
# account's recovery code. A and C are left running.

A="$WORK/device-a"
B="$WORK/device-b"
C="$WORK/device-c"
ROOM_B="$WORK/room-b"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM_B" "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
as a
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VC"
cp "$WORK/a.keyfile" "$WORK/c.keyfile"
cp "$WORK/a.keyfile" "$WORK/old.keyfile"
as b
"$KEYHOLE" create "$VB" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VB" "Only on B" $(keyfile) >/dev/null

# ── one account: A and C share a vault, B has another ───────────────────────
as a; serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket" --index-vault
as b; serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --create "$WORK/ticket-b" --index-vault
await a "^serve: account paired$"
await b "^serve: account paired$"
await b "^serve: vault indexed$"
await b "^serve: took part$"
await a "^serve: roster 2$"
stop a
stop b
as a; serve a "$A" "$VA" --add-device "$ROOM_C" --switch-on "$C"
as b; serve b "$B" "$VB" --switch-on "$A"
as c; serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
await c "^serve: took part$"
for who in a c; do
    await "$who" "^fleet: indexed epoch=1 ready=2 released=0$"
done
echo "ok: A and C share a vault, and B has one of its own"
