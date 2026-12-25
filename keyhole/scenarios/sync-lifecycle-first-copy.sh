#!/usr/bin/env bash
#
# Scenario: a device with no copy of a vault takes the vault up from the
# newest peer's copy that opens with the vault's password and keyfile, never
# having been given either, skipping a newer copy that doesn't, and every
# skip is counted.
#
# A and B are paired. A syncs a throwaway keyfile vault and indexes it,
# then adds C, which joins the vault's document with a copy of its own
# under the same keyfile and another password, publishing it after A's: a
# copy the vault's factors don't open. Switched on, C takes its part and is
# told its password isn't the vault's. A switches the vault on for B, which
# has no copy and whose user is never asked for the password: B opens the
# keyfile and the password sealed to it.
#
# B skips C's newer copy, keeps A's as its vault file, merges A's copy
# (nothing changes), and so publishes and takes its part.
#
# Across a close and reopen (mirror gone), B's file holds A's entry and
# not C's, and opens with the vault's keyfile and password, not with what
# B's run was started with.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
C="$WORK/device-c"
ROOM_C="$WORK/room-c"
mkdir -m 700 "$ROOM_C"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
VC="$WORK/c.kdbx"
# C's password, and what B's run is started with, which isn't the vault's.
C_PASSWORD="keyhole-first-copy-c-pw"
NEVER_GIVEN="keyhole-first-copy-never-given"
KEYFILE="$WORK/a.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
cp "$WORK/a.keyfile" "$WORK/c.keyfile"
KEYFILE="$WORK/c.keyfile"
KEYHOLE_PASSWORD="$C_PASSWORD" "$KEYHOLE" create "$VC" $(keyfile) >/dev/null
KEYHOLE_PASSWORD="$C_PASSWORD" "$KEYHOLE" create-entry "$VC" "Made on C" $(keyfile) >/dev/null

# ── A syncs and indexes the vault; C joins with a copy B can't open ─────────
as a; serve a "$A" "$VA" --create "$WORK/ticket" --index-vault
await a "^serve: vault indexed$"
await a "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=1 released=0$"
stop a
as a; serve a "$A" "$VA" --add-device "$ROOM_C" --switch-on "$C"
as c; KEYHOLE_PASSWORD="$C_PASSWORD" \
    serve c "$C" "$VC" --join-account "$ROOM_C" --name Device-C --join "$WORK/ticket"
await c "^serve: account paired$"
await c "^serve: took part \(password differs\)$"
await c "publish=Current"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
echo "ok: A and C sync the vault, C's copy newer and under another password"

# ── B, never given the password, takes A's copy, skipping C's newer one ─────
[ ! -e "$WORK/b.keyfile" ] || { echo "FAIL(setup): B has a keyfile"; exit 1; }
as a; serve a "$A" "$VA" --switch-on "$B"
as b; KEYHOLE_PASSWORD="$NEVER_GIVEN" serve b "$B" "$VB" --switched-on
await a "^serve: switched on Sealed$"
await b "^serve: kept the switch-on's keyfile$"
await b "^serve: took the password sealed in the account$"
await b "^serve: took up switch-on doc "
await b "^serve: first copy taken unreachable=0 mismatched=0 key_refused=1 kdf_past_ceiling=0 unreadable=0 untried=0$"
await b "^serve: unlocked$"
await b "^activity: MergedNoChange( |$)"
await b "^serve: took part$"
await b "publish=Current"
for who in a b c; do
    await "$who" "^fleet: indexed epoch=1 ready=3 released=0$"
done
stop a
stop b
stop c
cmp -s "$WORK/a.keyfile" "$WORK/b.keyfile" \
    || { echo "FAIL: B doesn't keep the vault's keyfile"; exit 1; }
cmp -s "$A/sync.doc" "$B/sync.doc" \
    || { echo "FAIL: B syncs the vault on another document"; exit 1; }
echo "ok: B took A's copy as its first, skipping C's, and publishes"

# ── across a close and reopen ───────────────────────────────────────────────
as b; on_disk "$VB" "Made on A"
listed="$("$KEYHOLE" list "$VB" $(keyfile))"
if grep -qF "Made on C" <<<"$listed"; then
    echo "FAIL: B's file holds C's entry"; exit 1
fi
rm -rf "$VB.mirror"
if KEYHOLE_PASSWORD="$NEVER_GIVEN" "$KEYHOLE" list "$VB" $(keyfile) >/dev/null 2>&1; then
    echo "FAIL: B's file opens with a password that isn't the vault's"; exit 1
fi
echo "ok: fresh, B's file is A's copy and opens with the vault's keyfile and password"

echo "PASS: sync-lifecycle-first-copy"
