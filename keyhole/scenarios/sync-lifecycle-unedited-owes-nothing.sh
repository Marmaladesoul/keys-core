#!/usr/bin/env bash
#
# Scenario: a vault nobody edits owes its file no write, on any device, once
# it has been re-keyed and has synced.
#
# First each event alone, on one vault re-keyed from a password to a
# password and keyfile (what giving a vault its first keyfile does): the
# re-key, reading the re-keyed file back, and merging a copy of it. None may
# leave the mirror owing a write or change the file. Every event's state is
# printed before any is judged, so one run says which of them it is.
#
# Then two devices: A, whose vault has just had its first keyfile, switches
# it on for B, which takes a first copy. Both settle with nothing saved, and
# neither publishes more than its first copy. A second round, each device
# relaunched, saves and publishes nothing at all, and both files are byte for
# byte what they were.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"

# ── each event alone ────────────────────────────────────────────────────────
ONE="$WORK/one.kdbx"
"$KEYHOLE" create "$ONE" >/dev/null
"$KEYHOLE" create-entry "$ONE" "Made before the keyfile" >/dev/null
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$ONE" --new-keyfile "$WORK/one.keyfile" >/dev/null
KEYFILE="$WORK/one.keyfile"

bytes() { cksum <"$1"; }
# watermark <vault>: as the last process left it, without reading the file.
watermark() { KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" persistence-state "$1" $(keyfile) 2>/dev/null; }
# copy_of <vault> <new path>: the file and its mirror as they stand. The
# file's time is part of what the mirror recorded, so it's kept.
copy_of() { cp -p "$1" "$2"; cp -Rp "$1.mirror" "$2.mirror"; }

AFTER_REKEY="$(watermark "$ONE")"
echo "event: re-keyed:            $AFTER_REKEY"

READ="$WORK/read-back.kdbx"
copy_of "$ONE" "$READ"
touch -t 203001010000 "$READ"   # the same bytes at another time: read again
AFTER_READ="$("$KEYHOLE" persistence-state "$READ" $(keyfile) 2>"$WORK/read-back.err")"
sed 's/^/event: read back: /' "$WORK/read-back.err"
echo "event: read back:           $AFTER_READ"
READ_BYTES="$(bytes "$READ")"

MERGED="$WORK/merged.kdbx"
copy_of "$ONE" "$MERGED"
"$KEYHOLE" ingest-peer "$MERGED" "$ONE" --owner device-b $(keyfile) 2>&1 | sed 's/^/event: merged a copy: /'
echo "event: merged a copy:       $(watermark "$MERGED")"
MERGED_BYTES="$(bytes "$MERGED")"

WAS="$(bytes "$ONE")"
echo "event: file bytes: re-keyed=$WAS read-back=$READ_BYTES merged=$MERGED_BYTES"
FAILED=0
case "$AFTER_REKEY" in *dirty=false*) ;; *) echo "FAIL: the re-key left a write owed"; FAILED=1 ;; esac
case "$AFTER_READ" in *dirty=false*) ;; *) echo "FAIL: reading the file back left a write owed"; FAILED=1 ;; esac
[ "$READ_BYTES" = "$WAS" ] || { echo "FAIL: reading the file back rewrote it"; FAILED=1; }
[ "$MERGED_BYTES" = "$WAS" ] || { echo "FAIL: merging an identical copy rewrote the file"; FAILED=1; }
[ "$FAILED" = 0 ] && echo "ok: a re-key, reading it back and merging a copy of it each owe nothing"

# ── two devices ─────────────────────────────────────────────────────────────
unset KEYFILE
"$KEYHOLE" create "$VA" >/dev/null
"$KEYHOLE" create-entry "$VA" "Made on A" >/dev/null
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$VA" --new-keyfile "$WORK/a.keyfile" >/dev/null

as a; serve a "$A" "$VA" --create "$WORK/ticket" --index-vault
await a "^serve: took part$"
await_status a "$SETTLED"
stop a
as a; serve a "$A" "$VA" --switch-on "$B"
as b; serve b "$B" "$VB" --switched-on
await b "^serve: took part$"
await b "^activity: Published( |$)"
await a "^activity: Merged"
for who in a b; do
    await "$who" "^fleet: indexed epoch=1 ready=2 released=0$"
    await_status "$who" "$SETTLED"
done
stop a
stop b

# judge <round>: what each run saved and published, printed, then judged.
judge() {
    local who saved published
    for who in a b; do
        saved="$(grep -c "^serve: saved$" "$WORK/$who.out" || true)"
        published="$(grep -cE "^activity: Published( |$)" "$WORK/$who.out" || true)"
        echo "round $1: $who saved=$saved published=$published"
        grep -E "^activity: Merged" "$WORK/$who.out" | sed "s/^/round $1: $who: /" || true
        [ "$saved" = 0 ] || { echo "FAIL: round $1: $who saved a vault nobody edited"; FAILED=1; }
        [ "$published" -le "$2" ] || { echo "FAIL: round $1: $who published $published copies"; FAILED=1; }
    done
}
judge 1 1
BYTES_A="$(bytes "$VA")"
BYTES_B="$(bytes "$VB")"

as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB"
await_met a b
for who in a b; do
    await "$who" "^serve: took part$"
    await_status "$who" "$SETTLED"
done
stop a
stop b
judge 2 0
[ "$(bytes "$VA")" = "$BYTES_A" ] || { echo "FAIL: round 2 rewrote A's file"; FAILED=1; }
[ "$(bytes "$VB")" = "$BYTES_B" ] || { echo "FAIL: round 2 rewrote B's file"; FAILED=1; }
[ "$FAILED" = 0 ] || { dump; exit 1; }
echo "ok: two devices settle with nothing saved, and stay so when relaunched"

as a; on_disk "$VA" "Made on A"
as b; on_disk "$VB" "Made on A"

echo "PASS: sync-lifecycle-unedited-owes-nothing"
