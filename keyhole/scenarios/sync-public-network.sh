#!/usr/bin/env bash
#
# Scenario: `sync-serve --public-network` binds a client's node on the
# public network instead of loopback, so a run's other devices can be on
# other machines; and `keyhole device-id` prints the id a flag naming
# another device takes in a file, for a device whose directory is
# elsewhere.
#
# Always (no network needed): `device-id` prints a device's id, and the
# command line refuses `--public-network` beside
# `--peers` or `--never-fetch-from` (a loopback-only test hook), and a run
# with neither `--peers` nor `--public-network`.
#
# With KEYHOLE_PUBLIC_NETWORK=1 (it reaches the transport's public relays,
# so it is left out of CI): device A makes an account and adds device B,
# each run on the public network, the pairing dialling B's link (what its
# QR code and Copy Link carry) rather than its loopback advertisement; A
# creates the vault's document and B joins it, and an entry B makes
# reaches A's file.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room-public"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"

# ── the command line ────────────────────────────────────────────────────────
expect_usage_error() {
    local what="$1"; shift
    if "$KEYHOLE" sync-serve "$WORK/unused" --vault "$VA" --stop-file "$WORK/unused.stop" \
        "$@" >"$WORK/usage.out" 2>&1; then
        echo "FAIL: sync-serve took $what"; cat "$WORK/usage.out"; exit 1
    fi
    grep -q "error:" "$WORK/usage.out" \
        || { echo "FAIL: $what wasn't refused as usage:"; cat "$WORK/usage.out"; exit 1; }
}
expect_usage_error "--public-network beside --peers" --public-network --peers "$PEERS"
expect_usage_error "--public-network beside --never-fetch-from" \
    --public-network --never-fetch-from "$WORK/unused"
expect_usage_error "neither --peers nor --public-network"
[ ! -e "$WORK/unused" ] || { echo "FAIL: a refused run made its device"; exit 1; }
echo "ok: the command line takes one network, and the public one without loopback hooks"

# ── device-id: the id the device's enrolment names ──────────────────────────
pair_devices
id_a="$("$KEYHOLE" device-id "$A")"
[[ "$id_a" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: device-id printed '$id_a'"; exit 1; }
[ "$("$KEYHOLE" device-id "$B")" != "$id_a" ] \
    || { echo "FAIL: two devices printed one id"; exit 1; }
rm -rf "$A" "$B"
# That the fleet knows the device by this id is shown where a run names a
# device by it: sync-lifecycle-switch-intent.sh switches B off by an id file.
echo "ok: device-id prints each device's id"

if [ "${KEYHOLE_PUBLIC_NETWORK:-}" != 1 ]; then
    echo "ok: the public-network run is left out (set KEYHOLE_PUBLIC_NETWORK=1 to run it)"
    echo "PASS: $(basename "$0" .sh)"
    exit 0
fi

# serve_public <name> <device dir> <vault> [sync-serve flags...]: `serve`,
# on the public network.
serve_public() {
    local name="$1" dir="$2" vault="$3"; shift 3
    rm -f "$WORK/$name.stop" "$WORK/$name.out" "$WORK/$name.diag"
    "$KEYHOLE" sync-serve "$dir" --vault "$vault" --public-network \
        --stop-file "$WORK/$name.stop" --diagnostic-log "$WORK/$name.diag" \
        $(keyfile) "$@" >"$WORK/$name.out" 2>&1 &
    echo $! >"$WORK/$name.pid"
}
# Relays and address lookup take longer than loopback.
SYNC_WAIT_SECS=180

# ── A adds B, both on the public network, B dialled by its link ─────────────
serve_public a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket"
serve_public b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^trusted: found set-up=no kind="
[ -s "$ROOM/link" ] || { echo "FAIL: B left no link"; dump; exit 1; }
link_out="$("$KEYHOLE" pair-link "$(cat "$ROOM/link")")"
grep -qxF "link: device" <<<"$link_out" || { echo "FAIL: B's link:"; echo "$link_out"; exit 1; }
grep -qE "^relay: https://" <<<"$link_out" \
    || { echo "FAIL: B's link names no relay:"; echo "$link_out"; exit 1; }
await a "^serve: account paired$"
await b "^serve: account paired$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
echo "ok: A added B over the public network, by B's link, and both sync the vault"

# ── an entry B makes reaches A ──────────────────────────────────────────────
"$KEYHOLE" create-entry "$VB" $(keyfile) "Made on B" >/dev/null
serve_public a "$A" "$VA"
serve_public b "$B" "$VB"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
stop b
stop a
on_disk "$VA" "Made on B"
echo "ok: B's entry reached A's file over the public network"

echo "PASS: $(basename "$0" .sh)"
