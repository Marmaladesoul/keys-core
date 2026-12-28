#!/usr/bin/env bash
#
# Scenario: the account's keys are replaced twice from one document, and each
# remaining device's backup key ends on the replacement it ends on, across a
# kill at the worst moment.
#
# A, B and C sync one throwaway keyfile vault; C is the lost device. C runs
# Lost or Stolen first, without the recovery code, keeping B. B is handed that
# move, but its client doesn't get to naming it. A reads that it was left out,
# then, in a fresh process, runs Lost or Stolen with the recovery code,
# keeping B. B's waiting move gives way to A's. Both are killed there, handed
# the replacement and with nothing of it stored.
#
# Started again, each is handed A's replacement again, carries its backup key
# past it, and names A's move. Its backup key then vouches for the account's
# keys as they stand, and has the recovery code's word for them.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

start() {
    local who="$1"; shift
    as "$who"
    serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" "$@"
}

# killed <name>: the run is killed outright, with no chance to store anything.
killed() {
    local pid
    pid="$(cat "$WORK/$1.pid")"
    kill -9 "$pid"
    wait "$pid" 2>/dev/null || true
    rm -f "$WORK/$1.pid"
}

# waiting <name>: the document of the move <name>'s run said last waits.
waiting() {
    grep -E "^serve: move waits doc=" "$WORK/$1.out" | tail -n 1 | sed 's/.*doc=//'
}

three_members
for who in a b; do cp "$WORK/device-$who/backup.key" "$WORK/$who.backup-key.before"; done

# ── C replaces the keys first, without the code ─────────────────────────────
start b --hold-move
start c --lost-or-stolen --keep "$B"
await c "^serve: lost or stolen epoch=1 with-code=false$"
await c "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: move waits doc="
first="$(waiting b)"
start a
await a "^serve: removed from the account successor_epoch=1$"
stop a
stop c
echo "ok: C replaced the keys first, and B is handed its move"

# ── A replaces them with the code; both are killed before storing anything ──
start a --hold-move --lost-or-stolen --keep "$B" --recovery-code "$A/recovery-code"
await a "^serve: lost or stolen epoch=1 with-code=true$"
await a "^serve: move waits doc="
second="$(waiting a)"
[ "$second" != "$first" ] || { echo "FAIL: A moved to C's document"; exit 1; }
await b "^serve: move waits doc=$second$"
killed a
killed b
for who in a b; do
    cmp -s "$WORK/device-$who/backup.key" "$WORK/$who.backup-key.before" \
        || { echo "FAIL: $who's backup key changed before its move was taken up"; exit 1; }
done
echo "ok: B's waiting move gave way to the one the recovery code signed"

# ── started again, each carries its backup key past A's ─────────────────────
start a
start b
await a "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
for who in a b; do
    await "$who" "^serve: backup-key carried$"
    await "$who" "^serve: named move epoch=1 doc=$second$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
for who in a b; do
    never "$who" "^serve: backup-key out-of-step$"
    run backup-key-check "$WORK/device-$who"
    expect "backup-key: vouches=true replaced-by-code=true"
done
echo "ok: each device's backup key is carried past the code's replacement alone"

echo "PASS: $(basename "$0" .sh)"
