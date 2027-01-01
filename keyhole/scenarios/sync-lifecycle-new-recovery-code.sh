#!/usr/bin/env bash
#
# Scenario: the sync service changes the account's recovery code, with the
# old code, and every other device follows by itself.
#
# A, B and C sync one throwaway keyfile vault. A makes a new code, writes it
# down and types it back, then gets the old one wrong: refused, with nothing
# moved. Asked again with the right one, A carries on with the same new code,
# read back from where it was written, and the account moves under it, keeping
# B and C and re-keying the vault. C is off. B is handed the move without a
# question. A and B are killed there, with nothing of it stored.
#
# Started again, each is handed it again, stores the new code's backup key,
# names the move with the new recovery key and takes up the new account keys
# and the vault's re-key. C, started only then, does the same. An edit then
# crosses between them.
#
# The old code is nobody's from then on: Lost or Stolen with it is refused.
# The new one runs it, and the backup keys that started again under it are
# carried past.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

NEW_CODE="$WORK/new-code"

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

# refused <name> <reason>: the run ends by itself, refused for <reason>.
refused() {
    local status=0
    wait "$(cat "$WORK/$1.pid")" || status=$?
    rm -f "$WORK/$1.pid"
    [ "$status" -ne 0 ] && grep -q "$2" "$WORK/$1.out" \
        || { echo "FAIL: $1 wasn't refused for $2:"; cat "$WORK/$1.out"; exit 1; }
}

# same_account_keys <name>...: each holds A's account keys.
same_account_keys() {
    local who
    for who in "$@"; do
        cmp -s "$A/account.keys" "$WORK/device-$who/account.keys" \
            || { echo "FAIL: $who holds other account keys than A's"; exit 1; }
    done
}

three_members
for who in a b c; do cp "$WORK/device-$who/backup.key" "$WORK/$who.backup-key.before"; done
cp "$A/account.keys" "$WORK/account.keys.before"
fleet_before="$(cat "$A/fleet.doc")"

# ── the old code mistyped: refused, and nothing moves ───────────────────────
printf 'not-a-recovery-code' >"$WORK/wrong-code"
start a --lost-or-stolen --keep "$B" --keep "$C" --rekey \
    --recovery-code "$WORK/wrong-code" --new-recovery-code "$NEW_CODE"
await a "^serve: new recovery code typed back$"
refused a NotTheRecoveryKey
[ "$(cat "$A/fleet.doc")" = "$fleet_before" ] \
    || { echo "FAIL: a refused change moved the account"; exit 1; }
cp "$NEW_CODE" "$WORK/new-code.before"
echo "ok: the old code mistyped changes nothing"

# ── asked again with the right one, C off; A and B killed before storing it ─
start a --hold-move --lost-or-stolen --keep "$B" --keep "$C" --rekey \
    --recovery-code "$A/recovery-code" --new-recovery-code "$NEW_CODE"
start b --hold-move
await a "^serve: lost or stolen epoch=1 with-code=true$"
await a "^serve: move waits doc="
new_doc="$(grep -E "^serve: move waits doc=" "$WORK/a.out" | tail -n 1 | sed 's/.*doc=//')"
await b "^serve: move waits doc=$new_doc$"
never a "^serve: new recovery code typed back$"
killed a
killed b
cmp -s "$NEW_CODE" "$WORK/new-code.before" \
    || { echo "FAIL: asked again, A made another code"; exit 1; }
for who in a b; do
    cmp -s "$WORK/device-$who/backup.key" "$WORK/$who.backup-key.before" \
        || { echo "FAIL: $who's backup key changed before its move was taken up"; exit 1; }
done
echo "ok: B is handed the change without a question"

# ── started again, and C only once they have moved ──────────────────────────
start a
start b
await a "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
start c
await c "^serve: took up the account keys epoch=1 from=sealed$"
for who in a b c; do
    await "$who" "^serve: backup-key renewed$"
    await "$who" "^serve: named move epoch=1 doc=$new_doc$"
    await "$who" "^serve: follows a new recovery code$"
    await "$who" "^serve: took up re-key doc "
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
    await "$who" "^fleet: indexed epoch=2 ready=3 released=0$"
done
stop a
stop b
stop c
for who in a b c; do
    never "$who" "^serve: backup-key carried$"
    run backup-key-check "$WORK/device-$who"
    expect "backup-key: vouches=true replaced-by-code=false"
    opens_only_with_its_keyfile "$who"
done
same_account_keys b c
! cmp -s "$A/account.keys" "$WORK/account.keys.before" \
    || { echo "FAIL: the account keys weren't replaced"; exit 1; }
echo "ok: all three moved to the new code, each with the backup key under it"

# ── fresh: an edit on A reaches C, and nobody moves again ───────────────────
as a; rm -rf "$VA.mirror"
"$KEYHOLE" create-entry "$VA" "Added on A under the new code" $(keyfile) >/dev/null
start a
start b
start c
await c "^activity: Merged( |$)"
await c "^serve: saved$"
stop a
stop b
stop c
for who in a b c; do never "$who" "^serve: named move"; done
as c; on_disk "$VC" "Added on A under the new code"
echo "ok: an edit crosses under the new code"

# ── the old code means nothing now, and the new one everything ──────────────
start a --lost-or-stolen --keep "$B" --recovery-code "$A/recovery-code"
refused a NotTheRecoveryKey
start a --lost-or-stolen --keep "$B" --recovery-code "$NEW_CODE"
start b
await a "^serve: lost or stolen epoch=1 with-code=true$"
await a "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
for who in a b; do
    await "$who" "^serve: backup-key carried$"
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
for who in a b; do
    never "$who" "^serve: follows a new recovery code$"
    run backup-key-check "$WORK/device-$who"
    expect "backup-key: vouches=true replaced-by-code=true"
done
same_account_keys b
echo "ok: Lost or Stolen takes the new code and refuses the old"

echo "PASS: $(basename "$0" .sh)"
