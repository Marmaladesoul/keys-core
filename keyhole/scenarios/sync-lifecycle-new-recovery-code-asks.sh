#!/usr/bin/env bash
#
# Scenario: the sync service changes the account's recovery code without the
# old one, and every other device asks its user before it follows.
#
# A, B and C sync one throwaway keyfile vault; C is off. A makes a new code
# and changes to it, keeping B and C and re-keying the vault, without typing
# the old one. A is killed before it takes the move up. B asks for the new
# code, publishes nothing and isn't moved; the old code typed there is
# refused, and so is one of another account's. A, started again, asks too, and
# with the new code carries on with the keys it kept. Then the new code typed
# on B takes it along. C, started only then, asks, and follows. An edit
# crosses under the new code.
#
# Then C makes such a change that nobody at A or B asked for. A answers with
# Lost or Stolen, without a code, keeping B: B, asked and never answered,
# follows that one by itself, and the account keeps the recovery code it had.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

NEW_CODE="$WORK/new-code"
ASKS="^serve: asks for a new recovery code keeps-this-device=true$"

start() {
    local who="$1"; shift
    as "$who"
    serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" --type-new-code "$WORK/$who.typed" "$@"
}

# How long after A is killed it is started again. B goes on dialling where A
# was until its connections from before the kill time out: 30 s without a word
# from A, counted from B's next keep-alive (5 s apart), so 35 s at most. If A
# is back by then, B may not turn to where A is now, as loopback gives them no
# second path (a relay) to do it by. So A stays away longer.
GONE_SECS=45

# killed <name>: the run is killed outright, with no chance to store anything.
killed() {
    local pid
    pid="$(cat "$WORK/$1.pid")"
    kill -9 "$pid"
    wait "$pid" 2>/dev/null || true
    rm -f "$WORK/$1.pid"
    killed_at=$SECONDS
}

# wait_until_gone: until the run last killed has been away for GONE_SECS.
wait_until_gone() {
    while [ $((SECONDS - killed_at)) -lt "$GONE_SECS" ]; do sleep 1; done
}

# typed <name> <code file>: the user types that code where <name> asks.
typed() {
    cp "$2" "$WORK/$1.typing"
    mv "$WORK/$1.typing" "$WORK/$1.typed"
}

three_members

# ── A changes the code without the old one, C off; A is killed ──────────────
start a --hold-move --lost-or-stolen --keep "$B" --keep "$C" --rekey --new-recovery-code "$NEW_CODE"
start b
await a "^serve: new recovery code typed back$"
await a "^serve: lost or stolen epoch=1 with-code=false$"
await a "^serve: move waits doc="
new_doc="$(grep -E "^serve: move waits doc=" "$WORK/a.out" | tail -n 1 | sed 's/.*doc=//')"
await b "$ASKS"
never a "^serve: asks for a new recovery code"
killed a
await_status b "publish=AwaitingFleetRead"
echo "ok: B asks for the new code, and publishes nothing"

# ── a wrong code is no yes ──────────────────────────────────────────────────
typed b "$A/recovery-code"
await b "^serve: new recovery code refused \(NotTheNewCode"
run account-removal-setup "$WORK/others" --shared-keyfile "$WORK/old.keyfile"
typed b "$WORK/others/recovery-code"
await b "^serve: new recovery code refused \(RemovalRefused.*NotTheRecoveryKey"
never b "^serve: named move"
echo "ok: B takes no other code for the new one"

# ── A, started again, asks too; then B says yes, and C once both have moved ─
wait_until_gone
start a
await a "$ASKS"
typed a "$NEW_CODE"
await a "^serve: took up the account keys epoch=1 from=kept$"
never b "^serve: named move"
typed b "$NEW_CODE"
await b "^serve: new recovery code accepted$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
start c
await c "$ASKS"
typed c "$NEW_CODE"
await c "^serve: took up the account keys epoch=1 from=sealed$"
for who in a b c; do
    await "$who" "^serve: backup-key renewed$"
    await "$who" "^serve: named move epoch=1 doc=$new_doc$"
done
for who in a b c; do
    await "$who" "^serve: took up re-key doc "
    await "$who" "^account: open devices=3 roster=3 problems=\[\]$"
    await "$who" "^fleet: indexed epoch=2 ready=3 released=0$"
done
stop a
stop b
stop c
as a; rm -rf "$VA.mirror"
"$KEYHOLE" create-entry "$VA" "Added on A under the new code" $(keyfile) >/dev/null
start a
start b
start c
await c "^activity: Merged( |$)"
await c "^serve: saved$"
for who in a b c; do await "$who" "^fleet: indexed epoch=2 ready=3 released=0$"; done
stop a
stop b
stop c
for who in a b c; do never "$who" "^serve: asks for a new recovery code"; done
as c; on_disk "$VC" "Added on A under the new code"
echo "ok: the new code typed on each takes it along, and an edit crosses"

# ── a change nobody at A or B made: A answers it with Lost or Stolen ────────
start b
start c --lost-or-stolen --keep "$A" --keep "$B" --new-recovery-code "$WORK/not-theirs"
await c "^serve: named move epoch=1 doc="
await b "$ASKS"
start a
await a "$ASKS"
stop a
start a --lost-or-stolen --keep "$B" --rekey
await a "^serve: lost or stolen epoch=1 with-code=false$"
await a "^serve: took up the account keys epoch=1 from=kept$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
for who in a b; do
    await "$who" "^serve: took up re-key doc "
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
stop c
for who in a b; do
    never "$who" "^serve: new recovery code accepted$"
    never "$who" "^serve: follows a new recovery code$"
done
cmp -s "$A/fleet.doc" "$B/fleet.doc" || { echo "FAIL: A and B are in different documents"; exit 1; }
! cmp -s "$A/fleet.doc" "$C/fleet.doc" || { echo "FAIL: A is in C's document"; exit 1; }
echo "ok: Lost or Stolen on A answers it for B too"

# ── and the code is still the one they changed to ───────────────────────────
start a --lost-or-stolen --keep "$B" --recovery-code "$NEW_CODE"
start b
await a "^serve: lost or stolen epoch=1 with-code=true$"
await b "^serve: took up the account keys epoch=1 from=sealed$"
stop a
stop b
echo "ok: the account keeps the recovery code it had"

echo "PASS: $(basename "$0" .sh)"
