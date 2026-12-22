#!/usr/bin/env bash
#
# Scenario: a removed device learns it was removed, in an account of two
# devices, so the remover is the only device left to tell it.
#
# Device A makes an account and adds B. A removes B while B runs: B's read
# of the old fleet document lists it as removed and names a successor, the
# client's cue to say so, and B forgets the account. That needs A to keep
# serving the old document after the move although every remaining device
# (A alone) has carried its word over: it serves it for a window from the
# moment it took the move up.
#
# A restarts: the window runs from the moment it took the move up, not from
# the restart, so a copy of B as it was before the removal (as if switched
# off through it) still learns. Last, A runs with a window shorter than the
# time since it took the move up: it serves the old document no more, and
# refuses another such copy's syncs of it.
#
# Without the window, the first part can still pass by a race (B fetching
# the tombstone in the seconds before A lets the document go); the second
# can't, as A restarted never opens the old document again.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM_B="$WORK/room-b"
mkdir -m 700 "$ROOM_B"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"

REMOVED="^serve: removed from the account successor_epoch=1$"

# await_diag <name> <text>: wait until <name>'s transport log holds <text>.
await_diag() {
    local name="$1" text="$2" waited=0
    until grep -qF -- "$text" "$WORK/$name.diag" 2>/dev/null; do
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $name's transport log never showed '$text'"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# ── the account: A adds B ────────────────────────────────────────────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM_B" --create "$WORK/ticket"
serve b "$B" "$VB" --join-account "$ROOM_B" --name Device-B --join "$WORK/ticket"
await a "^serve: account paired$"
await b "^serve: account paired$"
for who in a b; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
await b "$SETTLED"
stop a
stop b
# B as it was before the removal, twice over: each copy later stands in for
# B switched off through the removal and started again afterwards.
for copy in 2 3; do
    cp -Rp "$B" "$WORK/device-b$copy"
    cp -p "$VB" "$WORK/b$copy.kdbx"
done
echo "ok: two devices in the account"

# ── A removes B while B runs; B learns and forgets ───────────────────────────
serve a "$A" "$VA" --remove-device "$B"
serve b "$B" "$VB"
await a "^serve: removed device epoch=1$"
await a "^serve: named move epoch=1 doc="
await a "^account: open devices=1 roster=1 problems=\[\]$"
await b "$REMOVED"
stop b
identity_before="$(shasum "$B/node.identity")"
serve b "$B" "$VB" --forget-account
await b "^serve: account forgotten$"
stop b
[ "$(shasum "$B/node.identity")" != "$identity_before" ] \
    || { echo "FAIL: B's node kept its identity"; exit 1; }
for file in account.keys enrolment fleet.key fleet.doc device-sync.keys device-vault.keys; do
    [ ! -e "$B/$file" ] || { echo "FAIL: B kept $file"; exit 1; }
done
echo "ok: A removed B while B ran; B read its removal and forgot the account"

# ── A restarts: it serves on, for B started again after the removal ─────────
stop a
serve a "$A" "$VA"
await a "^serve: fleet epoch 1$"
serve b2 "$WORK/device-b2" "$WORK/b2.kdbx"
await b2 "$REMOVED"
stop b2
stop a
echo "ok: after A restarts, a B switched off through the removal still learns"

# ── past the window, A serves the old document no more ──────────────────────
serve a "$A" "$VA" --serve-window-secs 1
await a "^serve: fleet epoch 1$"
serve b3 "$WORK/device-b3" "$WORK/b3.kdbx"
# b3 asks A for two documents: the vault's, which A holds, and the old fleet
# document. So a refusal here is the old fleet document's.
await_diag a "reject request reason=NotFound"
stop b3
stop a
never b3 "$REMOVED"
echo "ok: past the window A refuses the old document"

echo "PASS: sync-lifecycle-removed-device-told"
