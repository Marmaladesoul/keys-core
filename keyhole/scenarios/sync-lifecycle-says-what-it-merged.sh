#!/usr/bin/env bash
#
# Scenario: a device that stays unlocked says in the account that it has
# another's new copy once its vault file holds it, and not before.
#
# A and B sync a throwaway keyfile vault, indexed in their account. B is
# unlocked once and stays so. A gets a new entry. While every save of B's
# fails, B merges A's copy and A doesn't read that it has it. Once B's saves
# work, A reads within CLAIM_WAIT_SECS that its copy is up to date
# elsewhere, and can then let the vault go on B's word.
#
# Across a close and reopen: B, in a fresh process with its mirror gone,
# has the entry on disk.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long after a merge is saved the service says so (keys-sync's
# CLAIM_AFTER, 30 s).
CLAIM_AFTER_SECS=30
# With room for the write to reach A and be read there.
CLAIM_WAIT_SECS=$((CLAIM_AFTER_SECS + 30))

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
HELD="$WORK/b.unsaved"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"

serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
echo "ok: account made, vault synced and indexed"

# ── B, unlocked, merges A's new copy and can't save it ──────────────────────
touch "$HELD"
serve b "$B" "$VB" --unsaved-while "$HELD"
await b "^serve: took part$"
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
serve a "$A" "$VA"
await b "^activity: Merged( |$)"
await a "^fleet: copy up-to-date elsewhere=false$"
sleep $((CLAIM_AFTER_SECS + 10))
never a "^fleet: copy up-to-date elsewhere=true$"
echo "ok: B merged A's copy without saving it, and didn't say it has it"

# ── B's save works: A reads that B has its copy, B never asked again ────────
rm "$HELD"
await b "^serve: saved$"
SYNC_WAIT_SECS=$CLAIM_WAIT_SECS await a "^fleet: copy up-to-date elsewhere=true$"
[ "$(grep -c "^serve: took part$" "$WORK/b.out")" = 1 ] \
    || { echo "FAIL: B took part again, so it didn't say it by itself"; dump; exit 1; }
never b "^serve: locked$"
echo "ok: B said it has A's copy once it had saved it, unlocked throughout"

# ── A lets the vault go on that word ────────────────────────────────────────
stop a
serve a "$A" "$VA" --release-if-held
await a "^serve: released \(Done\)$"
stop a
stop b

# ── across a close and reopen ───────────────────────────────────────────────
on_disk "$VB" "Made on A"
echo "ok: A let its copy go, and B's vault file has the entry"

echo "PASS: $(basename "$0" .sh)"
