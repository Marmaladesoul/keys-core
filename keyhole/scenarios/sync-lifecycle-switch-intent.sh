#!/usr/bin/env bash
#
# Scenario: one device switches a vault off for the only other device that
# holds it, which lets it go on that device's word and keeps the copy out
# of sync; added back there, it stays.
#
# Device A makes the account, adds device B, creates the vault's document
# and indexes it; B joins it with a copy of its own and takes its part.
#
# With B stopped, A switches the vault off for B: a switch intent in the
# fleet document, which any device may set. A then tries to switch the
# vault off for itself too: its own check refuses it, as it would leave no
# device holding the vault (B's switch-off counts as carried out).
#
# B, given a new entry meanwhile, starts, reads the switch-off and acts on it as a client does, with no
# one asked. Once A, the intent's writer and the one other holder (a lone
# custodian), says it holds B's copy up to date (its holding, written
# again at its next unlock), B lets the vault go, keeping
# its copy aside rather than deleting it, and A reads B released.
#
# The user then adds the vault back on B, from the copy kept aside. As a
# client does, B first writes its own switch-on over A's switch-off, then
# takes the vault up again and takes its part, and keeps the vault though
# A's switch-off still stands: the latest switch for B is its own on.
#
# Across a close and reopen: A, in a fresh process with its mirror gone,
# reads B's switch-on and both devices holding the vault from the fleet
# document.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
LOCK_A="$WORK/a.lock"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"
# B's copy has an entry of its own, so B publishes a copy of its own for A
# to merge and vouch for.
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null

# await_count <name> <regex> <n>: wait until <n> lines of <name>'s current
# run match.
await_count() {
    local name="$1" pattern="$2" n="$3" waited=0
    until [ "$(grep -cE -- "$pattern" "$WORK/$name.out" 2>/dev/null)" -ge "$n" ]; do
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $name never showed '$pattern' $n times"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# ── one run each: account, Add Device, the vault, and its epoch ─────────────
serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
never a "^fleet: switches"
never b "^fleet: switches"
on_disk "$VA" "Made on B"
echo "ok: account made, vault synced and indexed, nothing switched"

# ── A switches B off; switching itself off too is refused ───────────────────
serve a "$A" "$VA" --switch-off "$B"
await a "^serve: switch-off written$"
await a "^fleet: switches off=1 here=unset$"
stop a
serve a "$A" "$VA" --switch-off "$A" --lock-file "$LOCK_A"
await a "^serve: switch-off refused \(SwitchIntentRefused \{ reason: WouldLeaveNoHolder \}\)$"
never a "^fleet: switches off=2"
echo "ok: A switched the vault off for B, and switching itself off too was refused"

# ── B acts on A's word alone: A holds its copy, so B lets it go, kept aside ──
# A new entry on B, made while it's stopped: B publishes a copy A hasn't
# merged yet.
"$KEYHOLE" create-entry "$VB" "Made on B later" $(keyfile) >/dev/null
serve b "$B" "$VB"
await b "^fleet: switches off=1 here=off$"
await b "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
# A's holding names the copies it merged in its current run, written at
# each unlock: B's copy among them now.
await a "^activity: PeerUp"
await a "$SETTLED"
touch "$LOCK_A"
await a "^serve: locked$"
rm "$LOCK_A"
await_count a "^serve: took part$" 2
await b "^serve: switched off here \(Done\)$"
await b "^serve: copy kept aside$"
[ ! -e "$VB" ] || { echo "FAIL: B's copy is still in sync"; exit 1; }
on_disk "$VB.switched-off" "Made on B later"
on_disk "$VA" "Made on B later"
await a "^fleet: indexed epoch=1 ready=1 released=1$"
stop a
echo "ok: A, the one other holder, vouched for B's copy, and B let the vault go and kept it aside"

# ── B adds the vault back over A's switch-off, and keeps it ─────────────────
mv "$VB.switched-off" "$VB"
serve a "$A" "$VA"
serve b "$B" "$VB" --switched-on --add-back
await b "^serve: added back$"
await b "^serve: took up switch-on doc "
await b "^serve: took part$"
await b "^fleet: switches off=0 here=on$"
await a "^fleet: switches off=0 here=unset$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
stop b
stop a
never b "^serve: switched off here"
on_disk "$VB" "Made on B"
echo "ok: B added the vault back with its own switch-on over A's switch-off, and keeps it"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VA.mirror"
serve a "$A" "$VA"
await a "^fleet: switches off=0 here=unset$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
echo "ok: A, fresh, reads B switched on again and both holding the vault"

echo "PASS: sync-lifecycle-switch-intent"
