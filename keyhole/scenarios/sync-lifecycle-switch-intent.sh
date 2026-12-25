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
# fleet document, which any device may set. B, given a new entry
# meanwhile, starts, reads the switch-off and acts on it as a client does,
# with no one asked, but waits: A's holding doesn't vouch for B's newer
# copy yet. B then tries to switch the vault off for A: B's own check
# refuses it, as it would leave no device holding the vault (B's
# switch-off counts as carried out).
#
# Once A, the intent's writer and the one other holder (a lone custodian),
# says it holds B's copy up to date (its holding, written again at its
# next unlock), B lets the vault go, keeping its copy aside rather than
# deleting it, and A reads B released.
#
# The user then adds the vault back on B, from the copy kept aside. As a
# client does, B first writes its own switch-on over A's switch-off. As B
# had the vault before, the core asks for its password rather than giving
# it; typed, B takes the vault up again and takes its part, and keeps it: its
# own switch-on outranks A's switch-off, as the latest switch for B.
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
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop b
stop a
never a "^fleet: switches off=1"
never b "^fleet: switches off=1"
on_disk "$VA" "Made on B"
echo "ok: account made, vault synced, indexed and switched on for B, nothing switched off"

# ── A switches B off; B, holding a newer copy, waits ────────────────────────
# A names B by the id `device-id` prints, in a file, as for a device whose
# directory is on another machine; B's own switch-off below names A by its
# directory.
"$KEYHOLE" device-id "$B" >"$WORK/b.device-id"
serve a "$A" "$VA" --switch-off "$WORK/b.device-id" --lock-file "$LOCK_A"
await a "^serve: switch-off written$"
await a "^fleet: switches off=1 here=unset$"
# A new entry on B, made while it's stopped: B publishes a copy A hasn't
# merged yet, so A's holding doesn't vouch for it until A next unlocks.
"$KEYHOLE" create-entry "$VB" "Made on B later" $(keyfile) >/dev/null
serve b "$B" "$VB"
await b "^fleet: switches off=1 here=off$"
await b "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
stop b
echo "ok: A switched the vault off for B, and B waits for A to vouch for its newer copy"

# ── B can't switch A off: no device would be left holding the vault ─────────
serve b "$B" "$VB" --switch-off "$A"
await b "^serve: switch-off refused \(SwitchIntentRefused \{ reason: WouldLeaveNoHolder \}\)$"
await b "^serve: switch-off waits \(NotUpToDateElsewhere\)$"
never b "^fleet: switches off=2"
echo "ok: B's switch-off of A was refused, B's own counting as carried out"

# ── B acts on A's word alone once A vouches; its copy kept aside ────────────
# A's holding names the copies it merged in its current run, written at
# each unlock: B's newer copy among them now.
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
stop b
stop a
echo "ok: A, the one other holder, vouched for B's copy, and B let the vault go, keeping it aside"

# ── B adds the vault back over A's switch-off, and keeps it ─────────────────
mv "$VB.switched-off" "$VB"
serve a "$A" "$VA"
serve b "$B" "$VB" --switched-on --add-back
await b "^serve: switch-on refused \(TakeUpRefused \{ reason: PasswordNeeded \}\)$"
await b "^serve: added back$"
stop b
serve b "$B" "$VB" --switched-on --typed-password-env KEYHOLE_PASSWORD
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
