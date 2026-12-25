#!/usr/bin/env bash
#
# Scenario: a vault two devices already sync goes into the account's index,
# each device takes its part, and removing one is then refused until the
# vault is re-keyed.
#
# A and B, paired, sync one throwaway keyfile vault: A creates its document
# and B joins it. A puts the vault into the index (--index-vault): the
# account signs the document as the vault's first epoch, A seals itself the
# vault's secrets (the key of the keyfile the vault opens with, from the
# run's key factors, a fresh key its password is sealed under, and the
# document's ticket), writes the password, says what it holds, and keeps
# the vault's id in the account. A then switches the vault on for B, which
# can't make itself a member with the keyfile alone. B, unlocked, takes its
# part: it says what it holds, and keeps the same id. Each is then a member
# that can open the vault.
#
# Across a close and reopen (fresh processes, mirrors gone): both still
# read the vault indexed with two members ready, and indexing it again
# keeps the id it has.
#
# Last, A asks to remove B with nothing re-keyed. B may hold the vault, so
# the removal is refused, naming the vault by its id in the account;
# nothing moves, and both stay on the account's first fleet document.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"

# ── the vault syncs, then A indexes it and B takes its part ────────────────
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await a "^activity: Published( |$)"
await b "^activity: MergedNoChange( |$)"
await a "^fleet: unindexed$"
stop a
serve a "$A" "$VA" --index-vault --switch-on "$B"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
stop b
[ -s "$A/sync.fleet-vault" ] || { echo "FAIL: A kept no id for the vault"; exit 1; }
cmp -s "$A/sync.fleet-vault" "$B/sync.fleet-vault" \
    || { echo "FAIL: A and B keep different ids for the vault"; exit 1; }
echo "ok: A indexed the vault, B took its part, both keep its id"

# ── across a close and reopen ───────────────────────────────────────────────
rm -rf "$VA.mirror" "$VB.mirror"
cp "$A/sync.fleet-vault" "$WORK/fleet-vault.before"
serve a "$A" "$VA" --index-vault
serve b "$B" "$VB"
await a "^serve: vault indexed$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^serve: took part$"
stop a
stop b
cmp -s "$A/sync.fleet-vault" "$WORK/fleet-vault.before" \
    || { echo "FAIL: indexing again changed the vault's id"; exit 1; }
on_disk "$VB" "Made before sync"
echo "ok: fresh, both still read the vault indexed, and indexing again keeps its id"

# ── removing B is refused until the vault is re-keyed ───────────────────────
# The removal names the vault by its id in the account, as bytes.
fleet_vault="$(cat "$A/sync.fleet-vault")"
named="vault_ids: [[$(python3 -c '
import sys
print(", ".join(str(b) for b in bytes.fromhex(sys.argv[1])))
' "$fleet_vault")]]"
serve b "$B" "$VB"
serve a "$A" "$VA" --remove-device "$B"
await a "removal refused \(RemovalRefused \{ reason: VaultsNotRekeyed"
status=0
wait "$(cat "$WORK/a.pid")" || status=$?
rm -f "$WORK/a.pid"
[ "$status" -ne 0 ] || { echo "FAIL: A's refused removal exited cleanly"; exit 1; }
grep -qF -- "$named" "$WORK/a.out" \
    || { echo "FAIL: the removal didn't name the vault ($named):"; cat "$WORK/a.out"; exit 1; }
never a "^serve: removed device"
serve a "$A" "$VA"
await a "^account: open devices=2 roster=2 problems=\[\]$"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
never a "^serve: named move"
never b "^serve: named move"
echo "ok: removing B was refused for the vault it holds, and the account didn't move"

echo "PASS: sync-lifecycle-vault-index"
