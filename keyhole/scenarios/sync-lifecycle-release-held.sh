#!/usr/bin/env bash
#
# Scenario: a device that lets a vault go while it holds a conflict keeps the
# conflict with the copy it keeps aside.
#
# The other side of a held conflict may be in the mirror alone. Devices A and
# B change the same field of the same entry while apart, each holds the
# conflict, and A then lets the vault go. Its vault file is kept aside, and
# its mirror goes with it: opened there, by a fresh process, the conflict is
# still held.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
B="$WORK/device-b"
ROOM="$WORK/room"
mkdir -m 700 "$ROOM"
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Shared Login" --username original $(keyfile) >/dev/null
uuid="$("$KEYHOLE" list "$VA" $(keyfile) | awk '/Shared Login/ && !seen++ {print $1}')"
[ -n "$uuid" ] || { echo "FAIL(setup): no seeded entry"; exit 1; }
cp "$VA" "$VB"

serve a "$A" "$VA" --new-account Device-A --add-device "$ROOM" --create "$WORK/ticket" \
    --index-vault --switch-on "$B"
serve b "$B" "$VB" --join-account "$ROOM" --name Device-B --join "$WORK/ticket"
await a "^serve: vault indexed$"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await b "^fleet: indexed epoch=1 ready=2 released=0$"
await b "$SETTLED"
await a "$SETTLED"
stop a
stop b

# ── the same field changed on both while apart ──────────────────────────────
"$KEYHOLE" update-entry "$VA" $(keyfile) "$uuid" --username alice >/dev/null
"$KEYHOLE" update-entry "$VB" $(keyfile) "$uuid" --username bob >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^serve: held 1$"
await b "^serve: held 1$"
await a "^activity: Published( |$)"
await b "^activity: Published( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
echo "ok: each device holds the conflict"

# ── each says in the account which copy it has ──────────────────────────────
# A device says so as it unlocks, and B's copy was published after that. Until
# A reads that B has one, A would leave its own in place.
serve a "$A" "$VA"
serve b "$B" "$VB"
await a "^fleet: copy elsewhere=true$"
stop a

# ── A lets the vault go ─────────────────────────────────────────────────────
serve a "$A" "$VA" --release
await a "^serve: released \(Done\)$"
await a "^serve: mirror needed \(held 1\)$"
await a "^serve: mirror kept with it$"
await a "^serve: copy kept aside$"
stop a
stop b
for gone in "$VA" "$VA.mirror" "$A/sync.doc"; do
    [ ! -e "$gone" ] || { echo "FAIL: $gone is still there"; exit 1; }
done
listed="$("$KEYHOLE" list-conflicts "$VA.switched-off" $(keyfile))"
grep -qF -- "$uuid" <<<"$listed" \
    || { echo "FAIL: the conflict didn't go with the copy kept aside:"; echo "$listed"; exit 1; }
echo "ok: the conflict is still held with the copy kept aside"

echo "PASS: sync-lifecycle-release-held"
