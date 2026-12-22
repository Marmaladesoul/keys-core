#!/usr/bin/env bash
#
# Scenario: the same entry edited on both devices while apart holds a
# conflict for the user on each device, rather than one edit silently
# winning, and the copy isn't done with until the user resolves it.
#
# Two devices of one account share a vault through the sync lifecycle. With
# both down, each changes the same field of the same entry. When they come
# back up, each merges the other's copy: the merge holds the divergence for
# the user and changes nothing else, so nothing is saved, and each file
# keeps its own edit. The held conflict outlives the run, read by a fresh
# process from the mirror.
#
# A held copy isn't settled: the next run, after its unlock, offers it again
# and holds the same conflict again, still saving nothing. (A copy taken as
# merged would never be offered again, and the peer's value would live only
# in the conflict rows, which dismissing the badge drops.)

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Shared Login" --username original >/dev/null
uuid="$("$KEYHOLE" list "$VA" $(keyfile) | awk '/Shared Login/ && !seen++ {print $1}')"
[ -n "$uuid" ] || { echo "FAIL(setup): no seeded entry"; exit 1; }
cp "$VA" "$VB"

serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await b "$SETTLED"
stop a
stop b

# held_on_both <run>: each device held the conflict and saved nothing, its
# file kept its own edit, and the conflict is held in its mirror.
held_on_both() {
    local run="$1" vault who name listed
    for who in a b; do
        await "$who" "^activity: ConflictsParked( |$)"
        await "$who" "$SETTLED"
    done
    sleep 2
    stop a
    stop b
    for who in a b; do
        never "$who" "^serve: saved$"
        never "$who" "^activity: Merged( |$)"
    done
    for pair in "$VA:alice" "$VB:bob"; do
        vault="${pair%%:*}" name="${pair##*:}"
        listed="$("$KEYHOLE" list-conflicts "$vault" $(keyfile))"
        grep -qF -- "$uuid" <<<"$listed" \
            || { echo "FAIL($run): no held conflict on $uuid in $vault"; echo "$listed"; dump; exit 1; }
        listed="$("$KEYHOLE" list "$vault" $(keyfile))"
        grep -qF -- "<$name>" <<<"$listed" \
            || { echo "FAIL($run): $vault lost its own edit"; echo "$listed"; dump; exit 1; }
    done
}

# ── both edit the same field while apart ────────────────────────────────────
"$KEYHOLE" update-entry "$VA" $(keyfile) "$uuid" --username alice >/dev/null
"$KEYHOLE" update-entry "$VB" $(keyfile) "$uuid" --username bob >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
held_on_both first
echo "ok: each device held the divergence"

# ── reopened: the held copies are offered again ─────────────────────────────
serve a "$A" "$VA"
serve b "$B" "$VB"
held_on_both again
echo "ok: a held copy is offered again after the unlock"

echo "PASS: sync-lifecycle-conflict"
