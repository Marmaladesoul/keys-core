#!/usr/bin/env bash
#
# Scenario: KDF settings made stronger on one of the account's own devices
# are adopted on the others without asking, within two limits, through the
# sync lifecycle, one keyhole process per device per run.
#
# Device A changes the vault's KDF settings between runs (`set-kdf`, as
# another client would); device B, syncing through `sync-serve`, sees A's
# copy demand them. The core decides, and B's run, as a client's
# file-write funnel would, adopts only what the core says to adopt unasked:
#
#  - one more Argon2 pass at the same memory, within the 64 MiB that a
#    memory-constrained process (AutoFill) can open: adopted unasked, and
#    B's file carries the new settings, read by a fresh process with the
#    mirror gone;
#  - one pass fewer: weaker, so it waits for the user, and B's file keeps
#    its settings;
#  - 128 MiB: stronger, but past what AutoFill can open (the lowest ceiling
#    of any process that must open the vault), so it waits for the user;
#  - stronger again, but A's copy is under another password, so it passes
#    the own-device test and then fails to open: the one adoption fails, the
#    change then waits for the user, and nothing is tried again unasked.
#
# Every vault is a throwaway made here. The keyhole vault's default is
# Argon2d at 64 MiB and 2 passes, exactly AutoFill's memory ceiling.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" $(keyfile) "Made before sync" >/dev/null
cp "$VA" "$VB"

# kdf_of <vault>: the settings the vault's file demands, read by a fresh
# process from its header.
kdf_of() {
    rm -rf "$1.mirror"
    "$KEYHOLE" kdf "$1" $(keyfile) | cut -f1
}

# a_sets <set-kdf flags...>: A changes its file's KDF settings while down,
# and its mirror is rebuilt from the file at its next run.
a_sets() {
    "$KEYHOLE" set-kdf "$VA" $(keyfile) "$@" >/dev/null
    rm -rf "$VA.mirror"
}

# await_status <name> <regex>: wait until <name>'s latest status line
# matches (an earlier one that matched doesn't count).
await_status() {
    local waited=0
    until grep "^status: " "$WORK/$1.out" 2>/dev/null | tail -n 1 | grep -E -- "$2" >/dev/null; do
        if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
            echo "FAIL: $1's status never came to '$2'"; dump; exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# b_asks: B's run shows A's change waiting for the user, adopts nothing,
# and B's file keeps the settings it had ($1).
b_asks() {
    await b "^activity: KdfChangePending( |$)"
    await_status b "kdf-changes=1 unasked=0 "
    # Long enough for more rounds to have run: still nothing adopted.
    sleep 3
    stop a
    stop b
    never b "^serve: adopted kdf"
    never b "^activity: KdfAdopted( |$)"
    [ "$(kdf_of "$VB")" = "$1" ] \
        || { echo "FAIL: B's file changed its KDF settings: $(kdf_of "$VB")"; exit 1; }
}

# ── first run: A creates, B joins ───────────────────────────────────────────
serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await b "$SETTLED"
await a "$SETTLED"
stop a
stop b
ORIGINAL="$(kdf_of "$VB")"
case "$ORIGINAL" in
    *memory=67108864:iterations=2:*) ;;
    *) echo "FAIL(setup): the vault's KDF isn't 64 MiB, 2 passes: $ORIGINAL"; exit 1 ;;
esac
echo "ok: created and joined"

# ── stronger, within AutoFill's ceiling: adopted unasked ────────────────────
a_sets --argon2-iterations 3
STRONGER="$(kdf_of "$VA")"
serve a "$A" "$VA"
serve b "$B" "$VB"
await b "^activity: KdfChangePending( |$)"
await b "^serve: adopted kdf unasked "
await b "^activity: KdfAdopted( |$)"
# A may first see B's copy from before the change, weaker than its own now,
# and ask; B's adopted copy replaces that question and merges.
await a "^activity: MergedNoChange( |$)"
await_status a "merge=UpToDate publish=Current kdf-changes=0 "
await b "$SETTLED"
stop a
stop b
[ "$(kdf_of "$VB")" = "$STRONGER" ] \
    || { echo "FAIL: B's file didn't take A's settings: $(kdf_of "$VB")"; exit 1; }
on_disk "$VB" "Made before sync"
echo "ok: stronger settings adopted unasked"

# ── weaker: waits for the user ──────────────────────────────────────────────
a_sets --argon2-iterations 2
serve a "$A" "$VA"
serve b "$B" "$VB"
b_asks "$STRONGER"
echo "ok: weaker settings wait for the user"

# ── past what AutoFill can open: waits for the user ─────────────────────────
a_sets --argon2-memory-mib 128 --argon2-iterations 3
serve a "$A" "$VA"
serve b "$B" "$VB"
b_asks "$STRONGER"
echo "ok: settings AutoFill can't open wait for the user"

# ── stronger, but the copy doesn't open: one try, then the user ─────────────
NEW_PW="keyhole-sync-lifecycle-other-pw"
KEYHOLE_NEW_PASSWORD="$NEW_PW" "$KEYHOLE" rekey "$VA" $(keyfile) --new-keyfile "$KEYFILE" >/dev/null
KEYHOLE_PASSWORD="$NEW_PW" "$KEYHOLE" set-kdf "$VA" $(keyfile) --argon2-memory-mib 64 --argon2-iterations 4 \
    >/dev/null
rm -rf "$VA.mirror"
KEYHOLE_PASSWORD="$NEW_PW" serve a "$A" "$VA"
serve b "$B" "$VB"
await b "^serve: unasked kdf adoption failed \(AdoptFailed \{ failure: WrongKeyForCopy \}\)$"
await_status b "kdf-changes=1 unasked=0 "
sleep 3
stop a
stop b
tries="$(grep -cE "^serve: (adopted kdf|unasked kdf adoption)" "$WORK/b.out" || true)"
[ "$tries" = 1 ] || { echo "FAIL: B tried the adoption $tries times:"; cat "$WORK/b.out"; exit 1; }
never b "^activity: KdfAdopted( |$)"
[ "$(kdf_of "$VB")" = "$STRONGER" ] \
    || { echo "FAIL: B's file changed its KDF settings: $(kdf_of "$VB")"; exit 1; }
on_disk "$VB" "Made before sync"
echo "ok: a copy that doesn't open is tried once, then waits for the user"

echo "PASS: sync-lifecycle-kdf-unasked"
