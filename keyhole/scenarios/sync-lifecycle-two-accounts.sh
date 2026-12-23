#!/usr/bin/env bash
#
# Scenario: a vault two accounts write syncs between them, and a third
# account that can write the document but isn't one of the vault's isn't
# read, one keyhole process per device per run.
#
# A, C and X are each the one device of an account of its own. All three
# hold the vault and its document. A and C are told of each other
# (`--also-reads`, a hook only test drivers have); X is told of A, but
# nobody is told of X.
#
#  - An edit on A and one on C each reach the other's file, read by a fresh
#    process with the mirror gone.
#  - X, which reads A, merges A's copy and publishes its own with an edit in
#    it. Neither A nor C ever merges it, or says anything of it.
#  - KDF settings made stronger on C, which one of A's own devices would
#    have adopted without asking, wait for A's user, and A's file keeps the
#    settings it had.
#  - Once A's user has declined three different settings of C's, a fourth is
#    refused without a question, in a fresh process too, until the user asks
#    to be asked again.
#
# Every vault is a throwaway made here.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

A="$WORK/device-a"
C="$WORK/device-c"
X="$WORK/device-x"
run account-fleet-create "$A" --name Device-A
run account-fleet-create "$C" --name Device-C
run account-fleet-create "$X" --name Device-X
VA="$WORK/a.kdbx"
VC="$WORK/c.kdbx"
VX="$WORK/x.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VC"
cp "$VA" "$VX"

# not_on_disk <vault> <title>: the vault's file holds no such entry.
not_on_disk() {
    rm -rf "$1.mirror"
    local listed
    listed="$("$KEYHOLE" list "$1" $(keyfile))"
    if grep -qF -- "$2" <<<"$listed"; then
        echo "FAIL: '$2' is in $1 on disk:"; echo "$listed"; exit 1
    fi
}

# ── A creates the document, C joins it ──────────────────────────────────────
serve a "$A" "$VA" --create "$WORK/ticket" --also-reads "$C"
await a "^serve: ticket written$"
serve c "$C" "$VC" --join "$WORK/ticket" --also-reads "$A"
await a "^serve: reading other accounts 1$"
# C joined, so it publishes only once A's copy has merged.
await c "^activity: (Merged|MergedNoChange)( |$)"
await c "$SETTLED"
await a "$SETTLED"
stop a
stop c
echo "ok: created and joined"

# ── an edit on each side reaches the other ──────────────────────────────────
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VC" "Made on C" $(keyfile) >/dev/null
serve a "$A" "$VA" --also-reads "$C"
serve c "$C" "$VC" --also-reads "$A"
await a "^activity: Merged( |$)"
await c "^activity: Merged( |$)"
await a "$SETTLED"
await c "$SETTLED"
stop a
stop c
on_disk "$VA" "Made on C"
on_disk "$VC" "Made on A"
echo "ok: each account's edit reached the other's file"

# ── a third account's copy isn't read ───────────────────────────────────────
"$KEYHOLE" create-entry "$VX" "Made on X" $(keyfile) >/dev/null
serve a "$A" "$VA" --also-reads "$C"
serve c "$C" "$VC" --also-reads "$A"
# X dials A at the address A last left. Before A's new run leaves its own,
# that is the last run's, where nobody answers until X's join times out.
await a "^activity: NodeBound( |$)"
serve x "$X" "$VX" --join "$WORK/ticket" --also-reads "$A"
await x "^activity: Merged( |$)"
await x "^activity: Published( |$)"
# Long enough for A and C to have had rounds with X's copy in the document.
sleep 3
stop x
stop a
stop c
for who in a c; do
    never "$who" "^activity: (ConflictsParked|CopyRefused|MergeFailed|KdfChangePending)"
done
on_disk "$VX" "Made on C"
not_on_disk "$VA" "Made on X"
not_on_disk "$VC" "Made on X"
echo "ok: a third account's copy isn't read"

# ── another account's stronger KDF settings wait for the user ───────────────
# kdf_of <vault>: the settings the vault's file demands.
kdf_of() {
    rm -rf "$1.mirror"
    "$KEYHOLE" kdf "$1" $(keyfile) | cut -f1
}
ORIGINAL="$(kdf_of "$VA")"
"$KEYHOLE" set-kdf "$VC" $(keyfile) --argon2-iterations 3 >/dev/null
rm -rf "$VC.mirror"
[ "$(kdf_of "$VC")" != "$ORIGINAL" ] || { echo "FAIL(setup): C's settings didn't change"; exit 1; }
serve a "$A" "$VA" --also-reads "$C"
serve c "$C" "$VC" --also-reads "$A"
await a "^activity: KdfChangePending( |$)"
await_status a "kdf-changes=1 unasked=0 "
sleep 3
stop a
stop c
never a "^serve: adopted kdf"
never a "^activity: KdfAdopted( |$)"
[ "$(kdf_of "$VA")" = "$ORIGINAL" ] \
    || { echo "FAIL: A's file changed its KDF settings: $(kdf_of "$VA")"; exit 1; }
echo "ok: another account's stronger settings wait for the user"

# ── three declines and the account asks no more ─────────────────────────────
# offer_kdf <iterations> <A's extra flags...>: C publishes a copy under other
# KDF settings while A runs.
offer_kdf() {
    local iterations="$1"; shift
    "$KEYHOLE" set-kdf "$VC" $(keyfile) --argon2-iterations "$iterations" >/dev/null
    rm -rf "$VC.mirror"
    serve a "$A" "$VA" --also-reads "$C" "$@"
    serve c "$C" "$VC" --also-reads "$A"
}
for iterations in 3 4 5; do
    offer_kdf "$iterations" --decline-kdf
    await a "^serve: declined kdf$"
    await_status a "refused\(KdfDeclined\)"
    stop a
    stop c
done
offer_kdf 6
await_status a "refused\(KdfDeclined\)"
sleep 3
stop a
stop c
never a "^activity: KdfChangePending( |$)"
echo "ok: after three declines another account's settings aren't asked about"

serve a "$A" "$VA" --also-reads "$C" --ask-kdf-again
serve c "$C" "$VC" --also-reads "$A"
await a "^serve: asked to be asked about kdf again$"
await a "^activity: KdfChangePending( |$)"
await_status a "kdf-changes=1 unasked=0 "
stop a
stop c
[ "$(kdf_of "$VA")" = "$ORIGINAL" ] \
    || { echo "FAIL: A's file changed its KDF settings: $(kdf_of "$VA")"; exit 1; }
echo "ok: the user can have the account asked about again"

echo "PASS: sync-lifecycle-two-accounts"
