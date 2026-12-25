#!/usr/bin/env bash
#
# Scenario: a device stranded by two re-keys made at once is brought back on
# its user's word, by the code of the device that gave it the new keyfile, and
# nobody's changes are lost.
#
# A and B, members with C of one throwaway keyfile vault, each re-key it
# while apart, and take that up. The account keeps one; the device that made
# the other is refused it, for want of a proof, and gets nothing newer. Both
# go on editing: the same entry, and an entry each deletes that the other
# leaves alone. The stranded one offers its user the kept re-key. It is refused
# with the code of another of their devices (as a user types one who reads a
# device's name, which any device can change, and goes to the wrong device),
# with nothing said of the right one, and with the right code once the vault has
# moved again since it was offered. Offered afresh, and with the right code, it
# takes the re-key up. It publishes nothing until the other's copy has merged;
# then both hold both sides' changes, across fresh processes.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

three_members

EDITED="Edited on both"
A_DELETES="Deleted on A"
B_DELETES="Deleted on B"
# Longer than the core leaves between reads of the account.
ACCOUNT_SETTLE_SECS=8
SEED=("$EDITED" "$A_DELETES" "$B_DELETES")

# on <name> <verb> [args...]: one of keyhole's own verbs on that device's copy.
on() {
    local who="$1" verb="$2"; shift 2
    as "$who"; "$KEYHOLE" "$verb" "$WORK/$who.kdbx" "$@" $(keyfile)
}
start() {
    local who="$1"; shift
    as "$who"; serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" "$@"
}
# await_account <name>: wait until its latest account line says it has read the
# account, all three devices, and missed nothing.
await_account() {
    local waited=0 latest
    while true; do
        latest="$(grep "^account:" "$WORK/$1.out" | tail -n 1)" || true
        [ "$latest" = "account: open devices=3 roster=3 problems=[]" ] && return
        [ "$waited" -lt "$SYNC_WAIT_SECS" ] \
            || { echo "FAIL: $1 hasn't read the account: $latest"; dump; exit 1; }
        sleep 1; waited=$((waited + 1))
    done
}
# id_of <title>: the entry's id, the same on every device.
id_of() { on a list | awk -v title="$1" 'index($0, title) && !seen++ { print $1 }'; }

for title in "${SEED[@]}"; do on a create-entry "$title" --username before >/dev/null; done
edited="$(id_of "$EDITED")" a_deletes="$(id_of "$A_DELETES")" b_deletes="$(id_of "$B_DELETES")"
for who in a b c; do start "$who"; done
for who in b c; do await "$who" "^activity: Merged( |$)"; await "$who" "^serve: saved$"; done
for who in a b c; do await "$who" "^serve: took part$"; await_status "$who" "$SETTLED"; done
# What each wrote about itself in the account has to reach the others, or
# one alone waits for it.
sleep "$ACCOUNT_SETTLE_SECS"
for who in a b c; do stop "$who"; done
echo "ok: A and B hold the same three entries"

# ── apart, each re-keys the vault, then they meet ───────────────────────────
for who in a b; do
    start "$who" --rekey-vault
    await "$who" "^serve: re-keyed the vault members=3$"
    await "$who" "^serve: took up re-key doc "
    await "$who" "^fleet: indexed epoch=2 "
    stop "$who"
done
start a; start b
refused="^serve: re-key refused \(RekeyRefused \{ reason: MoveUnproven \}\)$"
await_any "$refused" a b
if grep -qE -- "$refused" "$WORK/a.out"; then lost=a kept=b; else lost=b kept=a; fi
await "$lost" "^serve: re-key offered epoch=2 by=[0-9a-f]{64}$"
# The kept one re-keys alone later, which it can't while something the other
# wrote is listed there and not fetched, with nobody by to fetch it from.
sleep "$ACCOUNT_SETTLE_SECS"
await_account "$kept"
stop a; stop b
echo "ok: one re-key stands, and the device that made the other is refused it, and offers it"

# ── both go on editing ──────────────────────────────────────────────────────
on "$lost" update-entry "$edited" --username "on $lost" >/dev/null
on "$kept" update-entry "$edited" --url "https://$kept.example" >/dev/null
on a delete-entry "$a_deletes" >/dev/null
on b delete-entry "$b_deletes" >/dev/null
for who in a b; do on "$who" create-entry "Made on $who" >/dev/null; done

# ── what the user's word doesn't cover ──────────────────────────────────────
# code_of <name>: the code that device shows on its own screen.
code_of() {
    start "$1" --device-code
    await "$1" "^serve: device code [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$"
    stop "$1"
    code="$(sed -n 's/^serve: device code //p' "$WORK/$1.out")"
}
code_of "$kept"; right="$code"
code_of c; wrong="$code"
# refused_vouch <name> <code> <reason>: the stranded device isn't given the
# re-key on that code for that device, and says nothing of the right one.
refused_vouch() {
    start "$lost" --vouch-for "$WORK/device-$1" --vouch-code "$2"
    await "$lost" "^serve: re-key refused \\(RekeyRefused \\{ reason: $3 \\}\\)$"
    stop "$lost"
    if grep -qE "^serve: (vault changed|took up)" "$WORK/$lost.out"; then
        echo "FAIL: $lost took the re-key up"; dump; exit 1
    fi
    if [ "$2" != "$right" ] && grep -qiF -- "$right" "$WORK/$lost.out"; then
        echo "FAIL: $lost showed the code it expected"; exit 1
    fi
}
refused_vouch "$kept" "$wrong" CodeDiffers
echo "ok: another device's code is refused, and the right one isn't shown"
refused_vouch c "$wrong" OfferChanged
echo "ok: a device that didn't give the new keyfile can't be vouched for"

start "$kept" --rekey-vault
await "$kept" "^serve: re-keyed the vault members=3$"
await "$kept" "^serve: took up re-key doc "
await "$kept" "^fleet: indexed epoch=3 "
stop "$kept"
# The word is judged by what the device has read of the account. The later
# move hasn't reached it, so its copy takes the keyfile the user was asked
# about; cut short there, it has joined and published nothing.
start "$lost" --vouch-for "$WORK/device-$kept" --vouch-code "$right"
await "$lost" "^serve: vault changed to the re-key's keyfile$"
stop "$lost"
if grep -qE "^(serve: took up|activity: Published)" "$WORK/$lost.out"; then
    echo "FAIL: $lost took up a re-key the vault has left"; dump; exit 1
fi
for title in "Made on $lost" "$EDITED"; do
    [ -n "$(on "$lost" list | grep -F -- "$title")" ] \
        || { echo "FAIL: $lost's copy doesn't open with '$title'"; dump; exit 1; }
done
echo "ok: an answer overtaken unheard leaves the copy opening, and publishes nothing"
# Once it has read the later move, its user is asked afresh.
start "$kept"
offer="$WORK/device-$lost/sync.offer"
cp "$offer" "$WORK/asked.offer"
start "$lost"
await "$lost" "^serve: re-key offered epoch=3 by=[0-9a-f]{64}$"
stop "$lost"
cp "$offer" "$WORK/later.offer"
cp "$WORK/asked.offer" "$offer"
refused_vouch "$kept" "$right" OfferChanged
echo "ok: the right code doesn't take a move made since the user was asked"
cp "$WORK/later.offer" "$offer"
stop "$kept"

# ── on the user's word, the stranded one takes the kept re-key up ───────────
start "$kept"
start "$lost" --vouch-for "$WORK/device-$kept" \
    --vouch-code "$(tr -d - <<<"$right" | tr '[:upper:]' '[:lower:]')"
await "$lost" "^serve: vouching for a re-key that isn't proven here$"
await "$lost" "^serve: took up re-key doc "
await "$lost" "^activity: Published( |$)"
first="$(grep -m 1 -oE "^activity: (Merged|Published)( |$)" "$WORK/$lost.out")"
[ "$first" = "activity: Merged " ] \
    || { echo "FAIL: $lost published before it had merged a copy"; dump; exit 1; }
echo "ok: it took the re-key up, and published only once it had merged a copy"
await "$kept" "^activity: Merged( |$)"
await "$kept" "^serve: saved$"
stop a; stop b
[ "$(cat "$A/sync.doc")" = "$(cat "$B/sync.doc")" ] \
    || { echo "FAIL: A and B are on two documents"; exit 1; }

for who in a b; do
    as "$who"
    vault="$WORK/$who.kdbx"
    for made in "Made on a" "Made on b"; do on_disk "$vault" "$made"; done
    listed="$(on "$who" list)"
    for gone in "$A_DELETES" "$B_DELETES"; do
        if grep -qF -- "$gone" <<<"$listed"; then
            echo "FAIL: '$gone' is back on $who:"; echo "$listed"; exit 1
        fi
    done
    grep -F -- "$EDITED" <<<"$listed" | grep -F -- "on $lost" >/dev/null \
        || { echo "FAIL: $who lost the username changed on $lost:"; echo "$listed"; exit 1; }
    found="$(on "$who" search "$kept.example")"
    grep -qF -- "$EDITED" <<<"$found" \
        || { echo "FAIL: $who lost the address changed on $kept:"; echo "$found"; exit 1; }
done
echo "ok: both hold both sides' changes, and what either deleted is gone"

echo "PASS: $(basename "$0" .sh)"
