#!/usr/bin/env bash
#
# Scenario: a device stranded by two re-keys made at once is brought back on
# its user's word, and nobody's changes are lost.
#
# A and B, members with C of one throwaway keyfile vault, each re-key it
# while apart, and take that up. The account keeps one; the device that made
# the other is refused it, for want of a proof, and gets nothing newer. Both
# go on editing: the same entry, and an entry each deletes that the other
# leaves alone. Launched again with its user's word, the stranded one takes
# the kept re-key up. It publishes nothing until the other's copy has merged;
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
stop a; stop b
echo "ok: one re-key stands, and the device that made the other is refused it"

# ── both go on editing ──────────────────────────────────────────────────────
on "$lost" update-entry "$edited" --username "on $lost" >/dev/null
on "$kept" update-entry "$edited" --url "https://$kept.example" >/dev/null
on a delete-entry "$a_deletes" >/dev/null
on b delete-entry "$b_deletes" >/dev/null
for who in a b; do on "$who" create-entry "Made on $who" >/dev/null; done

# ── on the user's word, the stranded one takes the kept re-key up ───────────
start "$kept"
start "$lost" --vouch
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
