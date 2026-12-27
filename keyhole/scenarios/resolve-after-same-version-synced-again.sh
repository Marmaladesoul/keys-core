#!/usr/bin/env bash
#
# Scenario: THE SAME VERSION IS SYNCED AGAIN WHILE THE RESOLVER IS OPEN. A
# device that still holds the version in conflict syncs once more before the
# user chooses. Nothing in the vault changes, so the choice lands; and it
# answers that version however often it arrived, so the conflict clears.
#
#   1. The choice lands, no conflict is left held, and the file has the choice
#      on a fresh ingest.
#   2. A newer version synced meanwhile was never shown to the user: it stays
#      held.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*"; exit 1; }

# Two copies clashing over an entry's notes, "$1.kdbx" holding the version of
# "$1-peer.kdbx". Sets $uuid, $vault and $peer.
hold_notes_clash() {
    vault="$TMP/$1.kdbx" peer="$TMP/$1-peer.kdbx"
    "$KEYHOLE" create "$vault" >/dev/null
    "$KEYHOLE" create-entry "$vault" "Shared" --username u >/dev/null
    uuid="$("$KEYHOLE" list "$vault" | awk '/Shared/ && !seen++ {print $1}')"
    cp "$vault" "$peer"
    "$KEYHOLE" update-entry "$vault" "$uuid" --notes localnotes >/dev/null
    "$KEYHOLE" update-entry "$peer" "$uuid" --notes peernotes >/dev/null
    "$KEYHOLE" ingest-peer "$vault" "$peer" >/dev/null
    "$KEYHOLE" list-conflicts "$vault" | grep "$uuid" >/dev/null || fail "(setup) no conflict held"
}

for choice in local remote; do
    hold_notes_clash "again-$choice"
    "$KEYHOLE" resolve "$vault" --entry "$uuid" --choose "$choice" \
        --while-open-ingest "$peer" >/dev/null || fail "choosing $choice was refused"
    "$KEYHOLE" list-conflicts "$vault" | grep '(no held conflicts)' >/dev/null \
        || fail "still listed as in conflict after choosing $choice"
    rm -rf "$vault.mirror"
    if [ "$choice" = local ]; then chosen=localnotes; else chosen=peernotes; fi
    "$KEYHOLE" search "$vault" "$chosen" --bin exclude | grep Shared >/dev/null \
        || fail "the choice of $choice isn't in the file"
done

hold_notes_clash newer
cp "$peer" "$TMP/newest.kdbx"
"$KEYHOLE" update-entry "$TMP/newest.kdbx" "$uuid" --notes newernotes >/dev/null
"$KEYHOLE" resolve "$vault" --entry "$uuid" --choose local \
    --while-open-ingest "$TMP/newest.kdbx" >/dev/null || fail "choosing local was refused"
"$KEYHOLE" list-conflicts "$vault" | grep "$uuid" >/dev/null \
    || fail "a newer version nobody chose over was dropped"

echo "PASS: a conflict resolved clears though the same version was synced again meanwhile"
