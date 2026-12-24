#!/usr/bin/env bash
#
# Scenario: A CONFLICT DOESN'T HIDE WHAT ELSE A REPLACED FILE LACKS, for the
# merge every open makes (`sync_with_disk`). An older file is put back under a
# mirror that owed nothing. It clashes on one entry and lacks another.
#
# Assertions:
#   1. The open writes back what the file lacks; the conflict stays held.
#   2. Two devices then pass one file back and forth. Every entry stays, and
#      after the first exchanges neither writes the file again, however often
#      it goes round. The file settles on the second device's value, so that
#      device has no conflict left; the first, whose mirror alone has the
#      other value, holds it throughout.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

# Exchanges before the two devices must have stopped writing, then those in
# which any write is a failure.
SETTLING=2
QUIET=6

entry_id() { "$KEYHOLE" list "$1" | awk '/Original/ && !seen++ {print $1}'; }

CASE="a conflict and a missing entry"
A="$TMP/a.kdbx"
B="$TMP/b.kdbx"
new_vault "$A"
cp "$A" "$B"
id="$(entry_id "$A")"
[ -n "$id" ] || fail "$CASE: no entry"
"$KEYHOLE" update-entry "$B" "$id" --username theirs >/dev/null || fail "their edit"
"$KEYHOLE" update-entry "$A" "$id" --username ours >/dev/null || fail "our edit"
"$KEYHOLE" create-entry "$A" "Newer" >/dev/null || fail "newer edit"
"$KEYHOLE" persistence-state "$A" | grep -F "dirty=false" >/dev/null \
    || fail "$CASE: the mirror owes a write already, so this tests nothing"
cp "$B" "$TMP/next.kdbx" && mv "$TMP/next.kdbx" "$A"
"$KEYHOLE" list "$A" >/dev/null || fail "$CASE: open"
file_holds "$A" "Original" "Newer"
[ -n "$("$KEYHOLE" list-conflicts "$A" | grep "$id")" ] || fail "$CASE: the conflict isn't held"
echo "ok: the open wrote back the missing entry and held the conflict"

CASE="the file goes back and forth"
from="$A"
to="$B"
for exchange in $(seq $((SETTLING + QUIET))); do
    cp "$from" "$TMP/next.kdbx" && mv "$TMP/next.kdbx" "$to"
    before="$(cksum <"$to")"
    "$KEYHOLE" list "$to" >/dev/null || fail "$CASE: open, exchange $exchange"
    [ "$exchange" -le "$SETTLING" ] || [ "$before" = "$(cksum <"$to")" ] \
        || fail "$CASE: still written in exchange $exchange"
    file_holds "$to" "Original" "Newer"
    [ "$to" != "$A" ] || [ -n "$("$KEYHOLE" list-conflicts "$to" | grep "$id")" ] \
        || fail "$CASE: the conflict isn't held in exchange $exchange"
    held="$from"
    from="$to"
    to="$held"
done
"$KEYHOLE" show-conflict "$A" --entry "$id" | grep -F "ours" >/dev/null || fail "$CASE: A lost its own value"

echo "PASS: older-file-under-conflict"
