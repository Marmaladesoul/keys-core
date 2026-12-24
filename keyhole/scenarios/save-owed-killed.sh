#!/usr/bin/env bash
#
# Scenario: KILLED PART-WAY THROUGH A SAVE. The process dies during
# `save-owed`, at every point it asks for the session key: before its merge,
# between its merge and its write, and during the write. The mirror and the
# file are left as they fall. The next process must still know what is owed,
# though what the last one had merged was known only to its memory.
#
# Assertions, each "holds" read from a fresh ingest of the file, for a death
# at every point:
#   1. The file changed and an edit is owed → the next call leaves both in
#      the file.
#   2. An older copy was put back under a mirror that owes nothing by its
#      watermark → the next call rewrites the file with what it lacks.
#   In both, the vault file still opens straight after the death.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

# Die at every point of a save over the vault at $1, each time from the same
# start, then save again. The file must then hold every further argument.
# Leaves the number of points in POINTS.
die_everywhere() {
    local start="$1" point=1 shape="$CASE" out vault
    shift
    while :; do
        CASE="$shape, killed at key request $point"
        vault="$TMP/killed-$point.kdbx"
        cp -p "$start" "$vault"
        cp -R "$start.mirror" "$vault.mirror"
        out="$(engine_already_open save-owed "$vault" --die-at "$point" 2>/dev/null)" && break
        [ -z "$out" ] || fail "$CASE: it answered instead of dying: $out"
        file_holds "$vault" "Original"
        out="$(engine_already_open save-owed "$vault")" || fail "$CASE: the next save: $out"
        file_holds "$vault" "$@"
        out="$(engine_already_open save-owed "$vault")" || fail "$CASE: a third call: $out"
        expect_line "$out" "outcome=nothing-owed held=0"
        rm -rf "$vault" "$vault.mirror"
        point=$((point + 1))
    done
    # Past the last request the call finished: every point has been tried.
    rm -rf "$vault" "$vault.mirror"
    POINTS=$((point - 1))
    # A merge and a save each ask at least once.
    [ "$POINTS" -ge 2 ] || fail "$shape: it was only killed at $POINTS point(s)"
}

CASE="changed file and an edit"
A="$TMP/a.kdbx"
new_vault "$A"
another_writer "$A" "$TMP/a-other.kdbx" "Written elsewhere"
# The edit is in the mirror before the call that dies.
if engine_already_open save-owed "$A" --edit "Owed" --temp-dir "$TMP/no-such-dir" >/dev/null 2>&1; then
    fail "$CASE: the edit was saved while setting up"
fi
mv "$TMP/a-other.kdbx" "$A"
die_everywhere "$A" "Original" "Written elsewhere" "Owed"
changed_points=$POINTS

CASE="older copy put back"
B="$TMP/b.kdbx"
new_vault "$B"
cp "$B" "$TMP/b-older.kdbx"
"$KEYHOLE" create-entry "$B" "Newer" >/dev/null || fail "newer edit"
mv "$TMP/b-older.kdbx" "$B"
die_everywhere "$B" "Original" "Newer"

echo "PASS: save-owed-killed (killed at $changed_points and $POINTS points)"
