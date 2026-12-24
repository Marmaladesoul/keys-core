#!/usr/bin/env bash
#
# Scenario: LOCKING SAVES WHAT'S OWED FIRST. `lock` merges and saves as
# `save-owed` does, and closes the engine in the same step as its last check.
#
# Assertions, each "holds" read with the mirror deleted, as a client that
# deletes its mirror on lock would find it:
#   1. An unsaved edit → in the file after the lock.
#   2. The file changed too → both sides are.
#   3. Nothing owed → the engine closes and the file is left alone.
#   4. Edits made from another thread while the lock runs → every one the
#      engine accepted is in the file. One made too late is refused, never
#      accepted and lost.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

ROUNDS=5
EDITS=30

CASE="unsaved edit"
A="$TMP/a.kdbx"
new_vault "$A"
out="$(engine_already_open lock "$A" --edit "Unsaved")" || fail "$CASE: $out"
expect_line "$out" "outcome=saved held=0"
rm -rf "$A.mirror"
file_holds "$A" "Original" "Unsaved"

CASE="unsaved edit and a changed file"
B="$TMP/b.kdbx"
new_vault "$B"
another_writer "$B" "$TMP/b-other.kdbx" "Written elsewhere"
mv "$TMP/b-other.kdbx" "$B"
out="$(engine_already_open lock "$B" --edit "Unsaved")" || fail "$CASE: $out"
expect_line "$out" "outcome=merged-and-saved held=0"
rm -rf "$B.mirror"
file_holds "$B" "Original" "Written elsewhere" "Unsaved"

CASE="nothing owed"
C="$TMP/c.kdbx"
new_vault "$C"
before="$(cksum <"$C")"
out="$(engine_already_open lock "$C")" || fail "$CASE: $out"
expect_line "$out" "outcome=nothing-owed held=0"
[ "$before" = "$(cksum <"$C")" ] || fail "$CASE: the file was rewritten"

during=0
for round in $(seq "$ROUNDS"); do
    CASE="edits during the lock, round $round"
    D="$TMP/d-$round.kdbx"
    new_vault "$D"
    out="$(engine_already_open lock "$D" --edit "Unsaved" --edit-during "$EDITS" 2>/dev/null)" \
        || fail "$CASE: $out"
    rm -rf "$D.mirror"
    accepted=()
    while IFS= read -r line; do
        case "$line" in "accepted: "*) accepted+=("${line#accepted: }") ;; esac
    done <<<"$out"
    during=$((during + ${#accepted[@]}))
    file_holds "$D" "Original" "Unsaved" ${accepted[@]+"${accepted[@]}"}
    count="$("$KEYHOLE" list "$D" | grep -c "During")"
    [ "$count" -eq "${#accepted[@]}" ] \
        || fail "$CASE: ${#accepted[@]} edits accepted, $count in the file"
done
[ "$during" -gt 0 ] || fail "no edit landed during a lock, so this tested nothing"

echo "PASS: lock-saves-first ($during edits landed during $ROUNDS locks)"
