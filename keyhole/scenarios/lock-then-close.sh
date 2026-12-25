#!/usr/bin/env bash
#
# Scenario: LOCKED MEANS LOCKED, AND NOTHING IS LOST BY IT. A client that
# keeps its mirror doesn't stay open to wait for a save, and may be unlocked
# again before the last lock is done.
#
# Assertions, each "holds" read from the file with no mirror:
#   1. The file never stops changing during the lock, with an edit owed →
#      refused as KeptChanging, twice, and closed all the same. The file is
#      left without the edit and the next save, once the file is quiet, puts
#      it there.
#   2. The vault is unlocked again and edited, over the same mirror, at every
#      point the lock asks for the session key → the first lock still
#      answers for its own edit, closes only its own engine, and both edits
#      are in the file after the second lock.
#   3. The same with another writer's change in the file too → all three.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

CASE="file that never stops changing"
A="$TMP/a.kdbx"
new_vault "$A"
out="$(engine_already_open lock "$A" --edit "Owed" --file-keeps-changing --then-close 2>"$TMP/a.err")" \
    || fail "$CASE: the lock failed: $out"
[ "$(grep -c "asking once more" "$TMP/a.err")" -eq 1 ] || fail "$CASE: it didn't ask once more"
expect_line "$out" "refused=KeptChanging dirty=true"
expect_line "$out" "closed"
cp "$A" "$TMP/a-probe.kdbx"
listing="$("$KEYHOLE" list "$TMP/a-probe.kdbx")" || fail "$CASE: the file doesn't open"
if grep -qF "Owed" <<<"$listing"; then fail "$CASE: the edit was written, so nothing was owed"; fi
out="$(engine_already_open save-owed "$A")" || fail "$CASE: the next save: $out"
file_holds "$A" "Original" "Owed"

# Lock the vault at $1, unlocking it again at every point in turn, each time
# from the same start. The file must then hold every further argument.
unlock_again_everywhere() {
    local start="$1" shape="$CASE" point=1 out vault
    shift
    while :; do
        CASE="$shape, unlocked again at key request $point"
        vault="$TMP/again-$point.kdbx"
        cp -p "$start" "$vault"
        cp -R "$start.mirror" "$vault.mirror"
        out="$(engine_already_open lock "$vault" --edit "Owed" --unlock-again-at "$point" 2>"$TMP/again.err")" \
            || fail "$CASE: $out $(cat "$TMP/again.err")"
        # Past the last request nothing unlocked it: every point was tried.
        grep -q "^unlocked again" <<<"$out" || break
        [ "$(grep -c "^outcome=" <<<"$out")" -eq 2 ] || fail "$CASE: a lock didn't answer: $out"
        if grep -qxF "unlocked again during=true" <<<"$out"; then during=$((during + 1)); fi
        rm -rf "$vault.mirror"
        file_holds "$vault" "Owed" "Unlocked again" "$@"
        rm -rf "$vault"
        point=$((point + 1))
        points=$((points + 1))
    done
    rm -rf "$vault" "$vault.mirror"
    [ "$point" -gt 1 ] || fail "$shape: it was never unlocked again"
}

points=0
during=0
CASE="unsaved edit"
B="$TMP/b.kdbx"
new_vault "$B"
unlock_again_everywhere "$B" "Original"

CASE="unsaved edit and a changed file"
C="$TMP/c.kdbx"
new_vault "$C"
another_writer "$C" "$TMP/c-other.kdbx" "Written elsewhere"
mv "$TMP/c-other.kdbx" "$C"
unlock_again_everywhere "$C" "Original" "Written elsewhere"

[ "$during" -gt 0 ] || fail "it was never unlocked again before the lock ended, so this tested nothing"

echo "PASS: lock-then-close (unlocked again at $points points, $during before the lock ended)"
