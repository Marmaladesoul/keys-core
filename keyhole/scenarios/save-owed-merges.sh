#!/usr/bin/env bash
#
# Scenario: SAVE WHAT'S OWED, MERGING FIRST IF THE FILE CHANGED. One call
# brings the vault file and the mirror together, whichever of them moved. A
# client makes it on every save and every file event, and needs no dates,
# retries or merge decisions of its own.
#
# Assertions, each "holds" read from a fresh ingest of the file:
#   1. An edit is owed and the file hasn't changed → saved. Asked again →
#      nothing owed, and the file's bytes and date are left alone.
#   2. The file changed and an edit is owed → both are in the file: with a
#      newer date, and with an older one (a sync tool that keeps the other
#      device's dates).
#   3. The file changed and nothing is owed → merged, and the file isn't
#      rewritten.
#   4. The file changes DURING the call, at every point it asks for the
#      session key: between its merge and its write among them. Nothing of
#      any writer's is lost, whichever point it was.
#   5. An older copy is put back under a mirror that owes nothing → it is
#      rewritten with what it lacks. When that write fails, the next call
#      still knows it is due.
#   6. Both sides changed one field → the conflict is held and reported.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

file_stat() { stat -f '%m %z' "$1" 2>/dev/null || stat -c '%Y %s' "$1"; }

# ── 1. Only the mirror moved ──────────────────────────────────────────────
CASE="unchanged file"
A="$TMP/a.kdbx"
new_vault "$A"
out="$(engine_already_open save-owed "$A" --edit "Owed")" || fail "$CASE: $out"
expect_line "$out" "outcome=saved held=0"
file_holds "$A" "Original" "Owed"

CASE="nothing owed"
before="$(file_stat "$A") $(cksum <"$A")"
out="$(engine_already_open save-owed "$A")" || fail "$CASE: $out"
expect_line "$out" "outcome=nothing-owed held=0"
[ "$before" = "$(file_stat "$A") $(cksum <"$A")" ] || fail "$CASE: the file was rewritten"

# ── 2. Both moved ─────────────────────────────────────────────────────────
for date in newer older; do
    CASE="changed file, $date date"
    B="$TMP/b-$date.kdbx"
    new_vault "$B"
    another_writer "$B" "$TMP/b-other.kdbx" "Written elsewhere"
    [ "$date" = newer ] || touch -t 202001010000 "$TMP/b-other.kdbx"
    mv "$TMP/b-other.kdbx" "$B"
    out="$(engine_already_open save-owed "$B" --edit "Owed")" || fail "$CASE: $out"
    expect_line "$out" "outcome=merged-and-saved held=0"
    file_holds "$B" "Original" "Written elsewhere" "Owed"
done

# ── 3. Only the file moved ────────────────────────────────────────────────
CASE="changed file, nothing owed"
C="$TMP/c.kdbx"
new_vault "$C"
another_writer "$C" "$TMP/c-other.kdbx" "Written elsewhere"
mv "$TMP/c-other.kdbx" "$C"
before="$(file_stat "$C")"
out="$(engine_already_open save-owed "$C")" || fail "$CASE: $out"
expect_line "$out" "outcome=merged held=0"
[ "$before" = "$(file_stat "$C")" ] || fail "$CASE: a file that held everything was rewritten"
out="$(engine_already_open save-owed "$C")" || fail "$CASE: $out"
expect_line "$out" "outcome=nothing-owed held=0"

# ── 4. The file changes during the call ───────────────────────────────────
D="$TMP/d.kdbx"
new_vault "$D"
another_writer "$D" "$TMP/d-changed.kdbx" "Before the call"
another_writer "$TMP/d-changed.kdbx" "$TMP/d-landing.kdbx" "During the call"
point=1
while :; do
    CASE="file landing at key request $point"
    V="$TMP/d-$point.kdbx"
    cp "$TMP/d-changed.kdbx" "$V"
    cp -R "$D.mirror" "$V.mirror"
    cp "$TMP/d-landing.kdbx" "$TMP/landing.kdbx"
    out="$(engine_already_open save-owed "$V" --edit "Owed" \
        --land-file "$TMP/landing.kdbx" --land-at "$point")" || fail "$CASE: $out"
    # Past the last request nothing landed: every point has been tried.
    [ ! -e "$TMP/landing.kdbx" ] || break
    expect_line "$out" "outcome=merged-and-saved held=0"
    file_holds "$V" "Original" "Before the call" "During the call" "Owed"
    rm -rf "$V" "$V.mirror"
    point=$((point + 1))
done
# A merge and a save each ask at least once, so fewer means a window was
# never tried.
[ "$point" -gt 2 ] || fail "the landing was only tried at $((point - 1)) point(s)"

# ── 5. An older copy put back ─────────────────────────────────────────────
E="$TMP/e.kdbx"
new_vault "$E"
cp "$E" "$TMP/e-older.kdbx"
"$KEYHOLE" create-entry "$E" "Newer" >/dev/null || fail "newer edit"
CASE="older copy put back, write refused"
mv "$TMP/e-older.kdbx" "$E"
if out="$(engine_already_open save-owed "$E" --temp-dir "$TMP/no-such-dir" 2>/dev/null)"; then
    fail "$CASE: expected a refusal, got: $out"
fi
expect_line "$out" "refused=WriteRefused dirty=false"
CASE="older copy put back"
out="$(engine_already_open save-owed "$E")" || fail "$CASE: $out"
expect_line "$out" "outcome=saved held=0"
file_holds "$E" "Original" "Newer"

# ── 6. A conflict ─────────────────────────────────────────────────────────
CASE="both sides changed one field"
F="$TMP/f.kdbx"
new_vault "$F"
uuid="$("$KEYHOLE" list "$F" | awk '/Original/ && !seen++ {print $1}')"
[ -n "$uuid" ] || fail "$CASE: no entry"
cp "$F" "$TMP/f-other.kdbx"
"$KEYHOLE" update-entry "$TMP/f-other.kdbx" "$uuid" --username theirs >/dev/null || fail "their edit"
"$KEYHOLE" update-entry "$F" "$uuid" --username ours >/dev/null || fail "our edit"
mv "$TMP/f-other.kdbx" "$F"
out="$(engine_already_open save-owed "$F" --edit "Owed")" || fail "$CASE: $out"
grep -E "^outcome=.*saved held=1$" <<<"$out" >/dev/null || fail "$CASE: not reported: $out"
file_holds "$F" "Original" "Owed"
[ -n "$("$KEYHOLE" list-conflicts "$F" | grep "$uuid")" ] || fail "$CASE: the conflict isn't held"

echo "PASS: save-owed-merges (a file landing was tried at $((point - 1)) points)"
