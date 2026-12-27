#!/usr/bin/env bash
#
# Scenario: A LOCK THAT CAN'T SAVE REFUSES TO CLOSE, AND SAYS WHY. Each cause
# has its own name, so a client can offer what would help. Whichever it is,
# the engine is still open, the edit is still owed, and it reaches the file
# once the cause is gone.
#
# Causes: the file is missing; half copied; a cloud drive's placeholder,
# listed but not downloaded; under another password; a
# different vault; the other kind of vault; under KDF settings nobody
# approved; in a folder that can't be written; and (macOS only, where a
# small disk can be made without root) on a full disk.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

EDIT="Still owed"

# The cause is fixed: the edit $EDIT, still owed, reaches the file $1. Any
# further arguments go to the lock.
expect_lands() {
    local out
    out="$(engine_already_open lock "$@")" || fail "$CASE: still refused once fixed: $out"
    file_holds "$1" "Original" "$EDIT"
}

CASE="missing file"
A="$TMP/a.kdbx"
new_vault "$A"
expect_refused FileMissing lock "$A" --edit "$EDIT" --move-file-to "$TMP/a-moved.kdbx"
mv "$TMP/a-moved.kdbx" "$A"
expect_lands "$A"

CASE="missing file, nothing owed"
B="$TMP/b.kdbx"
new_vault "$B"
if out="$(engine_already_open lock "$B" --move-file-to "$TMP/b-moved.kdbx" 2>/dev/null)"; then
    fail "$CASE: closed the only copy: $out"
fi
expect_line "$out" "refused=FileMissing dirty=false"

CASE="half-copied file"
C="$TMP/c.kdbx"
new_vault "$C"
cp "$C" "$TMP/c-whole.kdbx"
size="$(wc -c <"$C")"
head -c $((size / 2)) "$TMP/c-whole.kdbx" >"$C"
expect_refused FileUnreadable lock "$C" --edit "$EDIT"
cp "$TMP/c-whole.kdbx" "$C"
expect_lands "$C"

# A file that can be stat'd and not read stands in for a placeholder with no
# network: only a cloud drive can make a real one. Evicting a file keeps its
# size and date, so it still looks like the one last saved.
J="$TMP/j.kdbx"
new_vault "$J"
cp "$J" "$TMP/j-elsewhere.kdbx"
chmod 000 "$J"
if [ -r "$J" ]; then
    echo "note: running as root, so every file can be read; placeholder cases skipped"
else
    CASE="evicted file, nothing owed"
    out="$(engine_already_open lock "$J")" || fail "$CASE: nothing needed reading: $out"
    expect_line "$out" "outcome=nothing-owed held=0"
    CASE="evicted file"
    expect_refused FileUnreadable lock "$J" --edit "$EDIT"
    CASE="placeholder for another writer's file"
    "$KEYHOLE" create-entry "$TMP/j-elsewhere.kdbx" "Written elsewhere" >/dev/null || fail "$CASE: edit"
    chmod 000 "$TMP/j-elsewhere.kdbx"
    mv -f "$TMP/j-elsewhere.kdbx" "$J"
    expect_refused FileUnreadable lock "$J"
    chmod 600 "$J"
    expect_lands "$J"
    file_holds "$J" "Written elsewhere"
fi

CASE="password changed elsewhere"
D="$TMP/d.kdbx"
new_vault "$D"
cp "$D" "$TMP/d-rekeyed.kdbx"
KEYHOLE_NEW_PASSWORD="new-pw" "$KEYHOLE" rekey "$TMP/d-rekeyed.kdbx" >/dev/null || fail "$CASE: rekey"
mv "$TMP/d-rekeyed.kdbx" "$D"
expect_refused KeyRefused lock "$D" --edit "$EDIT"
# The new password alone could as well be an old copy's: the one the vault had
# is needed too.
export KEYHOLE_PASSWORD="new-pw"
expect_refused OtherKeyFactors lock "$D"
KEYHOLE_PREVIOUS_PASSWORD="keyhole-scenario-pw" "$KEYHOLE" sync-after-key-change "$D" --keep file \
    >/dev/null || fail "$CASE: both passwords weren't enough"
expect_lands "$D"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

CASE="different vault"
E="$TMP/e.kdbx"
new_vault "$E"
new_vault "$TMP/e-stranger.kdbx"
mv "$E" "$TMP/e-own.kdbx"
cp "$TMP/e-stranger.kdbx" "$E"
before="$(cksum <"$E")"
expect_refused DifferentVault lock "$E" --edit "$EDIT"
[ "$before" = "$(cksum <"$E")" ] || fail "$CASE: the other vault's file was written"
mv "$TMP/e-own.kdbx" "$E"
expect_lands "$E"

CASE="the other kind of vault"
H="$TMP/h.kdbx"
new_vault "$H"
cp "$H" "$TMP/h-marked.kdbx"
"$KEYHOLE" mark-test-vault "$TMP/h-marked.kdbx" >/dev/null || fail "$CASE: mark"
mv "$H" "$TMP/h-own.kdbx"
mv "$TMP/h-marked.kdbx" "$H"
expect_refused DifferentKind lock "$H" --edit "$EDIT"
mv "$TMP/h-own.kdbx" "$H"
expect_lands "$H"

CASE="KDF settings nobody approved"
I="$TMP/i.kdbx"
new_vault "$I"
cp "$I" "$TMP/i-changed.kdbx"
"$KEYHOLE" set-kdf "$TMP/i-changed.kdbx" --argon2-iterations 3 >/dev/null || fail "$CASE: change"
mv "$TMP/i-changed.kdbx" "$I"
expect_refused KdfApprovalRequired lock "$I" --edit "$EDIT"
expect_lands "$I" --approve-kdf "$("$KEYHOLE" kdf "$I" | cut -f1)"

CASE="folder that can't be written"
F="$TMP/folder/f.kdbx"
mkdir "$TMP/folder"
new_vault "$F"
mkdir "$TMP/locked"
chmod 500 "$TMP/locked"
if [ -w "$TMP/locked" ]; then
    echo "note: running as root, so no folder refuses a write; case skipped"
else
    expect_refused WriteRefused lock "$F" --edit "$EDIT" --temp-dir "$TMP/locked"
    expect_lands "$F"
fi

if [ "$(uname)" = Darwin ]; then
    CASE="full disk"
    G="$TMP/g.kdbx"
    new_vault "$G"
    hdiutil create -quiet -size 2m -fs HFS+ -volname keyhole-full "$TMP/small.dmg" || fail "$CASE: make a small disk"
    mkdir "$TMP/small"
    hdiutil attach -quiet -nobrowse -mountpoint "$TMP/small" "$TMP/small.dmg" || fail "$CASE: attach it"
    trap 'hdiutil detach -quiet -force "$TMP/small"; chmod -R u+rwx "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT
    # Fill it: dd is meant to run out of room.
    dd if=/dev/zero of="$TMP/small/fill" bs=1k 2>/dev/null
    dd if=/dev/zero of="$TMP/small/fill2" bs=512 2>/dev/null
    expect_refused StorageFull lock "$G" --edit "$EDIT" --temp-dir "$TMP/small"
    expect_lands "$G"
fi

echo "PASS: lock-refused"
