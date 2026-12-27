#!/usr/bin/env bash
#
# Scenario: THE VAULT FILE'S SIDE OF A CONFLICT IS KEPT UNTIL SOMEONE CHOOSES.
# Another KeePass app and this vault's mirror change the same thing in one
# entry, so the merge holds a conflict. A later save writes the mirror's value
# over the file's, and from then on the other value is in the conflict alone.
# When the other app writes the file again, the file's copy of the entry agrees
# with the mirror's, but only because the mirror wrote it: nobody chose.
#
# Assertions, with the other app a real KeePassXC (keepassxc-cli):
#   1. Whatever it writes next, the conflict stays held with the same value:
#      a re-save, another entry, another field, the entry moved, the entry
#      deleted, and with the vault keeping no history. So it does for an
#      attachment and a custom field.
#   2. If it changes the same field again, the conflict stays, and whichever
#      side is chosen, no value is lost.
#   3. If its copy of the entry has both values, as KeePassXC's own merge
#      leaves it, someone has chosen: the conflict goes, unasked.
#   4. The conflict survives closing, reopening and a re-ingest.
#   5. Choosing either side ends it, here and on another device sharing the
#      file, and it doesn't come back.
#
# Self-contained: throwaway vaults. keepassxc-cli required.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"
command -v keepassxc-cli >/dev/null || { echo "FAIL: keepassxc-cli not found"; exit 1; }

PW="$KEYHOLE_PASSWORD"
# KDBX times are whole seconds; a later edit needs a later one.
tick() { sleep 1.1; }
xc() { printf '%s\n' "$PW" | keepassxc-cli "$1" -q "${@:2}" >/dev/null || fail "$CASE: keepassxc-cli $1"; }
xc_resave() { printf '%s\n%s\n%s\n' "$PW" "$PW" "$PW" | keepassxc-cli db-edit --set-password "$1" >/dev/null 2>&1 || fail "$CASE: re-save"; }
# The other app's file replaces the vault's.
put() { cp "$1" "$TMP/next.kdbx" && mv "$TMP/next.kdbx" "$2"; }
open_vault() { "$KEYHOLE" list "$1" >/dev/null || fail "$CASE: open $1"; }
xml() { printf '%s\n' "$PW" | keepassxc-cli export -q "$1"; }

held() { "$KEYHOLE" list-conflicts "$1" | grep -F "$id" >/dev/null; }
expect_held() { held "$1" || fail "$CASE: the conflict is gone from $(basename "$1")"; }
expect_ended() { ! held "$1" || fail "$CASE: $(basename "$1") still holds the conflict"; }
# Fail unless the conflict in $1 has the value $2 on its other side.
expect_theirs() {
    expect_held "$1"
    "$KEYHOLE" show-conflict "$1" --entry "$id" --fields | grep -F "remote" | grep -F -- "$2" >/dev/null \
        || fail "$CASE: the conflict lost '$2'"
}
# Fail unless the file $1 has the value $2 somewhere, old versions included.
file_has() { xml "$1" | grep -F ">$2<" >/dev/null || fail "$CASE: '$2' is in no version in the file"; }

# A vault made by KeePassXC with one entry, "Shared", opened here. $V, $id.
xc_vault() {
    V="$TMP/$1.kdbx"
    printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli db-create -q --set-password "$V" >/dev/null 2>&1 || fail "$CASE: db-create"
    xc add --username before "$V" Shared
    open_vault "$V"
    id="$("$KEYHOLE" list "$V" | awk '/Shared/ && !seen++ {print $1}')"
    [ -n "$id" ] || fail "$CASE: no entry"
}
# Hold a conflict in $V whose other side only the mirror has: ours is saved
# over theirs with an edit that has nothing to do with it.
only_the_mirror_has_theirs() {
    put "$TMP/theirs.kdbx" "$V"
    open_vault "$V"
    expect_held "$V"
    "$KEYHOLE" create-entry "$V" "Ours too" >/dev/null || fail "$CASE: our save"
    expect_held "$V"
}
username_conflict() {
    xc_vault "$1"
    cp "$V" "$TMP/theirs.kdbx"
    tick
    xc edit --username theirs "$TMP/theirs.kdbx" Shared
    tick
    "$KEYHOLE" update-entry "$V" "$id" --username ours >/dev/null || fail "$CASE: our edit"
    only_the_mirror_has_theirs
    ! xml "$V" | grep -F ">theirs<" >/dev/null || fail "$CASE: the file still has it, so this tests nothing"
    tick
}

CASE="re-saved unchanged"
username_conflict resave
xc_resave "$V"
expect_theirs "$V" theirs
echo "ok: $CASE"

CASE="another entry added"
xc add "$V" Unrelated
expect_theirs "$V" theirs
file_holds "$V" Unrelated
echo "ok: $CASE"

CASE="another field of the entry edited"
xc edit --url https://example.com "$V" Shared
expect_theirs "$V" theirs
file_has "$V" https://example.com
echo "ok: $CASE"

CASE="the entry moved"
xc mkdir "$V" Elsewhere
xc mv "$V" Shared Elsewhere
expect_theirs "$V" theirs
printf '%s\n' "$PW" | keepassxc-cli ls -q "$V" Elsewhere | grep -x Shared >/dev/null || fail "$CASE: not moved"
echo "ok: $CASE"

CASE="reopened, re-ingested and written again"
"$KEYHOLE" reingest "$V" >/dev/null || fail "$CASE: reingest"
xc_resave "$V"
expect_theirs "$V" theirs
echo "ok: $CASE"

CASE="the entry deleted"
username_conflict deleted
# Into the bin, then out of it for good.
xc rm "$V" Shared
expect_theirs "$V" theirs
tick
xc rm "$V" "Recycle Bin/Shared"
expect_theirs "$V" theirs
file_has "$V" ours
before="$(cksum <"$V")"
open_vault "$V"
[ "$before" = "$(cksum <"$V")" ] || fail "$CASE: the file is written at every open"
echo "ok: $CASE"

CASE="no history kept"
username_conflict nohistory
"$KEYHOLE" set-history-max "$V" 0 >/dev/null || fail "$CASE: set-history-max"
xc edit --url https://example.com "$V" Shared
expect_held "$V"
# With no history, no copy says which came first, so the address clashes too:
# two questions, one after the other. Neither value goes while unanswered, and
# the address, once answered, isn't part of the second.
"$KEYHOLE" resolve "$V" --entry "$id" --choose remote >/dev/null || fail "$CASE: resolve the address"
file_has "$V" https://example.com
expect_theirs "$V" theirs
xc_resave "$V"
expect_theirs "$V" theirs
"$KEYHOLE" show-conflict "$V" --entry "$id" --fields | grep "^  field URL" >/dev/null \
    && fail "$CASE: the address is asked about again"
"$KEYHOLE" resolve "$V" --entry "$id" --choose remote >/dev/null || fail "$CASE: resolve the name"
expect_ended "$V"
file_has "$V" theirs
file_has "$V" https://example.com
xc_resave "$V"
expect_ended "$V"
echo "ok: $CASE"

for side in local remote; do
    CASE="the same field edited again, then $side"
    username_conflict "again-$side"
    xc edit --username theirs2 "$V" Shared
    expect_theirs "$V" theirs
    "$KEYHOLE" resolve "$V" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve"
    expect_ended "$V"
    for value in ours theirs theirs2; do file_has "$V" "$value"; done
    xc_resave "$V"
    expect_ended "$V"
    echo "ok: $CASE"
done

CASE="KeePassXC merged both values"
username_conflict chosen
printf '%s\n' "$PW" | keepassxc-cli merge -q -s "$V" "$TMP/theirs.kdbx" >/dev/null || fail "$CASE: merge"
file_has "$V" ours
file_has "$V" theirs
open_vault "$V"
expect_ended "$V"
file_has "$V" ours
file_has "$V" theirs
echo "ok: $CASE"

CASE="the held value typed in KeePassXC"
username_conflict typed
xc edit --username theirs "$V" Shared
open_vault "$V"
expect_ended "$V"
file_has "$V" ours
file_has "$V" theirs
echo "ok: $CASE"

for how in alone "with another field"; do
    CASE="our value put back to the original in KeePassXC, $how"
    username_conflict "back-${how%% *}"
    if [ "$how" = alone ]; then
        xc edit --username before "$V" Shared
    else
        xc edit --username before --url https://example.com "$V" Shared
        file_has "$V" https://example.com
    fi
    open_vault "$V"
    # Put back is the latest choice: theirs mustn't replace it unasked.
    if held "$V"; then fail "$CASE: still held"; fi
    "$KEYHOLE" list "$V" | grep -F "Shared" | grep -F "<before>" >/dev/null || fail "$CASE: the value put back was replaced"
    for value in ours theirs before; do file_has "$V" "$value"; done
    before="$(cksum <"$V")"
    open_vault "$V"
    [ "$before" = "$(cksum <"$V")" ] || fail "$CASE: the file is written at every open"
    echo "ok: $CASE"
done

CASE="an attachment"
xc_vault attachment
cp "$V" "$TMP/theirs.kdbx"
echo "their file" >"$TMP/theirs.txt"
echo "our file" >"$TMP/ours.txt"
tick
xc attachment-import "$TMP/theirs.kdbx" Shared note.txt "$TMP/theirs.txt"
"$KEYHOLE" set-attachment "$V" "$id" note.txt --file "$TMP/ours.txt" >/dev/null || fail "$CASE: our edit"
only_the_mirror_has_theirs
tick
xc_resave "$V"
expect_held "$V"
"$KEYHOLE" resolve "$V" --entry "$id" --choose remote >/dev/null || fail "$CASE: resolve"
"$KEYHOLE" cat-attachment "$V" "$id" note.txt | cmp -s - "$TMP/theirs.txt" || fail "$CASE: their bytes are lost"
echo "ok: $CASE"

CASE="a custom field"
xc_vault field
"$KEYHOLE" set-field "$V" "$id" Code before >/dev/null || fail "$CASE: seed"
tick
xml "$V" | sed 's|<Value>before</Value>|<Value>their-code</Value>|' >"$TMP/theirs.xml"
rm -f "$TMP/theirs.kdbx"
printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli import -q -p "$TMP/theirs.xml" "$TMP/theirs.kdbx" >/dev/null || fail "$CASE: import"
"$KEYHOLE" set-field "$V" "$id" Code our-code >/dev/null || fail "$CASE: our edit"
only_the_mirror_has_theirs
tick
xc_resave "$V"
expect_theirs "$V" their-code
echo "ok: $CASE"

# Device B shares the file with A, each with its own mirror. Pass the file on
# until both have taken in what the other did.
exchange() {
    local round
    for round in 1 2 3; do
        put "$V" "$B"; open_vault "$B"
        put "$B" "$V"; open_vault "$V"
    done
}
for side in local remote; do
    CASE="two devices clash, $side chosen on one"
    xc_vault "clash-$side"
    B="$TMP/clash-$side-b.kdbx"
    cp "$V" "$B"
    open_vault "$B"
    tick
    "$KEYHOLE" update-entry "$B" "$id" --username theirs >/dev/null || fail "$CASE: B's edit"
    tick
    "$KEYHOLE" update-entry "$V" "$id" --username ours >/dev/null || fail "$CASE: A's edit"
    # A takes in B's file and saves over it; B takes in A's. Both hold it.
    put "$B" "$V"
    "$KEYHOLE" create-entry "$V" "Ours too" >/dev/null || fail "$CASE: our save"
    exchange
    expect_theirs "$V" theirs
    expect_theirs "$B" ours
    before="$(cksum <"$V")"
    exchange
    [ "$before" = "$(cksum <"$V")" ] || fail "$CASE: the file is written while the conflict is held"
    "$KEYHOLE" resolve "$V" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve on A"
    exchange
    expect_ended "$V"
    expect_ended "$B"
    xc_resave "$V"
    exchange
    expect_ended "$V"
    expect_ended "$B"
    [ "$side" = local ] && chosen=ours || chosen=theirs
    for vault in "$V" "$B"; do
        "$KEYHOLE" list "$vault" | grep -F "Shared" | grep -F "<$chosen>" >/dev/null || fail "$CASE: $(basename "$vault") lacks the choice"
    done
    for value in ours theirs; do file_has "$V" "$value"; done
    echo "ok: $CASE"
done

for side in local remote; do
    CASE="two devices clash on the icon, $side chosen on one"
    xc_vault "icon-$side"
    B="$TMP/icon-$side-b.kdbx"
    cp "$V" "$B"
    open_vault "$B"
    tick
    "$KEYHOLE" add-custom-icon "$B" "$id" b-icon >/dev/null || fail "$CASE: B's icon"
    tick
    "$KEYHOLE" add-custom-icon "$V" "$id" a-icon >/dev/null || fail "$CASE: A's icon"
    put "$B" "$V"
    "$KEYHOLE" create-entry "$V" "Ours too" >/dev/null || fail "$CASE: our save"
    exchange
    expect_held "$V"
    expect_held "$B"
    tick
    "$KEYHOLE" resolve "$V" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve on A"
    exchange
    expect_ended "$V"
    expect_ended "$B"
    before="$(cksum <"$V")"
    exchange
    [ "$before" = "$(cksum <"$V")" ] || fail "$CASE: the file is still written"
    echo "ok: $CASE"
done

for side in local remote; do
    CASE="two devices keeping no history clash, $side chosen on one"
    xc_vault "nohist-$side"
    "$KEYHOLE" set-history-max "$V" 0 >/dev/null || fail "$CASE: set-history-max"
    B="$TMP/nohist-$side-b.kdbx"
    cp "$V" "$B"
    open_vault "$B"
    tick
    "$KEYHOLE" update-entry "$B" "$id" --username theirs >/dev/null || fail "$CASE: B's edit"
    tick
    "$KEYHOLE" update-entry "$V" "$id" --username ours >/dev/null || fail "$CASE: A's edit"
    put "$B" "$V"
    "$KEYHOLE" create-entry "$V" "Ours too" >/dev/null || fail "$CASE: our save"
    exchange
    expect_held "$V"
    expect_held "$B"
    "$KEYHOLE" resolve "$V" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve on A"
    exchange
    expect_ended "$V"
    expect_ended "$B"
    echo "ok: $CASE"
done

for side in local remote; do
    CASE="two devices, $side chosen on one"
    username_conflict "two-$side"
    B="$TMP/two-$side-b.kdbx"
    put "$TMP/theirs.kdbx" "$B"
    open_vault "$B"
    # B had edited the entry too, and so holds the conflict from its side.
    "$KEYHOLE" update-entry "$B" "$id" --username b-side >/dev/null || fail "$CASE: B's edit"
    put "$V" "$B"
    open_vault "$B"
    expect_held "$B"
    exchange
    expect_theirs "$V" theirs
    "$KEYHOLE" resolve "$V" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve on A"
    expect_ended "$V"
    exchange
    # Whatever B still asks about is B's own edit, which A never saw.
    if held "$B"; then
        "$KEYHOLE" resolve "$B" --entry "$id" --choose "$side" >/dev/null || fail "$CASE: resolve on B"
        exchange
    fi
    expect_ended "$V"
    expect_ended "$B"
    xc_resave "$V"
    exchange
    expect_ended "$V"
    expect_ended "$B"
    for value in ours theirs b-side; do file_has "$V" "$value"; done
    before="$(cksum <"$V")"
    exchange
    [ "$before" = "$(cksum <"$V")" ] || fail "$CASE: the file is still written"
    echo "ok: $CASE"
done

echo "PASS: conflict-file-side-kept"
