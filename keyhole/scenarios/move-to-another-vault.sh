#!/usr/bin/env bash
#
# Scenario: AN ENTRY MOVED TO ANOTHER VAULT ARRIVES WHOLE, AND THE DELETION
# RECORD ITS MOVE LEAVES NEVER DELETES IT.
#
# The entry has old versions with their own dates, a protected field, a
# replaced attachment, a custom icon and every setting another client can give
# it (fixtures/other-app-after.kdbx).
#
#   * whole: after the move, the target's file holds all of it, and the source's
#     file holds a deletion record in its place.
#   * two devices: the second device merges both files, and has the same.
#   * there and back: moved back to the vault that has a deletion record for it,
#     it is whole there on both devices, and gone from the other vault.
#   * moved on both devices: one device moves it there and back while the other,
#     not having heard, moves it there. However the merges go, a whole copy is
#     left, and the devices agree.
#   * lower limit: a vault that keeps fewer old versions takes them all, and
#     moved straight back it still has them all.
#   * copied: a copy is a new entry without history, and the original stays.
#   * old UUID: why a moved entry gets a new one. Under its old UUID and with
#     its own dates it is older than its own deletion record, so the next merge
#     with a copy that holds the record deletes it.
#
# Not covered: an edit another device made before the move and hadn't synced.
# The move takes the entry without it, and the deletion record is later than the
# edit, so a merge drops it, as after any delete.
#
# Every check rebuilds the mirror, so it reads the vault file.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
FIXTURES="$(cd "$(dirname "$0")" && pwd)/fixtures"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed to read the XML"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# entry <vault> <uuid>: all the file says of the entry and its old versions, a
# line each. Left out is what a move is meant to change: the UUID, where the
# entry was, and the list of versions deleted from its history. An icon is
# given by its picture and name, as each vault numbers its own.
entry() {
  rm -rf "$1.mirror"
  "$KEYHOLE" dump-xml "$1" | python3 -c '
import base64, sys, uuid, xml.etree.ElementTree as ET
root, wanted = ET.parse(sys.stdin).getroot(), uuid.UUID(sys.argv[1]).bytes
icons = {i.findtext("UUID"): (i.findtext("Name"), i.findtext("Data"), i.findtext("LastModificationTime"))
         for i in root.iter("Icon")}
def text(el):
    # A protected value is printed as base64.
    return base64.b64decode(el.text or "").decode() if el.get("Protected") else el.text
def lines(el, path):
    out = []
    for c in el:
        p = f"{path}/{c.tag}"
        if c.tag in ("UUID", "PreviousParentGroup", "History"):
            continue
        if c.tag == "LocationChanged" and path == "now/Times":
            continue
        if c.tag == "Item" and c.findtext("Key") == "keys.history_tombstones.v2":
            continue
        if c.tag == "CustomIconUUID":
            out.append(f"{p} {icons[c.text]}")
        elif c.tag == "Binary":
            out.append(p + " " + c.findtext("Key"))
        elif c.tag in ("String", "Item"):
            out.append(p + " " + " ".join(f"{x.tag}={text(x)} {x.attrib}" for x in c))
        elif len(c):
            out += lines(c, p)
        else:
            out.append(f"{p} {c.text or str()}")
    return sorted(out)
for e in root.iter("Entry"):
    if base64.b64decode(e.findtext("UUID")) == wanted:
        print("\n".join(lines(e, "now")))
        for n, old in enumerate(e.find("History") if e.find("History") is not None else []):
            print("\n".join(lines(old, f"old{n}")))
        break
else:
    sys.exit("no such entry")
' "$2"
  # Every version of every attachment, by content.
  "$KEYHOLE" dump-xml "$1" --pool
}
titled() { rm -rf "$1.mirror"; "$KEYHOLE" list "$1" | awk '/Card/ {print $1}'; }
count() {
  local uuids
  uuids="$(titled "$1")" || return 1
  grep -c . <<<"$uuids" || true
}
whole() { # <label> <vault> <uuid>
  entry "$2" "$3" > "$TMP/got" || fail "$1" "the entry isn't in the file"
  diff "$TMP/want" "$TMP/got" > "$TMP/diff" || fail "$1" "it differs (< before the move, > now):
$(cat "$TMP/diff")"
}
# merged <one> <two>: each device merges the other's copy of the vault.
merged() {
  "$KEYHOLE" ingest-peer "$2" "$1" --owner device-1 >/dev/null
  "$KEYHOLE" ingest-peer "$1" "$2" --owner device-2 >/dev/null
  [ "$("$KEYHOLE" digest "$1")" = "$("$KEYHOLE" digest "$2")" ] || fail "$3" "the devices differ"
}

# The two vaults, HOME and WORK, as the first device has them.
"$KEYHOLE" create "$TMP/work.kdbx" >/dev/null
cp "$FIXTURES/other-app-after.kdbx" "$TMP/home.kdbx"
home="$TMP/home.kdbx"
uuid="$(titled "$home")"
"$KEYHOLE" set-field "$home" "$uuid" Pin 1234 --protected >/dev/null
"$KEYHOLE" set-attachment "$home" "$uuid" scan.txt --text "first scan" >/dev/null
"$KEYHOLE" add-custom-icon "$home" "$uuid" "a picture" >/dev/null
"$KEYHOLE" set-attachment "$home" "$uuid" scan.txt --text "second scan" >/dev/null
"$KEYHOLE" set-field "$home" "$uuid" Pin 5678 --protected >/dev/null
entry "$home" "$uuid" > "$TMP/want"
for part in 'old0/' 'old3/' 'Pin.*1234' 'Pin.*5678' "$(printf '\t10\t')" "$(printf '\t11\t')" \
  'now/CustomIconUUID' 'now/AutoType' 'now/CustomData' 'now/ForegroundColor'; do
  grep "$part" "$TMP/want" >/dev/null || fail setup "the entry has no '$part'"
done
grep 'now/Times/CreationTime' "$TMP/want" >/dev/null || fail setup "the entry has no creation date"
for vault in home work; do
  cp "$TMP/$vault.kdbx" "$TMP/$vault-2.kdbx"
  cp "$TMP/$vault.kdbx" "$TMP/$vault-start.kdbx"
done
work="$TMP/work.kdbx"
# Later than the last edit, in the whole seconds a file keeps.
sleep 1.1

moved="$("$KEYHOLE" move-entry-to-vault "$home" "$uuid" "$work" | tail -1)"
[ "$moved" != "$uuid" ] || fail whole "it kept its UUID"
whole whole "$work" "$moved"
[ "$(count "$home")" = 0 ] || fail whole "it is still in the source"

merged "$home" "$TMP/home-2.kdbx" "two devices"
merged "$work" "$TMP/work-2.kdbx" "two devices"
whole "two devices" "$TMP/work-2.kdbx" "$moved"
[ "$(count "$TMP/home-2.kdbx")" = 0 ] || fail "two devices" "it is still in the source"

sleep 1.1
back="$("$KEYHOLE" move-entry-to-vault "$work" "$moved" "$home" | tail -1)"
merged "$home" "$TMP/home-2.kdbx" "there and back"
merged "$work" "$TMP/work-2.kdbx" "there and back"
for device in "" "-2"; do
  whole "there and back" "$TMP/home$device.kdbx" "$back"
  [ "$(count "$TMP/work$device.kdbx")" = 0 ] || fail "there and back" "it is still in the other vault"
done

# The second device goes back to where it was before it heard of any move.
for vault in home work; do
  rm -rf "$TMP/$vault-2.kdbx.mirror"
  cp "$TMP/$vault-start.kdbx" "$TMP/$vault-2.kdbx"
done
sleep 1.1
theirs="$("$KEYHOLE" move-entry-to-vault "$TMP/home-2.kdbx" "$uuid" "$TMP/work-2.kdbx" | tail -1)"
merged "$home" "$TMP/home-2.kdbx" "moved on both devices"
merged "$work" "$TMP/work-2.kdbx" "moved on both devices"
for device in "" "-2"; do
  whole "moved on both devices" "$TMP/home$device.kdbx" "$back"
  whole "moved on both devices" "$TMP/work$device.kdbx" "$theirs"
done

"$KEYHOLE" create "$TMP/few.kdbx" >/dev/null
"$KEYHOLE" set-history-max "$TMP/few.kdbx" 1 >/dev/null
few="$("$KEYHOLE" move-entry-to-vault "$home" "$back" "$TMP/few.kdbx" | tail -1)"
whole "lower limit" "$TMP/few.kdbx" "$few"
back="$("$KEYHOLE" move-entry-to-vault "$TMP/few.kdbx" "$few" "$home" | tail -1)"
whole "lower limit" "$home" "$back"

"$KEYHOLE" create "$TMP/other.kdbx" >/dev/null
copy="$("$KEYHOLE" move-entry-to-vault "$home" "$back" "$TMP/other.kdbx" --copy | tail -1)"
whole copied "$home" "$back"
entry "$TMP/other.kdbx" "$copy" > "$TMP/copy"
grep '^old' "$TMP/copy" >/dev/null && fail copied "the copy has old versions"
# The dates and the count of uses are its own, and so is its share of the pool.
OWN='^old\|now/Times\|^[0-9a-f]\{16\}'
diff <(grep -v "$OWN" "$TMP/want") <(grep -v "$OWN" "$TMP/copy") > "$TMP/diff" \
  || fail copied "the copy differs (< the original, > the copy):
$(cat "$TMP/diff")"

# The vault as it was before the first move, so with no deletion record: what a
# move back under the old UUID would leave on a device that has none.
cp "$TMP/home-start.kdbx" "$TMP/old.kdbx"
[ "$(count "$TMP/old.kdbx")" = 1 ] || fail "old UUID" "the entry isn't there to begin with"
"$KEYHOLE" ingest-peer "$TMP/old.kdbx" "$TMP/home-2.kdbx" --owner device-2 >/dev/null
uuids="$(titled "$TMP/old.kdbx")" || fail "old UUID" "the vault can't be read"
grep "$uuid" <<<"$uuids" >/dev/null && fail "old UUID" "a merge kept it, so a move could keep the UUID"

echo "PASS: a moved entry arrives whole, and its move's deletion record never deletes it"
